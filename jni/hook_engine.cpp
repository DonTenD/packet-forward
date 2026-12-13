#include "hook_engine.h"
#include "log.h"
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <sys/mman.h>
#include <unistd.h>

#ifdef PF_TEST_PUBLISH_BARRIER
extern "C" void pf_test_publish_barrier(void);   // 仅 hooktest 构建存在
#endif

#ifdef PF_TEST_ENCODE_FAIL
// 仅 hooktest：1 = 强制“回跳 B 编码/自校验失败”，用于覆盖 fail-closed 路径（生产构建无此符号）
extern "C" int pf_test_encode_fail(void);
#endif

// 测试专用注入：仅当以 -DPF_TEST_MPROTECT 编译（hooktest）时生效，生产构建走真实 mprotect。
#ifdef PF_TEST_VERIFY_FAIL
// 仅 hooktest：0=正常 1=maps 不可读 2=映射缺失 3=权限不符（参数=页序号）
extern "C" int pf_test_verify_fail_mode(int page_index);
#endif

#ifdef PF_TEST_MPROTECT
extern "C" int pf_test_mprotect(void* addr, size_t len, int prot);
#define PF_MPROTECT(a, l, p) pf_test_mprotect((a), (l), (p))
#else
#define PF_MPROTECT(a, l, p) mprotect((a), (l), (p))
#endif

namespace pf {
namespace {
HookInfo g_info;

void set_err(const char* msg) {
    strncpy(g_info.err, msg, sizeof(g_info.err) - 1);
    g_info.err[sizeof(g_info.err) - 1] = 0;
    LOGE("hook: %s", g_info.err);
}

inline bool in_bounds(const Bounds* b, uintptr_t p, size_t len) {
    if (!b || !b->valid()) return false;
    if (p < b->begin) return false;
    if (p > b->end) return false;
    return (b->end - p) >= len;   // 无符号减法，天然避免溢出
}

// ---- 指令族识别（编码均取自 aarch64 汇编器实际产物）--------------------
inline bool is_branch_imm(uint32_t i) {
    return (i & 0x7C000000u) == 0x14000000u ||   // B
           (i & 0xFC000000u) == 0x94000000u ||   // BL
           (i & 0xFF000010u) == 0x54000000u;     // B.cond
}
inline bool is_cond_br(uint32_t i) {
    return (i & 0x7E000000u) == 0x34000000u ||   // CBZ/CBNZ
           (i & 0x7E000000u) == 0x36000000u;     // TBZ/TBNZ
}
inline bool is_addr_pcrel(uint32_t i) {
    return (i & 0x9F000000u) == 0x10000000u ||   // ADR
           (i & 0x9F000000u) == 0x90000000u;     // ADRP
}
inline bool is_load_literal(uint32_t i) {
    return (i & 0x3B000000u) == 0x18000000u;     // LDR/LDRSW/PRFM/SIMD (literal)
}
inline bool is_blr(uint32_t i)  { return (i & 0xFFFFFC1Fu) == 0xD63F0000u; }
inline bool is_ret(uint32_t i)  { return (i & 0xFFFFFC1Fu) == 0xD65F0000u; }
inline bool is_br(uint32_t i)   { return (i & 0xFFFFFC1Fu) == 0xD61F0000u; }
inline bool is_eret(uint32_t i) { return (i & 0xFFFFFC1Fu) == 0xD69F0000u; }

// LDRAA/LDRAB：寄存器/SP 基址 + 指针认证加载（**不是** PC 相对 literal load）
//   ldraa x0,[x1]     = 0xF8200420      ldraa x0,[x1,#8]  = 0xF8201420
//   ldrab x0,[x1]     = 0xF8A00420      ldrab x2,[sp,#16] = 0xF8A027E2
//   掩码 0xFFA00000 → 0xF8200000 / 0xF8A00000；不会误伤 ldr x0,[x1,#8]=0xF9400420 (0xF9000000)
inline bool is_ldraa(uint32_t i) { return (i & 0xFFA00000u) == 0xF8200000u; }
inline bool is_ldrab(uint32_t i) { return (i & 0xFFA00000u) == 0xF8A00000u; }

// PAC / BTI（hint 空间）
inline bool is_pac_or_bti(uint32_t i) {
    if ((i & 0xFFFFFF1Fu) == 0xD503241Fu) return true;          // BTI c/j/jc
    switch (i) {
        case 0xD503211Fu: case 0xD503215Fu: case 0xD503219Fu: case 0xD50321DFu:  // PACIA/PACIB/AUTIA/AUTIB 1716
        case 0xD503231Fu: case 0xD503235Fu: case 0xD503239Fu: case 0xD50323DFu:  // PACIAZ/PACIBZ/AUTIAZ/AUTIBZ
        case 0xD503233Fu: case 0xD503237Fu: case 0xD50323BFu: case 0xD50323FFu:  // PACIASP/PACIBSP/AUTIASP/AUTIBSP
            return true;
        default: return false;
    }
}

// 白名单：复制到 trampoline 后语义一致（操作数均为寄存器/立即数/SP，
// 不引用 PC、不写 LR、不依赖 ELR/间接分支目标）
inline bool is_allowlisted_copy(uint32_t i) {
    const uint32_t m23 = i & 0xFF800000u;
    // ADD/SUB (immediate) 32/64 位（SP 允许）
    if (m23 == 0x91000000u || m23 == 0x91800000u || m23 == 0xD1000000u || m23 == 0xD1800000u) return true;
    if (m23 == 0x11000000u || m23 == 0x11800000u || m23 == 0x51000000u || m23 == 0x51800000u) return true;
    // MOVZ / MOVN / MOVK（32/64）
    if (m23 == 0x52800000u || m23 == 0xD2800000u || m23 == 0x12800000u ||
        m23 == 0x92800000u || m23 == 0x72800000u || m23 == 0xF2800000u) return true;
    // ALU 移位寄存器组（含 MOV Xd, Xn）
    const uint32_t m28 = i & 0x1F000000u;
    if (m28 == 0x0A000000u || m28 == 0x8A000000u) return true;
    // LDP/STP/STNP/LDNP（非向量、非 literal）
    if ((i & 0x3A000000u) == 0x28000000u) return true;
    // 单寄存器 LDR/STR：bits[25:24] = 00(unscaled/pre/post) / 01(unsigned imm) / 10(register offset)
    //   对应 (i & 0x3B000000) = 0x38000000 / 0x39000000 / 0x3A000000；literal 为 0x18xxxxxx，天然排除
    {
        const uint32_t s = i & 0x3B000000u;
        if (s == 0x38000000u || s == 0x39000000u || s == 0x3A000000u) {
            if ((i & 0xFFC00000u) == 0xF9800000u) return false;   // PRFM 不在放行范围
            return true;
        }
    }
    if (i == 0xD503201Fu) return true;                        // NOP
    return false;
}
}  // namespace

const HookInfo& hook_last_info() { return g_info; }
const char* hook_last_error() { return g_info.err; }

InsnVerdict hook_classify_insn(uint32_t insn) {
    if (insn == 0 || insn == 0xFFFFFFFFu) return InsnVerdict::unknown;
    if (is_branch_imm(insn) || is_cond_br(insn) || is_addr_pcrel(insn) || is_load_literal(insn))
        return InsnVerdict::pcrel;
    if (is_blr(insn)) return InsnVerdict::changes_lr;
    if (is_ldraa(insn) || is_ldrab(insn)) return InsnVerdict::pac_literal;
    if (is_pac_or_bti(insn)) return InsnVerdict::pac_or_bti;
    if (is_eret(insn)) return InsnVerdict::eret;
    if (is_ret(insn) || is_br(insn)) return InsnVerdict::terminal;
    if (!is_allowlisted_copy(insn)) return InsnVerdict::unknown;
    return InsnVerdict::safe;
}

const char* hook_verdict_name(InsnVerdict v) {
    switch (v) {
        case InsnVerdict::safe: return "safe";
        case InsnVerdict::pcrel: return "pcrel";
        case InsnVerdict::changes_lr: return "changes_lr";
        case InsnVerdict::pac_literal: return "pac_literal";
        case InsnVerdict::pac_or_bti: return "pac_or_bti";
        case InsnVerdict::eret: return "eret";
        case InsnVerdict::terminal: return "terminal";
        case InsnVerdict::unknown: return "unknown";
    }
    return "?";
}

const char* hook_result_name(InstallResult r) {
    switch (r) {
        case InstallResult::ok: return "ok";
        case InstallResult::bad_args: return "bad_args";
        case InstallResult::out_of_bounds: return "out_of_bounds";
        case InstallResult::pcrel_in_prologue: return "pcrel_in_prologue";
        case InstallResult::short_function: return "short_function";
        case InstallResult::no_trampoline_range: return "no_trampoline_range";
        case InstallResult::mprotect_failed: return "mprotect_failed";
        case InstallResult::unsupported_instruction: return "unsupported_instruction";
        case InstallResult::installed_restore_failed: return "installed_restore_failed";
        case InstallResult::target_unreadable: return "target_unreadable";
    }
    return "?";
}

// ---- H-02：AArch64 直接 `B` 指令的编码/解码（纯函数；hook_install 与测试共用）----
//  B.imm26 是有符号字偏移，PC 取 **B 指令自身地址**；合法范围 [-2^27, 2^27-4] 字节。
//  只接受 `B`（opcode 000101）；`BL`(100101) 等一律拒绝。
bool hook_decode_b(uintptr_t from, uint32_t insn, uintptr_t* out) {
    if (!out) return false;
    if ((from & 3u) != 0) return false;                      // 指令地址必须 4 字节对齐
    if ((insn & 0xFC000000u) != 0x14000000u) return false;    // 仅 B
    int32_t imm26 = static_cast<int32_t>(insn & 0x03FFFFFFu);
    if (imm26 & 0x02000000) imm26 |= static_cast<int32_t>(0xFC000000u);   // 26 位符号扩展
    const int64_t off = static_cast<int64_t>(imm26) * 4;
    if (off >= 0) {
        const uintptr_t uoff = static_cast<uintptr_t>(off);
        if (from > static_cast<uintptr_t>(UINTPTR_MAX) - uoff) return false;   // 上溢回绕
        *out = from + uoff;
    } else {
        const uintptr_t uoff = static_cast<uintptr_t>(-off);
        if (from < uoff) return false;                                          // 下溢回绕
        *out = from - uoff;
    }
    return true;
}

bool hook_encode_b(uintptr_t from, uintptr_t to, uint32_t* out) {
    if (!out) return false;
    if ((from & 3u) != 0 || (to & 3u) != 0) return false;    // 双方都必须 4 字节对齐
    constexpr int64_t kMaxPos = (1LL << 27) - 4;             // +134217724
    constexpr int64_t kMaxNeg = -(1LL << 27);                // -134217728
    int64_t delta = 0;
    if (to >= from) {
        const uint64_t d = static_cast<uint64_t>(to - from);  // 无符号减法，天然不回绕
        if (d > static_cast<uint64_t>(kMaxPos)) return false;
        delta = static_cast<int64_t>(d);
    } else {
        const uint64_t d = static_cast<uint64_t>(from - to);
        if (d > static_cast<uint64_t>(-kMaxNeg)) return false;
        delta = -static_cast<int64_t>(d);
    }
    const uint32_t imm26 = static_cast<uint32_t>(delta / 4) & 0x03FFFFFFu;
    const uint32_t insn = 0x14000000u | imm26;
    // 独立解码回验：目标必须精确等于 to（同时覆盖地址回绕与编码错误）
    uintptr_t back = 0;
    if (!hook_decode_b(from, insn, &back) || back != to) return false;
    *out = insn;
    return true;
}

namespace {

struct MappingInfo {
    uintptr_t begin = 0;
    uintptr_t end = 0;
    char perms[5] = {0};
};

// H-04：读取目标地址所属映射及其权限。失败（无 /proc/self/maps）由调用方 fail-closed。
bool mapping_of(uintptr_t addr, MappingInfo* out) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long b = 0, e = 0;
        char perms[5] = {0};
        if (sscanf(line, "%lx-%lx %4s", &b, &e, perms) != 3) continue;
        if (addr >= static_cast<uintptr_t>(b) && addr < static_cast<uintptr_t>(e)) {
            out->begin = static_cast<uintptr_t>(b);
            out->end = static_cast<uintptr_t>(e);
            memcpy(out->perms, perms, 5);
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

int prot_of(const char* perms) {
    int p = 0;
    if (perms[0] == 'r') p |= PROT_READ;
    if (perms[1] == 'w') p |= PROT_WRITE;
    if (perms[2] == 'x') p |= PROT_EXEC;
    return p;
}

// 诊断用：把 r/w/x 位格式化为 "rwx"（不表示 p/s）
void perms_of_prot(int prot, char* out, size_t cap) {
    snprintf(out, cap, "%c%c%c", (prot & PROT_READ) ? 'r' : '-',
             (prot & PROT_WRITE) ? 'w' : '-', (prot & PROT_EXEC) ? 'x' : '-');
}

}  // namespace

InstallResult hook_install(void* target, void* hook, std::atomic<void*>* orig_out, const Bounds* bounds) {
    g_info = HookInfo{};
    if (!target || !hook || !orig_out) { set_err("null arg"); return InstallResult::bad_args; }
    uintptr_t t = reinterpret_cast<uintptr_t>(target);
    if (t & 0x3) { set_err("target not 4-byte aligned"); return InstallResult::bad_args; }
    if (!bounds || !bounds->valid()) { set_err("no exec bounds"); return InstallResult::out_of_bounds; }
    if (!in_bounds(bounds, t, 16)) { set_err("target+16 outside exec range"); return InstallResult::out_of_bounds; }

    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    if (page == 0) { set_err("sysconf(_SC_PAGESIZE) failed"); return InstallResult::bad_args; }
    const uintptr_t page_base = t & ~(static_cast<uintptr_t>(page) - 1);

    // ---- H-04：读取目标指令前，确认 [t, t+16) 覆盖的**每一页**都可读 -------
    //  * 16 字节可能跨页：逐页查映射/权限，XOM 页只对本页临时加 R，读完按原权限还原；
    //  * 任意一页不可读且不可执行、越界、拿不到 maps：fail-closed；
    //  * 加读/还原失败：回滚已修改的页面，不发布 orig、不改入口。
    struct PageFix {
        uintptr_t base = 0;
        int prot = 0;
        bool need_read = false;   // 原本不可读（XOM）
        bool applied = false;     // 已经加过 R
    };
    PageFix fixes[2];
    const uintptr_t first_page = t & ~(static_cast<uintptr_t>(page) - 1);
    const uintptr_t last_page = (t + 15) & ~(static_cast<uintptr_t>(page) - 1);
    const int npages = (last_page == first_page) ? 1 : 2;
    int target_prot = 0;
    char target_perms[5] = {0};

    auto restore_pages = [&]() -> bool {
        bool ok = true;
        for (int i = npages - 1; i >= 0; --i) {
            if (!fixes[i].applied) continue;
            bool r = (PF_MPROTECT(reinterpret_cast<void*>(fixes[i].base), page, fixes[i].prot) == 0);
            if (!r) {
                r = (PF_MPROTECT(reinterpret_cast<void*>(fixes[i].base), page, fixes[i].prot) == 0);
            }
            if (r) fixes[i].applied = false;
            else ok = false;
        }
        return ok;
    };

    for (int i = 0; i < npages; ++i) {
        uintptr_t base = first_page + static_cast<uintptr_t>(i) * page;
        if (base < first_page || base > UINTPTR_MAX - page) {
            set_err("page address overflow");
            return InstallResult::target_unreadable;
        }
        MappingInfo m{};
        if (!mapping_of(base, &m) || m.end < base + page) {
            set_err(i == 0 ? "cannot stat target mapping (/proc/self/maps)"
                           : "second page of target is not mapped");
            return InstallResult::target_unreadable;
        }
        const int prot = prot_of(m.perms);
        fixes[i].base = base;
        fixes[i].prot = prot;
        fixes[i].need_read = (prot & PROT_READ) == 0;
        if (fixes[i].need_read && (prot & PROT_EXEC) == 0) {
            set_err(i == 0 ? "target mapping is neither readable nor executable"
                           : "second page is neither readable nor executable");
            return InstallResult::target_unreadable;
        }
        if (i == 0) {
            target_prot = prot;
            memcpy(target_perms, m.perms, 5);
        }
    }
    if (target_prot == 0) { set_err("target mapping permissions unavailable"); return InstallResult::target_unreadable; }

    // 逐页临时加读（只对 XOM 页）；失败则回滚已加的页
    for (int i = 0; i < npages; ++i) {
        if (!fixes[i].need_read) continue;
        if (PF_MPROTECT(reinterpret_cast<void*>(fixes[i].base), page, fixes[i].prot | PROT_READ) != 0) {
            const bool rb_ok = restore_pages();
            set_err(i == 0 ? "mprotect target readable failed"
                           : (rb_ok ? "mprotect second page readable failed"
                                    : "mprotect second page readable failed; rollback incomplete"));
            return InstallResult::mprotect_failed;
        }
        fixes[i].applied = true;
    }

    uint32_t insns[4];
    memcpy(insns, target, sizeof(insns));

    // 读完立即按原权限还原所有临时加读的页
    if (!restore_pages()) {
        set_err("restore target perms after read failed");
        return InstallResult::mprotect_failed;
    }

    // 逐条解码将被复制的 16 字节：白名单 + 显式拒绝
    for (int i = 0; i < 4; ++i) {
        InsnVerdict v = hook_classify_insn(insns[i]);
        if (v == InsnVerdict::safe) continue;
        if (v == InsnVerdict::terminal && i == 3) continue;   // 第 4 条是 RET/BR：trampoline 到此结束，安全
        char buf[96];
        snprintf(buf, sizeof(buf), "insn[%d]=0x%08x %s", i, insns[i], hook_verdict_name(v));
        set_err(buf);
        if (v == InsnVerdict::pcrel) return InstallResult::pcrel_in_prologue;
        if (v == InsnVerdict::terminal) return InstallResult::short_function;   // 前 3 条内出现 RET/BR
        return InstallResult::unsupported_instruction;
    }

    // 就近分配一页：入口的 B.imm26 只能跳 ±128MB。
    // libil2cpp 自己就占 ~132MB，普通 mmap(hint) 经常落不进范围，再用
    // MAP_FIXED_NOREPLACE 做页级扫描兜底。
    void* tramp = MAP_FAILED;
    const intptr_t kMaxDelta = 128 * 1024 * 1024 - static_cast<intptr_t>(page);

    auto in_range = [&](void* p) {
        intptr_t diff = reinterpret_cast<intptr_t>(p) - static_cast<intptr_t>(t);
        return diff > -kMaxDelta && diff < kMaxDelta && (diff & 3) == 0;
    };

    for (int i = 1; i <= 64 && tramp == MAP_FAILED; ++i) {
        intptr_t delta = static_cast<intptr_t>(i) * 2 * 1024 * 1024;
        for (int sign = -1; sign <= 1 && tramp == MAP_FAILED; sign += 2) {
            if (sign < 0 && static_cast<intptr_t>(page_base) < delta) continue;
            void* hint = reinterpret_cast<void*>(static_cast<intptr_t>(page_base) + sign * delta);
            void* p = mmap(hint, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) continue;
            if (in_range(p)) tramp = p;
            else munmap(p, page);
        }
    }
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
    for (intptr_t off = static_cast<intptr_t>(page); tramp == MAP_FAILED && off <= kMaxDelta; off += 64 * 1024) {
        for (int sign = -1; sign <= 1 && tramp == MAP_FAILED; sign += 2) {
            intptr_t want = static_cast<intptr_t>(page_base) + sign * off;
            if (want <= 0) continue;
            void* p = mmap(reinterpret_cast<void*>(want), page, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (p == MAP_FAILED || p != reinterpret_cast<void*>(want)) {
                if (p != MAP_FAILED) munmap(p, page);
                continue;
            }
            if (in_range(p)) tramp = p;
        }
    }
    if (tramp == MAP_FAILED) { set_err("no trampoline within +/-128MB"); return InstallResult::no_trampoline_range; }
    g_info.tramp_delta_kb = static_cast<int32_t>((reinterpret_cast<intptr_t>(tramp) - static_cast<intptr_t>(t)) / 1024);

    // ---- H-02：先算出回跳 `B`，失败则在写页/发布/打补丁之前 fail-closed ----
    //  B 的 PC 是它自身地址 = tramp + 16（复制 4 条）+ 16 = tramp + 32；目标固定 target+16。
    //  不借道 x16/x17（旧实现 ldr x16,#8; br x16 会破坏被复制指令写入的 x16）。
    const uintptr_t back_pc = reinterpret_cast<uintptr_t>(tramp) + 32;
    uint32_t back_b = 0;
    bool back_ok = hook_encode_b(back_pc, t + 16, &back_b);
    uintptr_t back_dec = 0;
    if (back_ok) back_ok = hook_decode_b(back_pc, back_b, &back_dec) && back_dec == t + 16;
#ifdef PF_TEST_ENCODE_FAIL
    if (pf_test_encode_fail()) back_ok = false;   // 仅 hooktest：强制失败路径
#endif
    if (!back_ok) {
        // 该页从未写入有效代码、从未 mprotect(RX)、从未发布、从未被执行 → 可直接回收
        set_err("back-jump B out of range");
        munmap(tramp, page);
        return InstallResult::no_trampoline_range;
    }

    // 同一页里放两样东西：
    //   [0..16)  远跳 stub：ldr x16,#8; br x16; <hook>          ← 入口 B 跳到这
    //   [16..36) trampoline：原 4 条指令 + 单条 B target+16 → 给 orig 用（无 scratch 寄存器）
    {
        uint32_t stub[4] = {0};
        stub[0] = 0x58000050u;  // ldr x16, #8
        stub[1] = 0xD61F0200u;  // br  x16
        uint64_t hook_addr = reinterpret_cast<uint64_t>(hook);
        memcpy(&stub[2], &hook_addr, sizeof(hook_addr));
        memcpy(tramp, stub, sizeof(stub));

        uint32_t code[5] = {0};
        memcpy(code, insns, 16);
        code[4] = back_b;       // b target+16（直接 PC 相对；clobber 集为空）
        memcpy(reinterpret_cast<uint8_t*>(tramp) + 16, code, sizeof(code));

        __builtin___clear_cache(reinterpret_cast<char*>(tramp),
                                reinterpret_cast<char*>(tramp) + 36);
        if (PF_MPROTECT(tramp, page, PROT_READ | PROT_EXEC) != 0) {
            set_err("mprotect stub page R-X failed");
            munmap(tramp, page);
            return InstallResult::mprotect_failed;
        }
    }

    // 目标页取得写权限：保留原始 R/X，只加 W（XOM 页也只需 W，写完后按原权限还原）。
    if (PF_MPROTECT(reinterpret_cast<void*>(first_page), page, target_prot | PROT_WRITE) != 0) {
        set_err("mprotect target writable failed");
        munmap(tramp, page);
        return InstallResult::mprotect_failed;
    }
    g_info.pages_touched = 1;

    // ---- H-01：trampoline 已写/已同步/RX、目标页已可写，先 release 发布 orig，
    //            再原子安装入口补丁。此窗口内入口尚未 patch，没有线程能进入 hook。
    orig_out->store(reinterpret_cast<uint8_t*>(tramp) + 16, std::memory_order_release);
    // H-01 补充：显式 Store-Store 屏障（ARM64 上为 dmb ish）。release/acquire 只覆盖
    // “同一地址”的同步；入口补丁是通过**取指**被观察到的，不构成对 orig 的 acquire，
    // 因此这里用一个完整屏障把 orig 的可见性严格排在补丁之前。
    std::atomic_thread_fence(std::memory_order_seq_cst);
#ifdef PF_TEST_PUBLISH_BARRIER
    // 测试专用同步点：发布后、打补丁前（hooktest 用；生产构建不存在）
    pf_test_publish_barrier();
#endif

    // 4 字节对齐的单次 store 在 arm64 上是原子的；不会出现"半条指令"
    int32_t delta = static_cast<int32_t>((reinterpret_cast<intptr_t>(tramp) - static_cast<intptr_t>(t)) >> 2);
    uint32_t b = 0x14000000u | (static_cast<uint32_t>(delta) & 0x03FFFFFFu);
    __atomic_store_n(reinterpret_cast<uint32_t*>(t), b, __ATOMIC_SEQ_CST);
    g_info.patch_bytes = 4;
    __builtin___clear_cache(reinterpret_cast<char*>(t), reinterpret_cast<char*>(t) + 4);

    // ---- H-05：按原始权限恢复，并对 [t, t+16) 覆盖的每一页回读校验 ----
    //  * 不信任 mprotect 返回值：每次尝试后都读 /proc/self/maps 对比原始权限；
    //  * 有限重试（3 次，5 ms/10 ms 退避），不做无限循环；
    //  * 任一步失败都不清 orig、不释放 trampoline、不回滚入口（保持 Hook 生效事实）。
    auto verify_pages = [&](char* detail, size_t cap) -> bool {
        for (int i = 0; i < npages; ++i) {
            int mode = 0;
#ifdef PF_TEST_VERIFY_FAIL
            mode = pf_test_verify_fail_mode(i);
#endif
            if (mode == 1) { snprintf(detail, cap, "page[%d] maps unreadable", i); return false; }
            if (mode == 2) { snprintf(detail, cap, "page[%d] mapping missing", i); return false; }
            MappingInfo vm{};
            if (!mapping_of(fixes[i].base, &vm)) {
                snprintf(detail, cap, "page[%d] mapping missing", i);
                return false;
            }
            int actual = prot_of(vm.perms);
            if (mode == 3) actual ^= PROT_WRITE;   // 仅测试：模拟"返回值成功但实际权限不符"
            if (actual != fixes[i].prot) {
                char want[4] = {0}, got[4] = {0};
                perms_of_prot(fixes[i].prot, want, sizeof(want));
                perms_of_prot(actual, got, sizeof(got));
                snprintf(detail, cap, "page[%d] %s expected %s", i, got, want);
                return false;
            }
        }
        return true;
    };

    constexpr int kRestoreAttempts = 3;
    bool restored = false;
    char last_detail[96] = {0};
    for (int attempt = 1; attempt <= kRestoreAttempts && !restored; ++attempt) {
        if (attempt > 1) usleep(5000 * (attempt - 1));
        errno = 0;
        int rc = PF_MPROTECT(reinterpret_cast<void*>(first_page), page, target_prot);
        int saved_errno = errno;
        char detail[96] = {0};
        if (verify_pages(detail, sizeof(detail))) {
            restored = true;
            break;
        }
        if (rc != 0) {
            snprintf(last_detail, sizeof(last_detail), "mprotect rc=%d errno=%d; %s", rc,
                     saved_errno, detail);
        } else {
            snprintf(last_detail, sizeof(last_detail), "mprotect ok but %s", detail);
        }
        LOGW("hook restore attempt %d/%d failed: %s", attempt, kRestoreAttempts, last_detail);
    }
    g_info.restore_ok = restored;

    LOGI("hook %s: target=%p tramp=%p delta=%dKB patch=4B pages=1 perms=%s restore=%d",
         restored ? "ok" : "ACTIVE-BUT-RESTORE-FAILED", target, tramp, g_info.tramp_delta_kb,
         target_perms, restored ? 1 : 0);
    if (!restored) {
        char buf[96] = {0};
        snprintf(buf, sizeof(buf), "restore failed after %d attempts: %s", kRestoreAttempts,
                 last_detail);
        set_err(buf);
        return InstallResult::installed_restore_failed;
    }
    return InstallResult::ok;
}

}  // namespace pf
