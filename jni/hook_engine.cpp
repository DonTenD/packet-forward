#include "hook_engine.h"
#include "log.h"
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <sys/mman.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// 测试注入点（仅 hooktest 构建定义；生产构建下这些符号与分支都不存在）
// ---------------------------------------------------------------------------
#ifdef PF_TEST_PUBLISH_BARRIER
extern "C" void pf_test_publish_barrier(void);   // 仅 hooktest 构建存在
#endif

#ifdef PF_TEST_ENCODE_FAIL
// 仅 hooktest：1 = 强制“回跳 B 编码/自校验失败”，用于覆盖 fail-closed 路径（生产构建无此符号）
extern "C" int pf_test_encode_fail(void);
#endif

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

// ===========================================================================
// 诊断状态
// ===========================================================================
// g_info 保存“最近一次 hook_install 的结果”。它**不是**线程安全的：安装由单个线程
// 顺序执行（main_zygisk.cpp 的 capture_thread），这是既有契约，不是遗漏。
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
//
//   **判定顺序很重要**：LDRAA/LDRAB 的编码同时落在“单寄存器 LDR”白名单里
//   （0xF8200420 & 0x3B000000 == 0x38000000），所以必须先判 PAC 加载、再查白名单，
//   否则会把带认证的加载当成普通加载复制进 trampoline。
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
//
// 注意 `(i & 0x1F000000u) == 0x0A000000u` 的**实际**语义：该掩码只保留 bit[28:24]，
// 等于 0b01010 即整个 “logical (shifted register)” 组（AND/BIC/ORR/ORN/EOR/EON
// 及其 S 变体，32/64 位全含；`mov xD,xN` 是 `orr`、`orr w0,w1,w2` 也在其中）。
// 该组所有指令都不引用 PC、不写 LR，可安全复制。
inline bool is_allowlisted_copy(uint32_t i) {
    const uint32_t m23 = i & 0xFF800000u;
    // ADD/SUB (immediate) 32/64 位（SP 允许）
    if (m23 == 0x91000000u || m23 == 0x91800000u || m23 == 0xD1000000u || m23 == 0xD1800000u) return true;
    if (m23 == 0x11000000u || m23 == 0x11800000u || m23 == 0x51000000u || m23 == 0x51800000u) return true;
    // MOVZ / MOVN / MOVK（32/64）
    if (m23 == 0x52800000u || m23 == 0xD2800000u || m23 == 0x12800000u ||
        m23 == 0x92800000u || m23 == 0x72800000u || m23 == 0xF2800000u) return true;
    // 逻辑(移位寄存器)组（见上方注释；bit[28:24] == 0b01010）
    if ((i & 0x1F000000u) == 0x0A000000u) return true;
    // LDP/STP/STNP/LDNP（非 literal；向量变体同样无 PC 依赖）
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

// ===========================================================================
// 目标页快照（[target, target+16) 最多跨 2 页）
// ===========================================================================
constexpr int kMaxTargetPages = 2;

struct PagePerm {
    uintptr_t base = 0;
    int prot = 0;                 // 原始权限（只由 r/w/x 三位决定）
    bool readable = false;        // 原本可读；false = XOM 页（`--xp`）
    bool read_window = false;     // 是否已临时加过 R、待还原
    char perms[5] = {0};          // 原始 maps 权限串（仅用于日志）
};

struct TargetPages {
    PagePerm page[kMaxTargetPages];
    int count = 0;
};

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

// 步骤 2：逐页确认 [target, target+16) 覆盖的每一页存在且可读/可执行，并记录原始权限。
// 任一页拿不到 maps、越界、既不可读也不可执行 → fail-closed（target_unreadable）。
bool stat_target_pages(uintptr_t target, size_t page_size, TargetPages* out) {
    const uintptr_t first_page = target & ~(static_cast<uintptr_t>(page_size) - 1);
    const uintptr_t last_page = (target + 15) & ~(static_cast<uintptr_t>(page_size) - 1);
    out->count = (last_page == first_page) ? 1 : 2;

    for (int i = 0; i < out->count; ++i) {
        const uintptr_t base = first_page + static_cast<uintptr_t>(i) * page_size;
        if (base < first_page || base > UINTPTR_MAX - page_size) {
            set_err("page address overflow");
            return false;
        }
        MappingInfo m{};
        if (!mapping_of(base, &m) || m.end < base + page_size) {
            set_err(i == 0 ? "cannot stat target mapping (/proc/self/maps)"
                           : "second page of target is not mapped");
            return false;
        }
        PagePerm& p = out->page[i];
        p.base = base;
        p.prot = prot_of(m.perms);
        p.readable = (p.prot & PROT_READ) != 0;
        p.read_window = false;
        memcpy(p.perms, m.perms, sizeof(p.perms));
        if (!p.readable && (p.prot & PROT_EXEC) == 0) {
            set_err(i == 0 ? "target mapping is neither readable nor executable"
                           : "second page is neither readable nor executable");
            return false;
        }
    }
    if (out->page[0].prot == 0) {
        set_err("target mapping permissions unavailable");
        return false;
    }
    return true;
}

// 关闭临时读权限：逐页反序，每页最多 2 次尝试。返回是否全部还原成功。
//   * XOM 页“还原失败”是**不可回滚**的（mprotect 已被拒绝），只能上报；
//     这也是 mprotect_failed 的一个语义：Hook 未装，但页面可能残留可读。
bool close_read_window(TargetPages* pages, size_t page_size) {
    bool ok = true;
    for (int i = pages->count - 1; i >= 0; --i) {
        PagePerm& p = pages->page[i];
        if (!p.read_window) continue;
        bool restored = (PF_MPROTECT(reinterpret_cast<void*>(p.base), page_size, p.prot) == 0);
        if (!restored) {
            restored = (PF_MPROTECT(reinterpret_cast<void*>(p.base), page_size, p.prot) == 0);
        }
        if (restored) p.read_window = false;
        else ok = false;
    }
    return ok;
}

// 打开 XOM 页的临时读权限（只对原本不可读的页）。失败时回滚已打开的页并上报。
bool open_read_window(TargetPages* pages, size_t page_size) {
    for (int i = 0; i < pages->count; ++i) {
        PagePerm& p = pages->page[i];
        if (p.readable) continue;
        if (PF_MPROTECT(reinterpret_cast<void*>(p.base), page_size, p.prot | PROT_READ) != 0) {
            const bool rolled_back = close_read_window(pages, page_size);
            set_err(i == 0 ? "mprotect target readable failed"
                           : (rolled_back ? "mprotect second page readable failed"
                                          : "mprotect second page readable failed; rollback incomplete"));
            return false;
        }
        p.read_window = true;
    }
    return true;
}

// 步骤 4：4 条序言逐条判定。白名单之外一律拒绝（不做指令重定位）。
// 第 4 条是 RET/BR 时允许（trampoline 到此结束，回跳 B 成为不可达尾码）。
InstallResult check_prologue(const uint32_t prologue[4]) {
    for (int i = 0; i < 4; ++i) {
        const InsnVerdict v = hook_classify_insn(prologue[i]);
        if (v == InsnVerdict::safe) continue;
        if (v == InsnVerdict::terminal && i == 3) continue;
        char buf[96];
        snprintf(buf, sizeof(buf), "insn[%d]=0x%08x %s", i, prologue[i], hook_verdict_name(v));
        set_err(buf);
        if (v == InsnVerdict::pcrel) return InstallResult::pcrel_in_prologue;
        if (v == InsnVerdict::terminal) return InstallResult::short_function;   // 前 3 条内出现 RET/BR
        return InstallResult::unsupported_instruction;
    }
    return InstallResult::ok;
}

// ===========================================================================
// trampoline 页所有权
// ===========================================================================
// 三种状态必须区分清楚：
//   * 尚未提交（!committed）：任何失败返回都必须 munmap，否则会留下可执行页；
//   * 已提交（committed）  ：入口已（或即将无条件）patch，页面必须永久保留；
//   * degraded             ：Hook 已生效，页面同样必须保留 —— 不能因为返回错误就回收。
// 因此“提交”点被显式放在**发布 orig 之前**：一旦 orig 可能被回调读到，页就不能再释放。
struct TrampolinePage {
    void* base = MAP_FAILED;
    size_t size = 0;
    bool committed = false;

    TrampolinePage() = default;
    TrampolinePage(const TrampolinePage&) = delete;
    TrampolinePage& operator=(const TrampolinePage&) = delete;

    ~TrampolinePage() {
        if (base != MAP_FAILED && !committed) munmap(base, size);
    }

    uint8_t* bytes() const { return reinterpret_cast<uint8_t*>(base); }
    void commit() { committed = true; }

    // 步骤 5：在 target 的 ±128 MiB 内分配一页（入口 B 的 imm26 只能跳这么远）。
    //   libil2cpp 自己就占 ~132MB，普通 mmap(hint) 经常落不进范围，
    //   再用 MAP_FIXED_NOREPLACE 做页级扫描兜底。
    //
    // [P1.5 / FIX-A] 段 2 的搜索步长由固定 64 KiB 改为 **page_size**。
    //   原因（P1.4）：实测目标 ±128 MiB 窗口内 99.77% 已被映射（空闲仅 ~0.6 MB），
    //   64 KiB 步长会系统性跳过「未被覆盖的 16 KiB 页」，导致偶发 no_trampoline_range。
    //   安全边界**未放宽**：kMaxDelta / in_range() / MAP_FIXED_NOREPLACE / 权限策略均不变。
    bool allocate_near(uintptr_t target, size_t page_size) {
        // page_size 必须是 2 的幂，否则下面的掩码与步进都不成立（调用方已校验非 0，这里再兜底）。
        if (page_size == 0 || (page_size & (page_size - 1)) != 0) {
            set_err("bad page size");
            return false;
        }
        const uintptr_t page_base = target & ~(static_cast<uintptr_t>(page_size) - 1);
        const intptr_t kMaxDelta = 128 * 1024 * 1024 - static_cast<intptr_t>(page_size);

        auto in_range = [&](void* p) {
            const intptr_t diff = reinterpret_cast<intptr_t>(p) - static_cast<intptr_t>(target);
            return diff > -kMaxDelta && diff < kMaxDelta && (diff & 3) == 0;
        };

        int pass1_tries = 0, pass2_tries = 0;

        for (int i = 1; i <= 64 && base == MAP_FAILED; ++i) {
            const intptr_t delta = static_cast<intptr_t>(i) * 2 * 1024 * 1024;
            for (int sign = -1; sign <= 1 && base == MAP_FAILED; sign += 2) {
                if (sign < 0 && static_cast<intptr_t>(page_base) < delta) continue;
                ++pass1_tries;
                void* hint = reinterpret_cast<void*>(static_cast<intptr_t>(page_base) + sign * delta);
                void* p = mmap(hint, page_size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p == MAP_FAILED) continue;
                if (in_range(p)) base = p;
                else munmap(p, page_size);
            }
        }
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
        // [P1.5 / FIX-A] off 步进 = page_size（而非 64 KiB），每页都试；
        //   want 始终页对齐（page_base 己对齐，off 为 page_size 整数倍）。
        for (intptr_t off = static_cast<intptr_t>(page_size);
             base == MAP_FAILED && off <= kMaxDelta; off += static_cast<intptr_t>(page_size)) {
            for (int sign = -1; sign <= 1 && base == MAP_FAILED; sign += 2) {
                ++pass2_tries;
                const intptr_t want = static_cast<intptr_t>(page_base) + sign * off;
                if (want <= 0) continue;
                void* p = mmap(reinterpret_cast<void*>(want), page_size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
                if (p == MAP_FAILED || p != reinterpret_cast<void*>(want)) {
                    if (p != MAP_FAILED) munmap(p, page_size);
                    continue;
                }
                if (in_range(p)) {
                    base = p;
                } else {
                    // 仍保留 munmap：万一未来 kMaxDelta/步长变更导致越界，也不泄漏。
                    munmap(p, page_size);
                }
            }
        }
        // [P1.5] 失败诊断（仅失败时记录一次，不在循环内打印）：不涉 payload。
        g_info.tramp_search_target = target;
        g_info.tramp_search_page_size = static_cast<uint32_t>(page_size);
        g_info.tramp_search_lo = static_cast<uintptr_t>(static_cast<intptr_t>(page_base) - kMaxDelta);
        g_info.tramp_search_hi = static_cast<uintptr_t>(static_cast<intptr_t>(page_base) + kMaxDelta);
        g_info.tramp_tries_pass1 = pass1_tries;
        g_info.tramp_tries_pass2 = pass2_tries;

        if (base == MAP_FAILED) {
            set_err("no trampoline within +/-128MB");
            return false;
        }
        size = page_size;
        g_info.tramp_delta_kb =
            static_cast<int32_t>((reinterpret_cast<intptr_t>(base) - static_cast<intptr_t>(target)) / 1024);
        return true;
    }
};

// 步骤 6a：回跳 `B`（tramp+32 → target+16）+ 独立解码回验。
// 失败必须在写页/发布/打补丁之前发生（fail-closed）。
bool encode_back_jump(uintptr_t target, const uint8_t* tramp, uint32_t* out) {
    const uintptr_t back_pc = reinterpret_cast<uintptr_t>(tramp) + 32;
    uint32_t insn = 0;
    if (!hook_encode_b(back_pc, target + 16, &insn)) return false;
    uintptr_t decoded = 0;
    if (!hook_decode_b(back_pc, insn, &decoded) || decoded != target + 16) return false;
#ifdef PF_TEST_ENCODE_FAIL
    if (pf_test_encode_fail()) return false;   // 仅 hooktest：强制失败路径
#endif
    *out = insn;
    return true;
}

// 步骤 6b：写 trampoline 内容
//   [0..16)  远跳 stub：ldr x16,#8; br x16; <hook>     ← 入口 B 跳到这里
//   [16..36) 原 4 条指令 + 单条 `B target+16`          ← 给 orig 用（无 scratch 寄存器）
void build_trampoline(uint8_t* tramp, const uint32_t prologue[4], uint32_t back_jump, void* hook) {
    uint32_t stub[4] = {0};
    stub[0] = 0x58000050u;   // ldr x16, #8
    stub[1] = 0xD61F0200u;   // br  x16
    uint64_t hook_addr = reinterpret_cast<uint64_t>(hook);
    memcpy(&stub[2], &hook_addr, sizeof(hook_addr));
    memcpy(tramp, stub, sizeof(stub));

    uint32_t code[5] = {0};
    memcpy(code, prologue, 16);
    code[4] = back_jump;     // b target+16（直接 PC 相对；clobber 集为空）
    memcpy(tramp + 16, code, sizeof(code));
}

// ===========================================================================
// 步骤 11：目标页权限恢复 + maps 回读校验
// ===========================================================================
constexpr int kRestoreAttempts = 3;

// 逐页回读 /proc/self/maps，与实际记录的原权限比对。
// 不信任 mprotect 返回值：即使 rc==0 也可能没生效（测试用例 [10] A 就是这种注入）。
bool verify_target_perms(const TargetPages& pages, char* detail, size_t cap) {
    for (int i = 0; i < pages.count; ++i) {
        int injected = 0;
#ifdef PF_TEST_VERIFY_FAIL
        injected = pf_test_verify_fail_mode(i);
#endif
        if (injected == 1) { snprintf(detail, cap, "page[%d] maps unreadable", i); return false; }
        if (injected == 2) { snprintf(detail, cap, "page[%d] mapping missing", i); return false; }
        MappingInfo m{};
        if (!mapping_of(pages.page[i].base, &m)) {
            snprintf(detail, cap, "page[%d] mapping missing", i);
            return false;
        }
        int actual = prot_of(m.perms);
        if (injected == 3) actual ^= PROT_WRITE;   // 仅测试：模拟“返回值成功但实际权限不符”
        if (actual != pages.page[i].prot) {
            char want[4] = {0}, got[4] = {0};
            perms_of_prot(pages.page[i].prot, want, sizeof(want));
            perms_of_prot(actual, got, sizeof(got));
            snprintf(detail, cap, "page[%d] %s expected %s", i, got, want);
            return false;
        }
    }
    return true;
}

// 只对**被加过 W 的第 0 页**做 mprotect（写权限只在第 0 页上给过）；校验覆盖两页。
// 第 1 页在读完原始指令后就已还原，这里再校验一次可捕获注入/竞态；不一致时同样降到 degraded。
bool restore_target_prot_and_verify(const TargetPages& pages, size_t page_size, int target_prot,
                                    char* last_detail, size_t detail_cap) {
    for (int attempt = 1; attempt <= kRestoreAttempts; ++attempt) {
        if (attempt > 1) usleep(5000 * (attempt - 1));
        errno = 0;
        const int rc = PF_MPROTECT(reinterpret_cast<void*>(pages.page[0].base), page_size, target_prot);
        const int saved_errno = errno;
        char detail[96] = {0};
        if (verify_target_perms(pages, detail, sizeof(detail))) return true;
        if (rc != 0) {
            snprintf(last_detail, detail_cap, "mprotect rc=%d errno=%d; %s", rc, saved_errno, detail);
        } else {
            snprintf(last_detail, detail_cap, "mprotect ok but %s", detail);
        }
        LOGW("hook restore attempt %d/%d failed: %s", attempt, kRestoreAttempts, last_detail);
    }
    return false;
}

}  // namespace

// ---------------------------------------------------------------------------
// 安装入口
//   1 参数/对齐/Bounds 预检      2 目标页快照        3 读原始 16 字节（XOM 加读窗口）
//   4 指令安全检查               5 近邻页分配        6 编码两条 B + 构建 trampoline
//   7 trampoline 置 R-X + 同步   8 目标页 +W         9 发布 orig
//  10 提交入口补丁（不可逆）    11 目标页权限恢复+校验   12 结果
// 提交点在第 10 步：此前失败一律可回滚（munmap + 不发布 orig + 不改入口）；
// 此后失败只能进入 installed_restore_failed（Hook 已生效，保留原事实）。
// ---------------------------------------------------------------------------
InstallResult hook_install(void* target, void* hook, std::atomic<void*>* orig_out, const Bounds* bounds) {
    g_info = HookInfo{};

    // ---- 1. 参数与地址预检 ------------------------------------------------
    if (!target || !hook || !orig_out) { set_err("null arg"); return InstallResult::bad_args; }
    const uintptr_t target_addr = reinterpret_cast<uintptr_t>(target);
    if (target_addr & 0x3) { set_err("target not 4-byte aligned"); return InstallResult::bad_args; }
    if (!bounds || !bounds->valid()) { set_err("no exec bounds"); return InstallResult::out_of_bounds; }
    if (!in_bounds(bounds, target_addr, 16)) {
        set_err("target+16 outside exec range");
        return InstallResult::out_of_bounds;
    }
    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    if (page_size == 0) { set_err("sysconf(_SC_PAGESIZE) failed"); return InstallResult::bad_args; }

    // ---- 2. 目标页快照（maps + 原始权限；含 XOM 判定）---------------------
    TargetPages pages;
    if (!stat_target_pages(target_addr, page_size, &pages)) return InstallResult::target_unreadable;
    const int target_prot = pages.page[0].prot;

    // ---- 3. 读原始 16 字节（XOM 页临时加 R，读完立即按原权限还原）---------
    if (!open_read_window(&pages, page_size)) return InstallResult::mprotect_failed;
    uint32_t prologue[4];
    memcpy(prologue, target, sizeof(prologue));
    if (!close_read_window(&pages, page_size)) {
        set_err("restore target perms after read failed");
        return InstallResult::mprotect_failed;
    }

    // ---- 4. 指令安全检查（白名单 + 显式拒绝；不做重定位）------------------
    const InstallResult verdict = check_prologue(prologue);
    if (verdict != InstallResult::ok) return verdict;

    // ---- 5. 近邻 trampoline 页 -------------------------------------------
    TrampolinePage tramp_page;
    if (!tramp_page.allocate_near(target_addr, page_size)) return InstallResult::no_trampoline_range;

    // ---- 6. 先算出两条 `B`（含独立解码回验），再写页 ----------------------
    // 两条分支指令都在写页之前算好：任何编码失败都发生在“页面可写 / 已发布 / 已打补丁”之前。
    uint32_t back_jump = 0;
    if (!encode_back_jump(target_addr, tramp_page.bytes(), &back_jump)) {
        set_err("back-jump B out of range");
        return InstallResult::no_trampoline_range;      // tramp_page 析构自动 munmap
    }
    uint32_t entry_branch = 0;
    // 入口 B 复用同一编码器（含解码回验）：与回跳只有一条已被单测覆盖的实现路径。
    // 该分支不可达 —— allocate_near 已保证 |tramp - target| < 128MiB - page 且 4 字节对齐。
    if (!hook_encode_b(target_addr, reinterpret_cast<uintptr_t>(tramp_page.base), &entry_branch)) {
        set_err("entry-jump B out of range");
        return InstallResult::no_trampoline_range;
    }

    build_trampoline(tramp_page.bytes(), prologue, back_jump, hook);

    // ---- 7. trampoline 置 R-X 并同步 I-cache ------------------------------
    // 顺序：先写内容（页面当前为 RW）→ 清 D-cache/I-cache → 再置 R-X。
    // 其它线程此时还看不到这页（入口尚未 patch），因此不存在“执行到半成品”的窗口。
    __builtin___clear_cache(reinterpret_cast<char*>(tramp_page.base),
                            reinterpret_cast<char*>(tramp_page.base) + 36);
    if (PF_MPROTECT(tramp_page.base, page_size, PROT_READ | PROT_EXEC) != 0) {
        set_err("mprotect stub page R-X failed");
        return InstallResult::mprotect_failed;
    }

    // ---- 8. 目标页取得写权限：保留原始 R/X，只加 W（XOM 页也只需 W）------
    if (PF_MPROTECT(reinterpret_cast<void*>(pages.page[0].base), page_size, target_prot | PROT_WRITE) != 0) {
        set_err("mprotect target writable failed");
        return InstallResult::mprotect_failed;
    }
    g_info.pages_touched = 1;   // 只对第 0 页加过 W（XOM 临时加读不计入）

    // ---- 9. 发布 orig（release）；提交 trampoline 所有权；显式全屏障 ------
    // trampoline 已写/已同步/R-X、目标页已可写：此刻之后 trampoline 不可再回收。
    tramp_page.commit();
    orig_out->store(reinterpret_cast<uint8_t*>(tramp_page.base) + 16, std::memory_order_release);
    // H-01 补充：显式 Store-Store 屏障（ARM64 上为 dmb ish）。release/acquire 只覆盖
    // “同一地址”的同步；入口补丁是通过**取指**被观察到的，不构成对 orig 的 acquire，
    // 因此这里用一个完整屏障把 orig 的可见性严格排在补丁之前。
    std::atomic_thread_fence(std::memory_order_seq_cst);
#ifdef PF_TEST_PUBLISH_BARRIER
    // 测试专用同步点：发布后、打补丁前（hooktest 用；生产构建不存在）
    pf_test_publish_barrier();
#endif

    // ---- 10. 提交入口补丁（不可逆）---------------------------------------
    // 4 字节对齐的单次 store 在 arm64 上是原子的；不会出现"半条指令"。
    // 只替换 1 条指令、target+4..target+16 保持不变，因此并发执行者要么执行旧指令、
    // 要么跳到已就绪的 stub，不存在撕裂状态（详见 docs/audit/HOOK_ENGINE_SECURITY_REFACTOR.md §3A）。
    __atomic_store_n(reinterpret_cast<uint32_t*>(target_addr), entry_branch, __ATOMIC_SEQ_CST);
    g_info.patch_bytes = 4;
    __builtin___clear_cache(reinterpret_cast<char*>(target_addr),
                            reinterpret_cast<char*>(target_addr) + 4);

    // ---- 11. 按原始权限恢复 + 回读校验（不信任 mprotect 返回值）-----------
    char last_detail[96] = {0};
    const bool restored = restore_target_prot_and_verify(pages, page_size, target_prot,
                                                         last_detail, sizeof(last_detail));
    g_info.restore_ok = restored;

    LOGI("hook %s: target=%p tramp=%p delta=%dKB patch=4B pages=1 perms=%s restore=%d",
         restored ? "ok" : "ACTIVE-BUT-RESTORE-FAILED", target, tramp_page.base,
         g_info.tramp_delta_kb, pages.page[0].perms, restored ? 1 : 0);

    // ---- 12. 结果：Hook 已生效但权限未恢复 → degraded（不回滚、不清 orig）-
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
