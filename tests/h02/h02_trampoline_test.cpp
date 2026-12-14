// H-02 独立验证程序（只读审计用；不修改生产实现）
//
// 直接链接生产 jni/hook_engine.cpp，安装到本文件手工编写的目标函数上，
// 用运行时观察到的 trampoline 字节 + 行为差异作为证据。
//
//   [1] 序言写 x16 后继续使用      —— 预期暴露 trampoline 回跳 veneer 覆盖 x16
//   [2] 序言写 x17 后继续使用      —— 预期正确（veneer 不用 x17）
//   [3] 序言置 NZCV 后继续使用     —— 预期正确（ldr/br 不改 NZCV）
//   [4] 序言取 SP 值后继续使用     —— 预期正确（veneer 不改 SP）
//   [5] 第 5 条指令（回跳目标）只执行一次
//   [6] 第 4 条为 RET（terminal@3）—— 预期正确返回
//   [7] 入口含 ADRP               —— 预期 fail-closed（pcrel_in_prologue）
//   [8] 入口含未知指令            —— 预期 fail-closed（unsupported_instruction）
//   [9] 多次 + 并发调用 trampoline
//
// 退出码：0 = 全部符合预期；2 = 至少一项不符合（[1] 失败即生产缺陷证据）。

#include "hook_engine.h"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <ucontext.h>
#include <unistd.h>

// 故障定位：打印 si_addr / PC / SP，便于区分“测试夹具问题”与生产缺陷
static void fault_handler(int sig, siginfo_t* si, void* uc) {
    ucontext_t* u = static_cast<ucontext_t*>(uc);
    unsigned long pc = 0, sp = 0;
    int n = 0;
    if (u) {
        pc = static_cast<unsigned long>(u->uc_mcontext.pc);
        sp = static_cast<unsigned long>(u->uc_mcontext.sp);
    }
    char buf[512];
    if (u) {
        n = snprintf(buf, sizeof(buf),
            "SIG%d code=%d si_addr=%p pc=%#lx sp=%#lx x0=%#lx x1=%#lx x8=%#lx x9=%#lx x16=%#lx x17=%#lx x29=%#lx x30=%#lx\n",
            sig, si ? si->si_code : -1, si ? si->si_addr : nullptr, pc, sp,
            (unsigned long)u->uc_mcontext.regs[0], (unsigned long)u->uc_mcontext.regs[1],
            (unsigned long)u->uc_mcontext.regs[8], (unsigned long)u->uc_mcontext.regs[9],
            (unsigned long)u->uc_mcontext.regs[16], (unsigned long)u->uc_mcontext.regs[17],
            (unsigned long)u->uc_mcontext.regs[29], (unsigned long)u->uc_mcontext.regs[30]);
    } else {
        n = snprintf(buf, sizeof(buf), "SIG%d si_addr=%p no-ucontext\n", sig, si ? si->si_addr : nullptr);
    }
    if (n > 0) write(1, buf, static_cast<size_t>(n));
    _exit(128 + sig);
}

static int g_fail = 0;
#define CHECK(c, fmt, ...)                                                        \
    do {                                                                          \
        if (!(c)) { printf("  FAIL(line %d): " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

// --------------------------------------------------------------------------
// 手工目标函数：前 4 条指令（16 B）必须全部落在 hook_engine 白名单内
// --------------------------------------------------------------------------
extern "C" long h02_x16(long a, long b);
extern "C" long h02_x17(long a, long b);
extern "C" long h02_nzcv(long a);
extern "C" long h02_sp(long a, long* out_sp);
extern "C" long h02_counter(long* ctr);
extern "C" long h02_shortret(void);
extern "C" long h02_pcrel(long a);
extern "C" long h02_unknown(long a, long b);
extern "C" long h02_many(long a);
extern "C" long h02_entryprobe(long a, unsigned long out[2]);
extern "C" long h02_typical(long a);

asm(
    ".text\n"
    ".p2align 2\n"

    // ---- [1] x16：copied 序言写 x16，第 5 条指令（回跳后）使用 x16 ----
    ".globl h02_x16\n.type h02_x16, %function\n"
    "h02_x16:\n"
    "  sub  sp, sp, #0x30\n"          // 0: allowlisted
    "  mov  x16, x0\n"                // 1: allowlisted（ORR x16,xzr,x0）
    "  stp  x29, x30, [sp, #0x10]\n"  // 2: allowlisted
    "  str  x0, [sp, #0x20]\n"        // 3: allowlisted（不碰 callee-saved）
    "  add  x0, x16, x1\n"            // 4: 回跳目标（不被复制）
    "  ldp  x29, x30, [sp, #0x10]\n"
    "  add  sp, sp, #0x30\n"
    "  ret\n"
    ".size h02_x16, .-h02_x16\n"

    // ---- [2] x17：结构同上，但使用 x17 ----
    ".globl h02_x17\n.type h02_x17, %function\n"
    "h02_x17:\n"
    "  sub  sp, sp, #0x30\n"
    "  mov  x17, x0\n"
    "  stp  x29, x30, [sp, #0x10]\n"
    "  str  x0, [sp, #0x20]\n"
    "  add  x0, x17, x1\n"
    "  ldp  x29, x30, [sp, #0x10]\n"
    "  add  sp, sp, #0x30\n"
    "  ret\n"
    ".size h02_x17, .-h02_x17\n"

    // ---- [3] NZCV：copied 序言用 ANDS 置标志，第 5 条指令用 CSET 读标志 ----
    ".globl h02_nzcv\n.type h02_nzcv, %function\n"
    "h02_nzcv:\n"
    "  sub  sp, sp, #0x30\n"
    "  ands x0, x0, x0\n"             // 置 Z（不碰 x17，也不碰 callee-saved）
    "  stp  x29, x30, [sp, #0x10]\n"
    "  nop\n"
    "  cset x0, eq\n"                 // 回跳目标：读 Z
    "  ldp  x29, x30, [sp, #0x10]\n"
    "  add  sp, sp, #0x30\n"
    "  ret\n"
    ".size h02_nzcv, .-h02_nzcv\n"

    // ---- [4] SP：copied 序言把 SP 存到 *out_sp ----
    ".globl h02_sp\n.type h02_sp, %function\n"
    "h02_sp:\n"
    "  sub  sp, sp, #0x30\n"
    "  stp  x29, x30, [sp, #0x10]\n"
    "  str  x0, [sp, #0x20]\n"
    "  add  x2, sp, #0\n"             // mov x2, sp（allowlisted ADD imm）
    "  str  x2, [x1]\n"               // 回跳目标
    "  mov  x0, #0\n"
    "  ldp  x29, x30, [sp, #0x10]\n"
    "  add  sp, sp, #0x30\n"
    "  ret\n"
    ".size h02_sp, .-h02_sp\n"

    // ---- [5] 计数：copied 序言自增 *ctr，回跳目标返回新值 ----
    ".globl h02_counter\n.type h02_counter, %function\n"
    "h02_counter:\n"
    "  sub  sp, sp, #0x20\n"
    "  ldr  x2, [x0]\n"
    "  add  x2, x2, #1\n"
    "  str  x2, [x0]\n"
    "  ldr  x2, [x0]\n"               // 回跳目标
    "  mov  x0, x2\n"
    "  add  sp, sp, #0x20\n"
    "  ret\n"
    ".size h02_counter, .-h02_counter\n"

    // ---- [6] 第 4 条即 RET ----
    ".globl h02_shortret\n.type h02_shortret, %function\n"
    "h02_shortret:\n"
    "  mov  x0, #7\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size h02_shortret, .-h02_shortret\n"

    // ---- [7] 入口含 ADRP（必须在读/写目标前被拒绝）----
    ".globl h02_pcrel\n.type h02_pcrel, %function\n"
    "h02_pcrel:\n"
    "  adrp x0, 0\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size h02_pcrel, .-h02_pcrel\n"

    // ---- [8] 入口含未知指令（UDIV 不在白名单）----
    ".globl h02_unknown\n.type h02_unknown, %function\n"
    "h02_unknown:\n"
    "  udiv x0, x0, x1\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size h02_unknown, .-h02_unknown\n"

    // ---- [9] 并发调用：x17 路径，返回 a+5 ----
    ".globl h02_many\n.type h02_many, %function\n"
    "h02_many:\n"
    "  mov  x17, x0\n"
    "  add  x0, x17, #5\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"                          // 回跳目标（第 4 条，不被复制也不被检查）
    ".size h02_many, .-h02_many\n"

    // ---- [10] 入口路径观察：设置 x16/x17 后调用已 hook 的函数 ----
    ".globl h02_entryprobe\n.type h02_entryprobe, %function\n"
    "h02_entryprobe:\n"
    "  stp  x29, x30, [sp, #-16]!\n"
    "  mov  x16, #0x1111\n"
    "  mov  x17, #0x2222\n"
    "  bl   h02_shortret\n"
    "  stp  x16, x17, [x1]\n"
    "  ldp  x29, x30, [sp], #16\n"
    "  ret\n"
    ".size h02_entryprobe, .-h02_entryprobe\n"

    // ---- [11] 典型 prologue（pre-index STP + frame pointer）----
    ".globl h02_typical\n.type h02_typical, %function\n"
    "h02_typical:\n"
    "  stp  x29, x30, [sp, #-0x20]!\n"
    "  mov  x29, sp\n"
    "  str  w0, [sp, #0x10]\n"
    "  ldr  w0, [sp, #0x10]\n"
    "  add  w0, w0, #3\n"             // 回跳目标
    "  ldp  x29, x30, [sp], #0x20\n"
    "  ret\n"
    ".size h02_typical, .-h02_typical\n"
);

// --------------------------------------------------------------------------
// Hook 函数（普通 C++ 函数，经 stub 的 br 进入）
// --------------------------------------------------------------------------
static std::atomic<void*> g_x16_orig{nullptr};
static std::atomic<void*> g_x17_orig{nullptr};
static std::atomic<void*> g_nzcv_orig{nullptr};
static std::atomic<void*> g_sp_orig{nullptr};
static std::atomic<void*> g_ctr_orig{nullptr};
static std::atomic<void*> g_ret_orig{nullptr};
static std::atomic<void*> g_many_orig{nullptr};
static std::atomic<void*> g_typ_orig{nullptr};

extern "C" long hook_x16(long a, long b) {
    auto f = reinterpret_cast<long (*)(long, long)>(g_x16_orig.load(std::memory_order_acquire));
    return f(a, b);
}
extern "C" long hook_x17(long a, long b) {
    auto f = reinterpret_cast<long (*)(long, long)>(g_x17_orig.load(std::memory_order_acquire));
    return f(a, b);
}
extern "C" long hook_nzcv(long a) {
    auto f = reinterpret_cast<long (*)(long)>(g_nzcv_orig.load(std::memory_order_acquire));
    return f(a);
}
extern "C" long hook_sp(long a, long* out) {
    auto f = reinterpret_cast<long (*)(long, long*)>(g_sp_orig.load(std::memory_order_acquire));
    return f(a, out);
}
extern "C" long hook_ctr(long* c) {
    auto f = reinterpret_cast<long (*)(long*)>(g_ctr_orig.load(std::memory_order_acquire));
    return f(c);
}
extern "C" long hook_ret() {
    auto f = reinterpret_cast<long (*)()>(g_ret_orig.load(std::memory_order_acquire));
    return f();
}
extern "C" long hook_many(long a) {
    auto f = reinterpret_cast<long (*)(long)>(g_many_orig.load(std::memory_order_acquire));
    return f(a);
}
extern "C" long hook_typ(long a) {
    auto f = reinterpret_cast<long (*)(long)>(g_typ_orig.load(std::memory_order_acquire));
    return f(a);
}

// --------------------------------------------------------------------------
// 工具
// --------------------------------------------------------------------------
static bool exec_range_containing(void* p, pf::Bounds* out) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    uintptr_t want = reinterpret_cast<uintptr_t>(p);
    while (fgets(line, sizeof(line), f)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (want < lo || want >= hi) continue;
        out->begin = (perms[2] == 'x') ? lo : 0;
        out->end = hi;
        fclose(f);
        return out->valid();
    }
    fclose(f);
    return false;
}

static void dump_words(const char* tag, const void* p, int n) {
    uint32_t w[16] = {0};
    memcpy(w, p, static_cast<size_t>(n) * 4);
    printf("      %s @%p:", tag, p);
    for (int i = 0; i < n; ++i) printf(" %08x", w[i]);
    printf("\n");
}

// 安装并检查入口 4 条指令确实全部被判为 safe（保证测试前置条件成立）
static bool install_checked(const char* name, void* target, void* hook,
                            std::atomic<void*>* slot) {
    uint32_t insns[4];
    memcpy(insns, target, 16);
    for (int i = 0; i < 4; ++i) {
        pf::InsnVerdict v = pf::hook_classify_insn(insns[i]);
        if (v != pf::InsnVerdict::safe && !(v == pf::InsnVerdict::terminal && i == 3)) {
            printf("  前置条件不成立：%s insn[%d]=0x%08x -> %s\n", name, i, insns[i],
                   pf::hook_verdict_name(v));
            return false;
        }
    }
    pf::Bounds b{};
    if (!exec_range_containing(target, &b)) {
        printf("  拿不到 %s 的可执行范围\n", name);
        return false;
    }
    pf::InstallResult r = pf::hook_install(target, hook, slot, &b);
    if (r != pf::InstallResult::ok) {
        printf("  安装 %s 失败: %s\n", name, pf::hook_result_name(r));
        return false;
    }
    return true;
}

// --------------------------------------------------------------------------
// [1] x16 覆盖（核心）
// --------------------------------------------------------------------------
static void test_x16() {
    printf("[1] 序言写 x16，回跳目标继续使用 x16\n");
    uint32_t before[4];
    memcpy(before, (void*)h02_x16, 16);
    long un = h02_x16(5, 7);
    printf("      unhooked h02_x16(5,7) = %ld（期望 12）\n", un);
    CHECK(un == 12, "基线不正确: %ld", un);

    if (!install_checked("h02_x16", (void*)h02_x16, (void*)&hook_x16, &g_x16_orig)) return;
    void* orig = g_x16_orig.load(std::memory_order_acquire);
    CHECK(orig != nullptr, "orig 未发布");

    // 运行时证据：stub 与 trampoline 的实际字节（H-02 修复后：4 条原指令 + 单条 B）
    dump_words("stub  [0..16)", reinterpret_cast<uint8_t*>(orig) - 16, 4);
    dump_words("tramp [16..36)", orig, 5);
    CHECK(memcmp(orig, before, 16) == 0, "trampoline 前 16 B 与原指令不一致");
    uint32_t tw[5] = {0};
    memcpy(tw, orig, sizeof(tw));
    CHECK((tw[4] & 0xFC000000u) == 0x14000000u, "回跳应为 B，实际 0x%08x", tw[4]);
    CHECK(tw[4] != 0x58000050u && tw[4] != 0xD61F0200u, "不得残留 ldr x16 / br x16");
    uintptr_t bdec = 0;
    CHECK(pf::hook_decode_b(reinterpret_cast<uintptr_t>(orig) + 16, tw[4], &bdec) &&
              bdec == reinterpret_cast<uintptr_t>(h02_x16) + 16,
          "B 解码目标应为 target+16，实际 %p", (void*)bdec);
    uint32_t tail[3] = {0};
    memcpy(tail, reinterpret_cast<uint8_t*>(orig) + sizeof(tw), sizeof(tail));
    CHECK(tail[0] == 0 && tail[1] == 0 && tail[2] == 0, "旧 ldr/br/literal 区域应为 0（已移除）");
    printf("      tramp 回跳: 单条 B=0x%08x -> %p（target+16=%p）；无 ldr/br、无 literal\n",
           tw[4], (void*)bdec, (void*)((uint8_t*)h02_x16 + 16));

    // 入口补丁：单条 B 跳到 stub（= orig-16）
    uint32_t entry = 0;
    memcpy(&entry, (void*)h02_x16, 4);
    int32_t imm26 = static_cast<int32_t>(entry & 0x03FFFFFFu);
    if (imm26 & 0x02000000) imm26 |= ~0x03FFFFFF;   // 符号扩展
    void* btarget = reinterpret_cast<uint8_t*>(h02_x16) + static_cast<intptr_t>(imm26) * 4;
    printf("      entry patch: 0x%08x -> B %+ld B -> %p（stub=%p）\n", entry,
           static_cast<long>(imm26) * 4, btarget, reinterpret_cast<uint8_t*>(orig) - 16);
    CHECK((entry & 0xFC000000u) == 0x14000000u, "入口补丁不是 B: 0x%08x", entry);
    CHECK(btarget == reinterpret_cast<uint8_t*>(orig) - 16, "入口 B 目标不是 stub");

    long hooked = h02_x16(5, 7);
    printf("      hooked   h02_x16(5,7) = %ld（语义应为 12）\n", hooked);
    CHECK(hooked == 12, "x16 被 trampoline veneer 覆盖：期望 12，实际 %ld（差值=%ld）",
          hooked, hooked - 12);
}

// --------------------------------------------------------------------------
// [2] x17 不受影响
// --------------------------------------------------------------------------
static void test_x17() {
    printf("[2] 序言写 x17，回跳目标继续使用 x17\n");
    long un = h02_x17(5, 7);
    CHECK(un == 12, "基线不正确: %ld", un);
    if (!install_checked("h02_x17", (void*)h02_x17, (void*)&hook_x17, &g_x17_orig)) return;
    long hooked = h02_x17(5, 7);
    printf("      unhooked=%ld hooked=%ld\n", un, hooked);
    CHECK(hooked == 12, "x17 语义被破坏: %ld", hooked);
}

// --------------------------------------------------------------------------
// [3] NZCV 不受影响
// --------------------------------------------------------------------------
static void test_nzcv() {
    printf("[3] copied 序言置 NZCV，回跳目标读 NZCV\n");
    long un = h02_nzcv(0);
    CHECK(un == 1, "基线不正确: %ld", un);
    if (!install_checked("h02_nzcv", (void*)h02_nzcv, (void*)&hook_nzcv, &g_nzcv_orig)) return;
    long hooked = h02_nzcv(0);
    printf("      unhooked=%ld hooked=%ld（CSET EQ）\n", un, hooked);
    CHECK(hooked == 1, "NZCV 被 trampoline 改变: %ld", hooked);
}

// --------------------------------------------------------------------------
// [4] SP 不变
// --------------------------------------------------------------------------
static void test_sp() {
    printf("[4] copied 序言记录 SP，回跳后取值比较\n");
    long sp_un = 0, sp_hooked = 0;
    h02_sp(0, &sp_un);
    if (!install_checked("h02_sp", (void*)h02_sp, (void*)&hook_sp, &g_sp_orig)) return;
    h02_sp(0, &sp_hooked);
    printf("      SP_unhooked=%#lx SP_hooked=%#lx diff=%ld  align16=%d\n",
           (unsigned long)sp_un, (unsigned long)sp_hooked, sp_hooked - sp_un,
           (int)((sp_hooked & 15) == 0));
    CHECK(sp_un == sp_hooked, "trampoline 改变了 SP: %ld", sp_hooked - sp_un);
    CHECK((sp_hooked & 15) == 0, "SP 未按 ABI 16 字节对齐: %#lx", (unsigned long)sp_hooked);
}

// --------------------------------------------------------------------------
// [5] 回跳目标只执行一次（无跳过/无重复）
// --------------------------------------------------------------------------
static void test_counter() {
    printf("[5] copied 序言自增 + 回跳目标读取（检查不重复/不跳过）\n");
    long ctr = 0;
    long a = h02_counter(&ctr);
    CHECK(a == 1 && ctr == 1, "基线: a=%ld ctr=%ld", a, ctr);
    if (!install_checked("h02_counter", (void*)h02_counter, (void*)&hook_ctr, &g_ctr_orig)) return;
    long r1 = h02_counter(&ctr);
    long r2 = h02_counter(&ctr);
    long r3 = h02_counter(&ctr);
    printf("      连续 3 次 hooked: 返回 %ld,%ld,%ld  ctr=%ld\n", r1, r2, r3, ctr);
    CHECK(r1 == 2 && r2 == 3 && r3 == 4, "返回序列异常（回跳目标未按次执行）");
    CHECK(ctr == 4, "copied 序言执行次数异常: ctr=%ld（应 4：1 次未 hook + 3 次 hook）", ctr);
}

// --------------------------------------------------------------------------
// [6] 第 4 条为 RET
// --------------------------------------------------------------------------
static void test_shortret() {
    printf("[6] 第 4 条指令为 RET（terminal@3）\n");
    long un = h02_shortret();
    CHECK(un == 7, "基线不正确: %ld", un);
    if (!install_checked("h02_shortret", (void*)h02_shortret, (void*)&hook_ret, &g_ret_orig)) return;
    long hooked = h02_shortret();
    printf("      unhooked=%ld hooked=%ld\n", un, hooked);
    CHECK(hooked == 7, "RET@3 语义异常: %ld", hooked);
}

// --------------------------------------------------------------------------
// [10] 入口路径的 x16/x17（仅记录：二者都是 caller-saved，调用后可任意）
// --------------------------------------------------------------------------
static void test_entry_regs() {
    printf("[10] 入口路径 x16/x17 状态（AAPCS64 caller-saved，仅记录）\n");
    unsigned long out[2] = {0, 0};
    long r = h02_entryprobe(0, out);
    printf("      ret=%ld x16_after=%#lx x17_after=%#lx（调用前 0x1111/0x2222）\n", r, out[0], out[1]);
}

// --------------------------------------------------------------------------
// [7][8] fail-closed 拒绝且不写目标
// --------------------------------------------------------------------------
static void test_refusals() {
    printf("[7] 入口 ADRP -> pcrel_in_prologue，目标不改\n");
    {
        uint32_t before[4], after[4];
        memcpy(before, (void*)h02_pcrel, 16);
        pf::Bounds b{};
        CHECK(exec_range_containing((void*)h02_pcrel, &b), "拿不到范围");
        std::atomic<void*> o{nullptr};
        pf::InstallResult r = pf::hook_install((void*)h02_pcrel, (void*)&hook_ret, &o, &b);
        memcpy(after, (void*)h02_pcrel, 16);
        printf("      result=%s orig=%p 前16B未变=%d\n", pf::hook_result_name(r), o.load(),
               (int)(memcmp(before, after, 16) == 0));
        CHECK(r == pf::InstallResult::pcrel_in_prologue, "实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "拒绝时不应发布 orig");
        CHECK(memcmp(before, after, 16) == 0, "拒绝时不应改写目标");
    }

    printf("[8] 入口未知指令 -> unsupported_instruction，目标不改\n");
    {
        uint32_t before[4], after[4];
        memcpy(before, (void*)h02_unknown, 16);
        pf::Bounds b{};
        CHECK(exec_range_containing((void*)h02_unknown, &b), "拿不到范围");
        std::atomic<void*> o{nullptr};
        pf::InstallResult r = pf::hook_install((void*)h02_unknown, (void*)&hook_ret, &o, &b);
        memcpy(after, (void*)h02_unknown, 16);
        printf("      insn0=0x%08x result=%s orig=%p 前16B未变=%d\n", before[0],
               pf::hook_result_name(r), o.load(), (int)(memcmp(before, after, 16) == 0));
        CHECK(r == pf::InstallResult::unsupported_instruction, "实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "拒绝时不应发布 orig");
        CHECK(memcmp(before, after, 16) == 0, "拒绝时不应改写目标");
    }
}

// --------------------------------------------------------------------------
// [9] 多次 + 并发调用
// --------------------------------------------------------------------------
static std::atomic<long> g_many_bad{0};
static std::atomic<long> g_many_ok{0};
static void* many_thread(void*) {
    for (int i = 0; i < 2000; ++i) {
        long v = h02_many(i);
        if (v != i + 5) g_many_bad.fetch_add(1);
        else g_many_ok.fetch_add(1);
    }
    return nullptr;
}
static void test_concurrent() {
    printf("[9] 多次 + 4 线程并发调用 trampoline\n");
    CHECK(h02_many(1) == 6, "基线不正确");
    if (!install_checked("h02_many", (void*)h02_many, (void*)&hook_many, &g_many_orig)) return;
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) pthread_create(&th[i], nullptr, many_thread, nullptr);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    printf("      ok=%ld bad=%ld\n", g_many_ok.load(), g_many_bad.load());
    CHECK(g_many_bad.load() == 0, "并发调用结果错误 %ld 次", g_many_bad.load());
    CHECK(g_many_ok.load() == 8000, "并发调用计数异常: %ld", g_many_ok.load());
}

// --------------------------------------------------------------------------
// [11] 典型 prologue
// --------------------------------------------------------------------------
static void test_typical() {
    printf("[11] 典型 prologue（stp x29,x30,[sp,#-0x20]! / mov x29,sp）\n");
    printf("      目标地址=%p\n", (void*)h02_typical);
    long un = h02_typical(10);
    printf("      基线调用完成: %ld\n", un);
    CHECK(un == 13, "基线不正确: %ld", un);
    if (!install_checked("h02_typical", (void*)h02_typical, (void*)&hook_typ, &g_typ_orig)) return;
    printf("      安装完成 orig=%p\n", g_typ_orig.load());
    long hooked = h02_typical(10);
    printf("      unhooked=%ld hooked=%ld（期望 13）\n", un, hooked);
    CHECK(hooked == 13, "典型 prologue 语义异常: %ld", hooked);
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = fault_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGILL, &sa, nullptr);
    printf("H-02 trampoline 独立验证（链接生产 hook_engine.cpp）\n");
    test_x16();
    test_typical();
    test_x17();
    test_nzcv();
    test_sp();
    test_counter();
    test_shortret();
    test_entry_regs();
    test_refusals();
    test_concurrent();
    if (g_fail == 0) { printf("\nH02TEST: 全部符合预期\n"); return 0; }
    printf("\nH02TEST: %d 项不符合预期（见上）\n", g_fail);
    return 2;
}
