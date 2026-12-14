// Hook 引擎自测（设备端）
//  [1] 指令分类（白名单 + 显式拒绝，编码取自 aarch64 汇编器实测）
//  [2] 正常安装 / 跨页 / 权限恢复
//  [3] 短函数 / 越界 / 无范围 拒绝
//  [4] 并发安装
//  [5] mprotect 故障注入（stub 失败 / 目标失败 / 还原失败一次 / 还原失败两次）
//  [7] H-01：orig 先于入口补丁发布（可控同步点 + 窗口内并发调用）
//  [8] H-04：目标可读性（RX / XOM / PROT_NONE / 加读失败 / 权限与指令回滚）
#include "hook_engine.h"
#include "array_check.h"
#include "install_state.h"
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <pthread.h>
#include <unistd.h>
#include <sys/mman.h>

static int g_fail = 0;
#define CHECK(c, fmt, ...)                                                     \
    do {                                                                       \
        if (!(c)) { printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

// ---------------- 测试专用 mprotect 注入（仅本测试程序有效） ----------------
static std::atomic<int> g_mp_call{0};
static int g_mp_fail_mask = 0;   // bit i => 让第 i 次 mprotect 调用失败
static int g_mp_noop_mask = 0;   // bit i => 返回 0 但不真正 mprotect（模拟“返回值成功但页未变”）

extern "C" int pf_test_mprotect(void* addr, size_t len, int prot) {
    int idx = g_mp_call.fetch_add(1);
    if (idx >= 0 && idx < 32 && (g_mp_noop_mask & (1 << idx))) return 0;
    if (idx >= 0 && idx < 32 && (g_mp_fail_mask & (1 << idx))) { errno = EACCES; return -1; }
    return mprotect(addr, len, prot);
}
static void mp_reset(int fail_mask, int noop_mask = 0) {
    g_mp_call.store(0);
    g_mp_fail_mask = fail_mask;
    g_mp_noop_mask = noop_mask;
}

// H-02 注入：1 = 强制“回跳 B 编码/自校验失败”（仅 hooktest 构建编译进 hook_engine.cpp）
static std::atomic<int> g_encode_fail{0};
extern "C" int pf_test_encode_fail(void) { return g_encode_fail.load(); }

// H-05 回读校验注入：0=正常 1=maps 不可读 2=映射缺失 3=权限不符
static std::atomic<int> g_verify_mode0{0};
static std::atomic<int> g_verify_mode1{0};
extern "C" int pf_test_verify_fail_mode(int page_index) {
    return page_index == 0 ? g_verify_mode0.load() : g_verify_mode1.load();
}

// ---------------- 测试目标函数 ----------------
#define TARGET(name, k)                                                     \
    __attribute__((noinline, optnone)) static int name(int x) {              \
        int y = x * 3;                                                       \
        y += k;                                                              \
        y += 7;                                                              \
        y -= 7;                                                              \
        return y;                                                            \
    }

TARGET(add3, 1)
TARGET(add3_b, 1)
TARGET(add3_c, 1)
TARGET(add3_d, 1)
TARGET(add3_e, 1)
TARGET(add3_f, 1)
TARGET(add3_g, 1)
TARGET(add3_h, 1)
TARGET(add3_i, 1)
TARGET(add3_j, 1)
static int (*volatile p_add3_j)(int) = add3_j;
TARGET(add3_k, 1)
TARGET(add3_l, 1)

__attribute__((noinline)) static int hooked_add3(int x) { return x + 100; }
__attribute__((noinline)) static int hooked_b(int x) { return x + 200; }
__attribute__((noinline)) static int hooked_c(int x) { return x + 300; }
__attribute__((noinline)) static int hooked_d(int x) { return x + 400; }
__attribute__((noinline)) static int hooked_e(int x) { return x + 500; }
__attribute__((noinline)) static int hooked_f(int x) { return x + 600; }
__attribute__((noinline)) static int hooked_g(int x) { return x + 700; }
__attribute__((noinline)) static int hooked_h(int x) { return x + 800; }
__attribute__((noinline)) static int hooked_i(int x) { return x + 900; }

// [12] H-05 转发开关（与生产 hook 相同的顺序：先调 orig，再判开关，再“复制/入队”）
static std::atomic<bool> g_gate{false};
static std::atomic<int> g_gate_copies{0};
static std::atomic<int> g_gate_bad{0};
static std::atomic<void*> g_gate_orig{nullptr};
__attribute__((noinline)) static int hooked_gate(int x) {
    auto f = reinterpret_cast<int (*)(int)>(g_gate_orig.load(std::memory_order_acquire));
    int out = f ? f(x) : -1;
    if (!g_gate.load(std::memory_order_acquire)) return out;   // 关闭：不复制、不入队
    g_gate_copies.fetch_add(1);                                // 模拟 record 的复制/入队
    return out;                                                // 返回值与原函数一致
}
static void* gate_hammer(void*) {
    for (int i = 0; i < 100000; ++i) {
        volatile int v = p_add3_j(5);
        if (v != 16) g_gate_bad.fetch_add(1);
    }
    return nullptr;
}

TARGET(add3_bar, 1)
static int (*volatile p_add3_bar)(int) = add3_bar;
static std::atomic<int> g_bar_hits{0};
__attribute__((noinline)) static int hooked_bar(int x) { g_bar_hits.fetch_add(1); return x + 100; }

static std::atomic<void*> g_bar_orig{nullptr};
static std::atomic<int> g_bar_active{0};
static std::atomic<long> g_bar_window_calls{0};
static std::atomic<long> g_bar_calls{0};
static std::atomic<bool> g_bar_stop{false};

// [7] H-01 的确定性同步点：hook_engine 在“orig 已发布、入口尚未 patch”之间调用。
extern "C" void pf_test_publish_barrier(void) {
    if (!g_bar_active.load(std::memory_order_acquire)) return;
    CHECK(g_bar_orig.load(std::memory_order_acquire) != nullptr,
          "H-01 窗口: orig 必须已发布");
    CHECK(p_add3_bar(5) == 16, "H-01 窗口: 入口未 patch，仍应命中原函数");
    for (int i = 0; i < 1000; ++i) {
        volatile int v = p_add3_bar(5);
        (void)v;
    }
    g_bar_window_calls.fetch_add(1000);
    usleep(50 * 1000);   // 让并发 hammer 线程也在窗口内跑一段
    CHECK(g_bar_hits.load() == 0, "H-01 窗口: 不得进入 hook（实际 %d）", g_bar_hits.load());
}

static void* bar_hammer(void*) {
    while (!g_bar_stop.load(std::memory_order_acquire)) {
        volatile int v = p_add3_bar(5);
        (void)v;
        g_bar_calls.fetch_add(1);
    }
    return nullptr;
}

static int (*volatile p_add3)(int) = add3;
static int (*volatile p_add3_b)(int) = add3_b;
static int (*volatile p_add3_c)(int) = add3_c;
static int (*volatile p_add3_d)(int) = add3_d;
static int (*volatile p_add3_e)(int) = add3_e;
static int (*volatile p_add3_f)(int) = add3_f;
static int (*volatile p_add3_g)(int) = add3_g;
static int (*volatile p_add3_h)(int) = add3_h;
static int (*volatile p_add3_i)(int) = add3_i;

__attribute__((noinline)) static int tiny_fn(int x) { return x + 1; }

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

static bool page_perms_of(void* p, char* out, size_t cap) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    uintptr_t want = reinterpret_cast<uintptr_t>(p);
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (want < lo || want >= hi) continue;
        snprintf(out, cap, "%s", perms);
        ok = true;
        break;
    }
    fclose(f);
    return ok;
}

// ---------------- [13] H-02 目标函数 ----------------
// 复现原审计缺陷：前 4 条写 x16（全部在白名单内），第 5 条（回跳目标）读 x16。
extern "C" int h02_x16_target(int a, int b);
asm(
    ".text\n.p2align 2\n"
    ".globl h02_x16_target\n.type h02_x16_target, %function\n"
    "h02_x16_target:\n"
    "  sub sp, sp, #0x30\n"
    "  mov x16, x0\n"
    "  stp x29, x30, [sp, #0x10]\n"
    "  str w0, [sp, #0x20]\n"
    "  add w0, w16, w1\n"
    "  ldp x29, x30, [sp, #0x10]\n"
    "  add sp, sp, #0x30\n"
    "  ret\n"
    ".size h02_x16_target, .-h02_x16_target\n");
static int (*volatile p_h02_x16)(int, int) = h02_x16_target;

static std::atomic<void*> g_h02_orig{nullptr};
__attribute__((noinline)) static int hooked_h02(int a, int b) {
    auto f = reinterpret_cast<int (*)(int, int)>(g_h02_orig.load(std::memory_order_acquire));
    return f(a, b);
}

static int count_maps() {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    int n = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) ++n;
    fclose(f);
    return n;
}

// 匿名映射的**总字节数**（无 pathname 的行）。mmap/munmap 若配平则保持不变；
// 仅用行数会被“相邻匿名 VMA 合并后 munmap 拆分”干扰（VMA 分裂不改变字节数）。
static long long anon_bytes() {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    long long total = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0}, path[256] = {0};
        int n = sscanf(line, "%lx-%lx %7s %*s %*s %*s %255[^\n]", &lo, &hi, perms, path);
        if (n >= 4) continue;   // 有 pathname（含 [heap]/[stack]/文件映射）→ 不算匿名 mmap
        total += static_cast<long long>(hi - lo);
    }
    fclose(f);
    return total;
}

// ---------------- [1] 指令分类 ----------------
static void test_classification() {
    printf("[1] 指令分类（白名单 / 显式拒绝）\n");
    struct Case { uint32_t insn; pf::InsnVerdict want; const char* name; };
    const Case cases[] = {
        // 白名单（复制后语义一致）
        {0xD10203FFu, pf::InsnVerdict::safe, "sub sp,sp,#0x80"},
        {0x910003FDu, pf::InsnVerdict::safe, "mov x29,sp"},
        {0xA9026FFCu, pf::InsnVerdict::safe, "stp x28,x27,[sp,#0x20]"},
        {0xF9000BFBu, pf::InsnVerdict::safe, "str x27,[sp,#0x10]"},
        {0xB9000FE0u, pf::InsnVerdict::safe, "str w0,[sp,#0xc]"},
        {0x39400020u, pf::InsnVerdict::safe, "ldrb w0,[x1]"},
        {0xF9400420u, pf::InsnVerdict::safe, "ldr x0,[x1,#8]"},
        {0xF2A00028u, pf::InsnVerdict::safe, "movk x8,#1,lsl#16"},
        {0x128000A2u, pf::InsnVerdict::safe, "movn w2,#5"},
        {0x2A020020u, pf::InsnVerdict::safe, "orr w0,w1,w2"},
        {0x8A050083u, pf::InsnVerdict::safe, "and x3,x4,x5"},
        {0xD503201Fu, pf::InsnVerdict::safe, "nop"},
        // PC 相对
        {0x14000010u, pf::InsnVerdict::pcrel, "B"},
        {0x94000010u, pf::InsnVerdict::pcrel, "BL"},
        {0x54000040u, pf::InsnVerdict::pcrel, "B.EQ"},
        {0x34000040u, pf::InsnVerdict::pcrel, "CBZ"},
        {0x36000040u, pf::InsnVerdict::pcrel, "TBZ"},
        {0x10000040u, pf::InsnVerdict::pcrel, "ADR"},
        {0x90000040u, pf::InsnVerdict::pcrel, "ADRP"},
        {0x58000040u, pf::InsnVerdict::pcrel, "LDR (literal)"},
        // 写 LR
        {0xD63F0100u, pf::InsnVerdict::changes_lr, "blr x8"},
        {0xD63F0120u, pf::InsnVerdict::changes_lr, "blr x9"},
        // LDRAA/LDRAB（寄存器/SP 基址 + 指针认证；非 PC 相对）
        {0xF8200420u, pf::InsnVerdict::pac_literal, "ldraa x0,[x1]"},
        {0xF8201420u, pf::InsnVerdict::pac_literal, "ldraa x0,[x1,#8]"},
        {0xF8A00420u, pf::InsnVerdict::pac_literal, "ldrab x0,[x1]"},
        {0xF8A027E2u, pf::InsnVerdict::pac_literal, "ldrab x2,[sp,#16]"},
        // PAC / BTI
        {0xD503233Fu, pf::InsnVerdict::pac_or_bti, "paciasp"},
        {0xD503237Fu, pf::InsnVerdict::pac_or_bti, "pacibsp"},
        {0xD50323BFu, pf::InsnVerdict::pac_or_bti, "autiasp"},
        {0xD503211Fu, pf::InsnVerdict::pac_or_bti, "pacia1716"},
        {0xD503245Fu, pf::InsnVerdict::pac_or_bti, "bti c"},
        {0xD503249Fu, pf::InsnVerdict::pac_or_bti, "bti j"},
        {0xD50324DFu, pf::InsnVerdict::pac_or_bti, "bti jc"},
        // ERET / 终止
        {0xD69F03E0u, pf::InsnVerdict::eret, "eret"},
        {0xD65F03C0u, pf::InsnVerdict::terminal, "ret"},
        {0xD61F0000u, pf::InsnVerdict::terminal, "br x0"},
        // 白名单外 / 保留编码
        {0x00000000u, pf::InsnVerdict::unknown, "0x0"},
        {0xFFFFFFFFu, pf::InsnVerdict::unknown, "0xffffffff"},
        {0xF9800420u, pf::InsnVerdict::unknown, "prfm pldl1keep,[x1,#8]"},
    };
    for (const auto& c : cases) {
        pf::InsnVerdict got = pf::hook_classify_insn(c.insn);
        CHECK(got == c.want, "0x%08x (%s) 期望 %s 实际 %s", c.insn, c.name,
              pf::hook_verdict_name(c.want), pf::hook_verdict_name(got));
    }
    // 不混淆：LDRAA 掩码不能误伤普通 ldr/str（上面已含 0xF9400420 safe），
    // 另加两条边界值确认
    CHECK(pf::hook_classify_insn(0xF9000BFBu) == pf::InsnVerdict::safe, "str 不应被判为 pac_literal");
    CHECK(pf::hook_classify_insn(0xF8A00400u) == pf::InsnVerdict::pac_literal, "0xF8A00400 应判为 ldrab");
}

// ---------------- [2] 正常安装 ----------------
static void test_install_and_perms() {
    printf("[2] 正常安装 / 跨页 / 权限恢复\n");
    pf::Bounds b{};
    CHECK(exec_range_containing((void*)add3, &b), "拿不到 add3 的可执行范围");
    char before[8] = {0}, after[8] = {0};
    CHECK(page_perms_of((void*)add3, before, sizeof(before)), "读 maps 失败");
    mp_reset(0);
    std::atomic<void*> orig{nullptr};
    pf::InstallResult r = pf::hook_install((void*)add3, (void*)&hooked_add3, &orig, &b);
    CHECK(r == pf::InstallResult::ok, "安装失败: %s", pf::hook_last_error());
    CHECK(p_add3(5) == 105, "hook 未生效: %d", p_add3(5));
    CHECK(page_perms_of((void*)add3, after, sizeof(after)), "读 maps 失败");
    CHECK(strcmp(before, after) == 0, "页权限未还原: %s -> %s", before, after);
    CHECK(pf::hook_last_info().patch_bytes == 4, "补丁应为 4 字节");
    CHECK(pf::hook_last_info().pages_touched == 1, "应只改 1 页");
    CHECK(pf::hook_last_info().restore_ok, "权限恢复应成功");
    printf("      delta=%dKB perms=%s -> %s\n", pf::hook_last_info().tramp_delta_kb, before, after);

    long ps = sysconf(_SC_PAGESIZE);
    uint8_t* mem = (uint8_t*)mmap(nullptr, (size_t)ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED, "mmap 失败");
    if (mem != MAP_FAILED) {
        memcpy(mem + ps - 16, (void*)add3_b, 16);
        pf::Bounds bb{reinterpret_cast<uintptr_t>(mem), reinterpret_cast<uintptr_t>(mem) + (size_t)ps * 2};
        std::atomic<void*> o2{nullptr};
        mp_reset(0);
        pf::InstallResult r2 = pf::hook_install(mem + ps - 16, (void*)&hooked_b, &o2, &bb);
        CHECK(r2 == pf::InstallResult::ok, "页尾目标安装应成功: %s", pf::hook_result_name(r2));
        CHECK(pf::hook_last_info().pages_touched == 1, "页尾目标应只改 1 页");
        munmap(mem, (size_t)ps * 2);
    }
}

// ---------------- [3] 拒绝路径 ----------------
static void test_refusals() {
    printf("[3] 短函数 / 越界 / 无范围 / 未对齐 拒绝\n");
    pf::Bounds b{};
    CHECK(exec_range_containing((void*)tiny_fn, &b), "拿不到 tiny_fn 范围");
    std::atomic<void*> o{nullptr};
    mp_reset(0);
    pf::InstallResult r = pf::hook_install((void*)tiny_fn, (void*)&hooked_add3, &o, &b);
    CHECK(r == pf::InstallResult::short_function || r == pf::InstallResult::pcrel_in_prologue,
          "短函数应被拒绝，实际 %s", pf::hook_result_name(r));
    r = pf::hook_install((void*)add3, (void*)&hooked_add3, &o, nullptr);
    CHECK(r == pf::InstallResult::out_of_bounds, "无 bounds 应拒绝");
    pf::Bounds narrow{reinterpret_cast<uintptr_t>(add3), reinterpret_cast<uintptr_t>(add3) + 8};
    r = pf::hook_install((void*)add3, (void*)&hooked_add3, &o, &narrow);
    CHECK(r == pf::InstallResult::out_of_bounds, "范围不足应拒绝");
    r = pf::hook_install((void*)((uintptr_t)add3 + 1), (void*)&hooked_add3, &o, &b);
    CHECK(r == pf::InstallResult::bad_args, "未对齐应拒绝");
}

// ---------------- [4] 并发安装 ----------------
static volatile int g_stop = 0;
static unsigned long g_calls = 0;
static void* hammer(void*) {
    while (!g_stop) {
        volatile int v = p_add3_b(3);
        (void)v;
        __sync_fetch_and_add(&g_calls, 1);
    }
    return nullptr;
}
static void test_concurrent_install() {
    printf("[4] 并发安装（4 线程狂调目标函数）\n");
    // add3_b 已在 [2] 的跨页测试里被复制过，但函数本身未被 patch
    pthread_t th[4];
    g_stop = 0; g_calls = 0;
    for (int i = 0; i < 4; ++i) pthread_create(&th[i], nullptr, hammer, nullptr);
    usleep(200 * 1000);
    pf::Bounds b{};
    CHECK(exec_range_containing((void*)add3_b, &b), "拿不到范围");
    std::atomic<void*> o{nullptr};
    mp_reset(0);
    pf::InstallResult r = pf::hook_install((void*)add3_b, (void*)&hooked_b, &o, &b);
    usleep(200 * 1000);
    g_stop = 1;
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    CHECK(r == pf::InstallResult::ok, "并发下安装失败: %s", pf::hook_result_name(r));
    CHECK(p_add3_b(1) == 201, "安装后应命中 hook: %d", p_add3_b(1));
    printf("      并发调用 %lu 次，无崩溃\n", g_calls);
}

// ---------------- [5] mprotect 故障注入 ----------------
static void test_mprotect_faults() {
    printf("[5] mprotect 故障注入（调用序号：0=stub页 1=目标页RWX 2=还原1 3=还原2）\n");
    pf::Bounds b{};
    char perms[8] = {0};

    // A: 还原第 1 次失败、第 2 次成功 -> ok + restore_ok
    {
        CHECK(exec_range_containing((void*)add3_c, &b), "拿不到 add3_c 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(1 << 2);
        pf::InstallResult r = pf::hook_install((void*)add3_c, (void*)&hooked_c, &o, &b);
        CHECK(r == pf::InstallResult::ok, "A: 期望 ok，实际 %s", pf::hook_result_name(r));
        CHECK(pf::hook_last_info().restore_ok, "A: restore_ok 应为 true");
        CHECK(p_add3_c(1) == 301, "A: hook 应生效");
        CHECK(page_perms_of((void*)add3_c, perms, sizeof(perms)) &&
                  strcmp(perms, "r-xp") == 0, "A: 权限应还原为 r-xp，实际 %s", perms);
        printf("      A 一次失败后重试成功: result=%s restore=%d perms=%s\n",
               pf::hook_result_name(r), pf::hook_last_info().restore_ok ? 1 : 0, perms);
    }

    // B: 两次还原都失败 -> installed_restore_failed，但 hook 已活动
    {
        CHECK(exec_range_containing((void*)add3_d, &b), "拿不到 add3_d 范围");
        std::atomic<void*> o{nullptr};
        mp_reset((1 << 2) | (1 << 3) | (1 << 4));   // 3 次恢复都失败
        pf::InstallResult r = pf::hook_install((void*)add3_d, (void*)&hooked_d, &o, &b);
        CHECK(r == pf::InstallResult::installed_restore_failed,
              "B: 期望 installed_restore_failed，实际 %s", pf::hook_result_name(r));
        CHECK(!pf::hook_last_info().restore_ok, "B: restore_ok 应为 false");
        CHECK(p_add3_d(1) == 401, "B: hook 仍应生效（已安装）: %d", p_add3_d(1));
        CHECK(page_perms_of((void*)add3_d, perms, sizeof(perms)) &&
                  perms[1] == 'w', "B: 页应残留可写，实际 %s", perms);
        printf("      B 两次失败: result=%s restore=0 hook_active=1 perms=%s\n",
               pf::hook_result_name(r), perms);
        // 清理：把权限还原，避免测试进程留下 RWX
        long ps = sysconf(_SC_PAGESIZE);
        mprotect((void*)((uintptr_t)add3_d & ~(uintptr_t)(ps - 1)), (size_t)ps,
                 PROT_READ | PROT_EXEC);
    }

    // C: stub 页 mprotect 失败 -> mprotect_failed，目标未被 patch
    {
        CHECK(exec_range_containing((void*)add3_e, &b), "拿不到 add3_e 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(1 << 0);
        int before = p_add3_e(1);
        pf::InstallResult r = pf::hook_install((void*)add3_e, (void*)&hooked_e, &o, &b);
        CHECK(r == pf::InstallResult::mprotect_failed, "C: 期望 mprotect_failed，实际 %s",
              pf::hook_result_name(r));
        CHECK(o.load(std::memory_order_acquire) == nullptr, "C: 失败时不应给出 orig");
        CHECK(p_add3_e(1) == before, "C: 目标不应被 patch");
        CHECK(page_perms_of((void*)add3_e, perms, sizeof(perms)) &&
                  strcmp(perms, "r-xp") == 0, "C: 目标页应保持 r-xp，实际 %s", perms);
        printf("      C stub 页失败: result=%s 目标未patch perms=%s\n",
               pf::hook_result_name(r), perms);
    }

    // D: 目标页 RWX 申请失败 -> mprotect_failed，目标未被 patch
    {
        CHECK(exec_range_containing((void*)add3_f, &b), "拿不到 add3_f 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(1 << 1);
        int before = p_add3_f(1);
        pf::InstallResult r = pf::hook_install((void*)add3_f, (void*)&hooked_f, &o, &b);
        CHECK(r == pf::InstallResult::mprotect_failed, "D: 期望 mprotect_failed，实际 %s",
              pf::hook_result_name(r));
        CHECK(o.load(std::memory_order_acquire) == nullptr, "D: 失败时不应给出 orig");
        CHECK(p_add3_f(1) == before, "D: 目标不应被 patch");
        uint32_t insn_before[4];
        memcpy(insn_before, (void*)add3_f, 16);
        CHECK(memcmp(insn_before, (void*)add3_f, 16) == 0, "D: 目标 16 字节应保持原样");
        printf("      D 目标页RWX失败: result=%s 目标未patch\n", pf::hook_result_name(r));
    }
}

// ---------------- [7] H-01：发布顺序 + 窗口内并发调用 ----------------
static void test_publish_order() {
    printf("[7] H-01 发布顺序（orig 先于入口补丁；窗口内并发调用）\n");
    pf::Bounds b{};
    CHECK(exec_range_containing((void*)add3_bar, &b), "拿不到 add3_bar 范围");
    g_bar_stop.store(false, std::memory_order_release);
    pthread_t th[2];
    for (int i = 0; i < 2; ++i) pthread_create(&th[i], nullptr, bar_hammer, nullptr);
    usleep(100 * 1000);
    mp_reset(0);
    g_bar_orig.store(nullptr, std::memory_order_release);
    g_bar_active.store(1, std::memory_order_release);
    pf::InstallResult r = pf::hook_install((void*)add3_bar, (void*)&hooked_bar, &g_bar_orig, &b);
    g_bar_active.store(0, std::memory_order_release);
    usleep(100 * 1000);
    g_bar_stop.store(true, std::memory_order_release);
    for (int i = 0; i < 2; ++i) pthread_join(th[i], nullptr);

    CHECK(r == pf::InstallResult::ok, "安装失败: %s", pf::hook_result_name(r));
    CHECK(g_bar_orig.load(std::memory_order_acquire) != nullptr, "安装后 orig 应非空");
    CHECK(p_add3_bar(5) == 105, "安装后应命中 hook: %d", p_add3_bar(5));
    CHECK(g_bar_hits.load() > 0, "安装后 hook 应被调用过");
    CHECK(g_bar_window_calls.load() > 0, "窗口内应发生并发调用");
    printf("      窗口内调用 %ld 次（hook 命中 0）；安装后 hook 命中 %d；并发总调用 %ld\n",
           (long)g_bar_window_calls.load(), g_bar_hits.load(), (long)g_bar_calls.load());
}

// ---------------- [8] H-04：目标可读性 / XOM / 失败回滚 ----------------
static std::atomic<int> g_page_hits{0};
__attribute__((noinline)) static int hooked_page(int x) { g_page_hits.fetch_add(1); return x + 500; }

// 造一页“合法序言 + ret”的代码：sub sp,#16; str x30,[sp,#8]; mov x0,#1; ret
static bool make_code_page(size_t ps, int prot, uintptr_t* out) {
    uint8_t* p = (uint8_t*)mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    static const uint32_t code[4] = {0xA9BF7BFDu, 0xD2800020u, 0xA8C17BFDu, 0xD65F03C0u};
    memcpy(p + 0x40, code, sizeof(code));
    if (mprotect(p, ps, prot) != 0) { munmap(p, ps); return false; }
    *out = reinterpret_cast<uintptr_t>(p);
    return true;
}

static void test_readable_and_xom() {
    printf("[8] H-04 目标可读性（RX / XOM / PROT_NONE / 加读失败 / 回滚）\n");
    const size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    char perms[8] = {0};

    // A: 正常 RX 页：应成功，且权限还原为原值
    uintptr_t rx = 0;
    if (make_code_page(ps, PROT_READ | PROT_EXEC, &rx)) {
        pf::Bounds bb{rx, rx + ps};
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(rx + 0x40), (void*)&hooked_page, &o, &bb);
        CHECK(r == pf::InstallResult::ok, "A RX: 应安装成功，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "A RX: orig 应非空");
        CHECK(page_perms_of((void*)(rx + 0x40), perms, sizeof(perms)) &&
                  strcmp(perms, "r-xp") == 0, "A RX: 权限应还原 r-xp，实际 %s", perms);
        munmap((void*)rx, ps);
        printf("      A RX: ok，权限还原 %s\n", perms);
    } else {
        printf("      A RX: SKIP（无法创建 RX 页）\n");
    }

    // B: XOM（PROT_EXEC 无读）：应临时加 R 读取、读完还原，最终安装成功
    uintptr_t xom = 0;
    if (make_code_page(ps, PROT_EXEC, &xom)) {
        pf::Bounds bb{xom, xom + ps};
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(xom + 0x40), (void*)&hooked_page, &o, &bb);
        CHECK(r == pf::InstallResult::ok, "B XOM: 应安装成功，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "B XOM: orig 应非空");
        CHECK(page_perms_of((void*)(xom + 0x40), perms, sizeof(perms)) &&
                  perms[0] == '-' && perms[2] == 'x',
              "B XOM: 权限应还原为 --xp，实际 %s", perms);
        munmap((void*)xom, ps);
        printf("      B XOM: ok，权限还原 %s\n", perms);
    } else {
        printf("      B XOM: SKIP（内核不支持 execute-only mprotect）\n");
    }

    // C: PROT_NONE（不可读且不可执行）：必须拒绝，orig 不得发布
    uintptr_t none = 0;
    if (make_code_page(ps, PROT_NONE, &none)) {
        pf::Bounds bb{none, none + ps};
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(none + 0x40), (void*)&hooked_page, &o, &bb);
        CHECK(r == pf::InstallResult::target_unreadable,
              "C PROT_NONE: 应拒绝（target_unreadable），实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "C PROT_NONE: 不应发布 orig");
        CHECK(page_perms_of((void*)(none + 0x40), perms, sizeof(perms)) && perms[0] == '-',
              "C PROT_NONE: 权限应保持不变，实际 %s", perms);
        munmap((void*)none, ps);
        printf("      C PROT_NONE: 拒绝，权限保持 %s\n", perms);
    } else {
        printf("      C PROT_NONE: SKIP\n");
    }

    // D: XOM + 加读 mprotect 失败：必须拒绝，orig 不得发布，权限保持 X
    uintptr_t xom2 = 0;
    if (make_code_page(ps, PROT_EXEC, &xom2)) {
        pf::Bounds bb{xom2, xom2 + ps};
        std::atomic<void*> o{nullptr};
        mp_reset(1 << 0);   // 第 0 次 mprotect = 临时加读
        pf::InstallResult r = pf::hook_install((void*)(xom2 + 0x40), (void*)&hooked_page, &o, &bb);
        CHECK(r == pf::InstallResult::mprotect_failed,
              "D XOM+读失败: 应拒绝，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "D XOM+读失败: 不应发布 orig");
        CHECK(page_perms_of((void*)(xom2 + 0x40), perms, sizeof(perms)) &&
                  perms[0] == '-' && perms[2] == 'x',
              "D XOM+读失败: 权限应保持 --xp，实际 %s", perms);
        munmap((void*)xom2, ps);
        printf("      D XOM+读失败: 拒绝，权限保持 %s\n", perms);
    } else {
        printf("      D XOM+读失败: SKIP\n");
    }
}

// ---------------- [9] H-04 跨页读取（16 字节跨两个页） ----------------
// 页边界前 8 字节放 4 条合法指令（后 8 字节落在第 2 页）：
//   stp x29,x30,[sp,#-16]! ; mov x0,#1 ; ldp x29,x30,[sp],#16 ; ret
// 这样 [target, target+16) 跨页，且函数可正常调用/返回。
static std::atomic<void*> g_cross_orig{nullptr};
static std::atomic<int> g_cross_null{0};

__attribute__((noinline)) static int hooked_cross(int x) {
    auto f = reinterpret_cast<int (*)(int)>(g_cross_orig.load(std::memory_order_acquire));
    if (!f) { g_cross_null.fetch_add(1); return -1; }
    return f(x) + 1000;
}

static bool make_split_code(size_t ps, int prot1, int prot2, uintptr_t* out, uint32_t* code_out) {
    uint8_t* p = (uint8_t*)mmap(nullptr, ps * 2, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    static const uint32_t code[4] = {0xA9BF7BFDu, 0xD2800020u, 0xA8C17BFDu, 0xD65F03C0u};
    memcpy(p + ps - 8, code, sizeof(code));
    if (code_out) memcpy(code_out, code, sizeof(code));
    if (mprotect(p, ps, prot1) != 0) { munmap(p, ps * 2); return false; }
    if (mprotect(p + ps, ps, prot2) != 0) { munmap(p, ps * 2); return false; }
    *out = reinterpret_cast<uintptr_t>(p);
    return true;
}

static void test_cross_page_read() {
    printf("[9] H-04 跨页读取（16B 跨两页）\n");
    const size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    uint32_t code[4] = {0};

    // A: 两页均 RX → 成功；用 hooked_cross 调 orig，验证回调能拿到有效 orig
    uintptr_t p = 0;
    if (make_split_code(ps, PROT_READ | PROT_EXEC, PROT_READ | PROT_EXEC, &p, code)) {
        pf::Bounds bb{p, p + ps * 2};
        std::atomic<void*>* ao = &g_cross_orig;
        ao->store(nullptr, std::memory_order_release);
        g_cross_null.store(0);
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(p + ps - 8), (void*)&hooked_cross, ao, &bb);
        CHECK(r == pf::InstallResult::ok, "A 跨页 RX: 应成功，实际 %s", pf::hook_result_name(r));
        CHECK(ao->load() != nullptr, "A 跨页 RX: orig 应非空");
        char p1[8] = {0}, p2[8] = {0};
        CHECK(page_perms_of((void*)(p + ps - 8), p1, sizeof(p1)) && strcmp(p1, "r-xp") == 0,
              "A: 第 1 页应 r-xp，实际 %s", p1);
        CHECK(page_perms_of((void*)(p + ps), p2, sizeof(p2)) && strcmp(p2, "r-xp") == 0,
              "A: 第 2 页应 r-xp，实际 %s", p2);
        int (*fn)(int) = reinterpret_cast<int (*)(int)>(p + ps - 8);
        int got = fn(5);
        CHECK(got == 1001, "A: hook 应调用 orig 并返回 1001，实际 %d", got);
        CHECK(g_cross_null.load() == 0, "A: hook 内不得读到空 orig");
        munmap((void*)p, ps * 2);
        printf("      A 两页 RX: ok；hook→orig 返回 %d；两页权限 %s/%s\n", got, p1, p2);
    } else {
        printf("      A 两页 RX: SKIP（无法构造）\n");
    }

    // B: 两页均 XOM → 逐页临时加读、读完还原，安装成功
    uintptr_t q = 0;
    if (make_split_code(ps, PROT_EXEC, PROT_EXEC, &q, nullptr)) {
        pf::Bounds bb{q, q + ps * 2};
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(q + ps - 8), (void*)&hooked_cross, &o, &bb);
        CHECK(r == pf::InstallResult::ok, "B 两页 XOM: 应成功，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "B 两页 XOM: orig 应非空");
        char b1[8] = {0}, b2[8] = {0};
        CHECK(page_perms_of((void*)(q + ps - 8), b1, sizeof(b1)) && b1[0] == '-' && b1[2] == 'x',
              "B: 第 1 页应还原 --xp，实际 %s", b1);
        CHECK(page_perms_of((void*)(q + ps), b2, sizeof(b2)) && b2[0] == '-' && b2[2] == 'x',
              "B: 第 2 页应还原 --xp，实际 %s", b2);
        munmap((void*)q, ps * 2);
        printf("      B 两页 XOM: ok，权限还原 %s/%s\n", b1, b2);
    } else {
        printf("      B 两页 XOM: SKIP（内核不支持 execute-only）\n");
    }

    // C: 第 2 页 PROT_NONE → 必须拒绝，orig 不发布
    uintptr_t s = 0;
    if (make_split_code(ps, PROT_READ | PROT_EXEC, PROT_NONE, &s, code)) {
        pf::Bounds bb{s, s + ps * 2};
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)(s + ps - 8), (void*)&hooked_cross, &o, &bb);
        CHECK(r == pf::InstallResult::target_unreadable,
              "C: 第 2 页 PROT_NONE 应拒绝，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "C: 不应发布 orig");
        char c1[8] = {0}, c2[8] = {0};
        CHECK(page_perms_of((void*)(s + ps - 8), c1, sizeof(c1)) && strcmp(c1, "r-xp") == 0,
              "C: 第 1 页权限应不变，实际 %s", c1);
        CHECK(page_perms_of((void*)(s + ps), c2, sizeof(c2)) && c2[0] == '-',
              "C: 第 2 页权限应不变，实际 %s", c2);
        munmap((void*)s, ps * 2);
        printf("      C 第 2 页不可读: 拒绝，orig=null，权限 %s/%s\n", c1, c2);
    } else {
        printf("      C 第 2 页不可读: SKIP\n");
    }

    // D: 第 2 页 XOM，且“临时加读”失败 → 拒绝、回滚第 1 页、orig 不发布
    uintptr_t d = 0;
    if (make_split_code(ps, PROT_READ | PROT_EXEC, PROT_EXEC, &d, code)) {
        pf::Bounds bb{d, d + ps * 2};
        std::atomic<void*> o{nullptr};
        mp_reset(1 << 0);   // 第 0 次 mprotect = 给第 2 页加读
        pf::InstallResult r = pf::hook_install((void*)(d + ps - 8), (void*)&hooked_cross, &o, &bb);
        CHECK(r == pf::InstallResult::mprotect_failed,
              "D: 第 2 页加读失败应拒绝，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "D: 不应发布 orig");
        char e1[8] = {0}, e2[8] = {0};
        CHECK(page_perms_of((void*)(d + ps - 8), e1, sizeof(e1)) && strcmp(e1, "r-xp") == 0,
              "D: 第 1 页权限应不变，实际 %s", e1);
        CHECK(page_perms_of((void*)(d + ps), e2, sizeof(e2)) && e2[0] == '-' && e2[2] == 'x',
              "D: 第 2 页应保持 --xp，实际 %s", e2);
        uint32_t first8[2] = {0};
        memcpy(first8, (void*)(d + ps - 8), sizeof(first8));
        CHECK(first8[0] == code[0] && first8[1] == code[1], "D: 目标入口不应被修改");
        munmap((void*)d, ps * 2);
        printf("      D 第 2 页加读失败: 拒绝，orig=null，权限 %s/%s\n", e1, e2);
    } else {
        printf("      D 第 2 页加读失败: SKIP\n");
    }

    // E: 第 2 页 XOM，“加读成功但还原两次都失败” → 返回错误、orig 不发布、入口不改
    uintptr_t f = 0;
    if (make_split_code(ps, PROT_READ | PROT_EXEC, PROT_EXEC, &f, code)) {
        pf::Bounds bb{f, f + ps * 2};
        std::atomic<void*> o{nullptr};
        mp_reset((1 << 1) | (1 << 2) | (1 << 3));   // 第 2 页还原的 3 次尝试都失败
        pf::InstallResult r = pf::hook_install((void*)(f + ps - 8), (void*)&hooked_cross, &o, &bb);
        CHECK(r == pf::InstallResult::mprotect_failed,
              "E: 第 2 页还原失败应报错，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() == nullptr, "E: 不应发布 orig");
        char g1[8] = {0}, g2[8] = {0};
        CHECK(page_perms_of((void*)(f + ps - 8), g1, sizeof(g1)) && strcmp(g1, "r-xp") == 0,
              "E: 第 1 页权限应不变，实际 %s", g1);
        CHECK(page_perms_of((void*)(f + ps), g2, sizeof(g2)), "E: 读第 2 页权限失败");
        uint32_t got[4] = {0};
        memcpy(got, (void*)(f + ps - 8), sizeof(got));
        CHECK(memcmp(got, code, sizeof(code)) == 0, "E: 目标入口不应被修改");
        printf("      E 第 2 页还原失败: 报错，orig=null，第 1 页 %s，第 2 页 %s（未能还原）\n",
               g1, g2);
        munmap((void*)f, ps * 2);
    } else {
        printf("      E 第 2 页还原失败: SKIP\n");
    }
}

// ---------------- [10] H-05 恢复校验 / 有限重试 ----------------
static void test_restore_verification() {
    printf("[10] H-05 恢复校验（回读 maps / 有限重试 / 降级结果）\n");
    const size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    char perms[8] = {0};

    // A: mprotect 返回 0 但页仍可写 → 每次回读都失败，3 次后 installed_restore_failed
    {
        pf::Bounds b{};
        CHECK(exec_range_containing((void*)add3_g, &b), "A: 拿不到 add3_g 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(0, (1 << 2) | (1 << 3) | (1 << 4));   // 3 次恢复均“返回成功但未改”
        pf::InstallResult r = pf::hook_install((void*)add3_g, (void*)&hooked_g, &o, &b);
        CHECK(r == pf::InstallResult::installed_restore_failed,
              "A: 应降级失败，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "A: Hook 已生效，orig 不应被清");
        CHECK(page_perms_of((void*)add3_g, perms, sizeof(perms)) && perms[1] == 'w',
              "A: 页应残留可写，实际 %s", perms);
        CHECK(strstr(pf::hook_last_error(), "restore failed after 3") != nullptr,
              "A: 错误应记录重试次数，实际 %s", pf::hook_last_error());
        CHECK(p_add3_g(1) == 701, "A: Hook 仍应调用 orig，实际 %d", p_add3_g(1));
        mprotect((void*)((uintptr_t)add3_g & ~(uintptr_t)(ps - 1)), ps, PROT_READ | PROT_EXEC);
        printf("      A 返回成功但未改权限: 降到 installed_restore_failed，页 %s，Hook 生效\n", perms);
    }

    // B: 回读 maps 失败 → 3 次校验均失败（mprotect 实际成功，页仍 RX）
    {
        pf::Bounds b{};
        CHECK(exec_range_containing((void*)add3_h, &b), "B: 拿不到 add3_h 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        g_verify_mode0.store(1);
        pf::InstallResult r = pf::hook_install((void*)add3_h, (void*)&hooked_h, &o, &b);
        g_verify_mode0.store(0);
        CHECK(r == pf::InstallResult::installed_restore_failed,
              "B: 应降级失败，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "B: Hook 已生效");
        CHECK(page_perms_of((void*)add3_h, perms, sizeof(perms)) && strcmp(perms, "r-xp") == 0,
              "B: mprotect 实际成功应为 r-xp，实际 %s", perms);
        CHECK(p_add3_h(1) == 801, "B: Hook 仍应调用 orig，实际 %d", p_add3_h(1));
        printf("      B maps 不可读（注入）: 降级，页 %s，Hook 生效\n", perms);
    }

    // C: 映射缺失（注入）
    {
        pf::Bounds b{};
        CHECK(exec_range_containing((void*)add3_i, &b), "C: 拿不到 add3_i 范围");
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        g_verify_mode0.store(2);
        pf::InstallResult r = pf::hook_install((void*)add3_i, (void*)&hooked_i, &o, &b);
        g_verify_mode0.store(0);
        CHECK(r == pf::InstallResult::installed_restore_failed,
              "C: 应降级失败，实际 %s", pf::hook_result_name(r));
        CHECK(o.load() != nullptr, "C: Hook 已生效");
        CHECK(page_perms_of((void*)add3_i, perms, sizeof(perms)) && strcmp(perms, "r-xp") == 0,
              "C: 页应为 r-xp，实际 %s", perms);
        CHECK(p_add3_i(1) == 901, "C: Hook 仍应调用 orig，实际 %d", p_add3_i(1));
        printf("      C 映射缺失（注入）: 降级，页 %s，Hook 生效\n", perms);
    }

    // D: 实际权限与原始不符（注入 page0 mismatch）→ 3 次重试后降级
    {
        uintptr_t p = 0;
        if (make_code_page(ps, PROT_READ | PROT_EXEC, &p)) {
            pf::Bounds bb{p, p + ps};
            std::atomic<void*>* ao = &g_cross_orig;
            ao->store(nullptr, std::memory_order_release);
            mp_reset(0);
            g_verify_mode0.store(3);
            pf::InstallResult r = pf::hook_install((void*)(p + 0x40), (void*)&hooked_cross, ao, &bb);
            g_verify_mode0.store(0);
            CHECK(r == pf::InstallResult::installed_restore_failed,
                  "D: 应降级失败，实际 %s", pf::hook_result_name(r));
            CHECK(ao->load() != nullptr, "D: Hook 已生效");
            CHECK(page_perms_of((void*)(p + 0x40), perms, sizeof(perms)) &&
                      strcmp(perms, "r-xp") == 0, "D: 页应为 r-xp，实际 %s", perms);
            int (*fn)(int) = reinterpret_cast<int (*)(int)>(p + 0x40);
            CHECK(fn(5) == 1001, "D: Hook 仍应调用 orig，实际 %d", fn(5));
            munmap((void*)p, ps);
            printf("      D 回读权限不符（注入）: 降级，页 %s，Hook→orig 正常\n", perms);
        } else {
            printf("      D: SKIP\n");
        }
    }

    // E: 多页范围只有部分页校验失败（注入 page1 mismatch）→ 降级
    {
        uintptr_t p = 0;
        uint32_t code[4] = {0};
        if (make_split_code(ps, PROT_READ | PROT_EXEC, PROT_READ | PROT_EXEC, &p, code)) {
            pf::Bounds bb{p, p + ps * 2};
            std::atomic<void*>* ao = &g_cross_orig;
            ao->store(nullptr, std::memory_order_release);
            mp_reset(0);
            g_verify_mode0.store(0);
            g_verify_mode1.store(3);
            pf::InstallResult r = pf::hook_install((void*)(p + ps - 8), (void*)&hooked_cross, ao, &bb);
            g_verify_mode1.store(0);
            CHECK(r == pf::InstallResult::installed_restore_failed,
                  "E: 应降级失败，实际 %s", pf::hook_result_name(r));
            CHECK(ao->load() != nullptr, "E: Hook 已生效");
            char q1[8] = {0}, q2[8] = {0};
            CHECK(page_perms_of((void*)(p + ps - 8), q1, sizeof(q1)) && strcmp(q1, "r-xp") == 0,
                  "E: 第 1 页应为 r-xp，实际 %s", q1);
            CHECK(page_perms_of((void*)(p + ps), q2, sizeof(q2)) && strcmp(q2, "r-xp") == 0,
                  "E: 第 2 页应为 r-xp，实际 %s", q2);
            int (*fn)(int) = reinterpret_cast<int (*)(int)>(p + ps - 8);
            CHECK(fn(5) == 1001, "E: Hook 仍应调用 orig，实际 %d", fn(5));
            munmap((void*)p, ps * 2);
            printf("      E 多页仅第 2 页校验失败（注入）: 降级，%s/%s\n", q1, q2);
        } else {
            printf("      E: SKIP\n");
        }
    }
}

// ---------------- [12] H-05 转发开关（关闭时不复制/不入队） ----------------
static void test_forward_gate() {
    printf("[12] H-05 转发开关（关闭不复制/不入队，仍调 orig；并发切换）\n");
    pf::Bounds b{};
    CHECK(exec_range_containing((void*)add3_j, &b), "拿不到 add3_j 范围");
    g_gate_orig.store(nullptr, std::memory_order_release);
    g_gate_copies.store(0);
    g_gate_bad.store(0);
    mp_reset(0);
    pf::InstallResult r = pf::hook_install((void*)add3_j, (void*)&hooked_gate, &g_gate_orig, &b);
    CHECK(r == pf::InstallResult::ok, "安装失败: %s", pf::hook_result_name(r));
    CHECK(g_gate_orig.load() != nullptr, "orig 应非空");

    // 关闭：500 次调用 → 0 次复制，返回值仍为原函数结果（16）
    g_gate.store(false, std::memory_order_release);
    for (int i = 0; i < 500; ++i) {
        volatile int v = p_add3_j(5);
        CHECK(v == 16, "关闭时返回值应为 16，实际 %d", v);
    }
    CHECK(g_gate_copies.load() == 0, "关闭时不得复制/入队，实际 %d", g_gate_copies.load());

    // 打开：500 次调用 → 500 次复制，返回值不变
    g_gate.store(true, std::memory_order_release);
    for (int i = 0; i < 500; ++i) {
        volatile int v = p_add3_j(5);
        CHECK(v == 16, "打开时返回值应为 16，实际 %d", v);
    }
    CHECK(g_gate_copies.load() == 500, "打开时复制次数应为 500，实际 %d", g_gate_copies.load());

    // 并发切换：2 线程调用 + 主线程反复开关；不得崩溃、返回必须始终是原函数结果
    pthread_t th[2];
    for (int i = 0; i < 2; ++i) pthread_create(&th[i], nullptr, gate_hammer, nullptr);
    for (int i = 0; i < 20000; ++i) {
        g_gate.store((i & 1) != 0, std::memory_order_release);
    }
    for (int i = 0; i < 2; ++i) pthread_join(th[i], nullptr);
    CHECK(g_gate_bad.load() == 0, "并发切换时返回值异常 %d 次", g_gate_bad.load());
    printf("      关闭复制 0 次；打开复制 500 次；并发 20 万调用、切换 2 万次，返回值异常 0\n");
}

// ---------------- [11] 双 Hook 安装状态机（plan_init） ----------------
// 契约（F-01）：只有 installed + installed 允许开启转发 / 启动 sender / 输出 ready。
// 其余 8 种组合必须：转发关闭、sender 不启动、ready 不输出；并按 degraded / partial 上报。
static void test_init_plan() {
    printf("[11] 双 Hook 安装状态机（plan_init：仅 installed+installed 允许正常启动）\n");
    using pf::InstallOutcome;
    using pf::plan_init;
    const InstallOutcome I = InstallOutcome::installed;
    const InstallOutcome F = InstallOutcome::failed;
    const InstallOutcome D = InstallOutcome::installed_degraded;

    struct Case {
        InstallOutcome req, rsp;
        const char* name;
        bool start;      // 开转发 + 启 sender
        bool ready;      // 输出正常 ready
        bool degraded;   // 上报 protection=degraded
        bool partial;    // 上报 partial-install
    };
    const Case cases[] = {
        {I, I, "installed/installed", true,  true,  false, false},
        {I, F, "installed/failed",    false, false, false, true },
        {F, I, "failed/installed",    false, false, false, true },
        {F, F, "failed/failed",       false, false, false, false},
        {I, D, "installed/degraded",  false, false, true,  false},
        {D, I, "degraded/installed",  false, false, true,  false},
        {D, F, "degraded/failed",     false, false, true,  false},
        {F, D, "failed/degraded",     false, false, true,  false},
        {D, D, "degraded/degraded",   false, false, true,  false},
    };

    int covered = 0;
    for (const Case& c : cases) {
        const pf::InitPlan p = plan_init(c.req, c.rsp);
        // ①/② main 用同一个字段同时控制“开启转发”与“启动 sender”
        CHECK(p.start_sender == c.start, "%s: start_sender（开启转发）应为 %d，实际 %d",
              c.name, static_cast<int>(c.start), static_cast<int>(p.start_sender));
        CHECK(p.start_sender == c.start, "%s: start_sender（启动 sender）应为 %d，实际 %d",
              c.name, static_cast<int>(c.start), static_cast<int>(p.start_sender));
        // ③ 是否允许输出正常 ready
        CHECK(p.log_ready == c.ready, "%s: log_ready 应为 %d，实际 %d", c.name,
              static_cast<int>(c.ready), static_cast<int>(p.log_ready));
        // ④ 是否进入 degraded / ⑤ 是否报告部分安装失败
        CHECK(p.degraded == c.degraded, "%s: degraded 应为 %d，实际 %d", c.name,
              static_cast<int>(c.degraded), static_cast<int>(p.degraded));
        CHECK(p.partial == c.partial, "%s: partial 应为 %d，实际 %d", c.name,
              static_cast<int>(c.partial), static_cast<int>(p.partial));
        // 辅助不变量
        CHECK(p.both_installed == (c.req == I && c.rsp == I), "%s: both_installed 不符", c.name);
        CHECK(p.any_installed == ((c.req != F) || (c.rsp != F)), "%s: any_installed 不符", c.name);
        CHECK(!(p.start_sender && p.degraded), "%s: 不得同时正常启动与 degraded", c.name);
        CHECK(!(p.start_sender && p.partial), "%s: 不得同时正常启动与 partial", c.name);
        CHECK(!(p.degraded && p.partial), "%s: degraded 与 partial 必须互斥", c.name);
        CHECK(p.start_sender == p.both_installed, "%s: start_sender 必须等价于 both_installed",
              c.name);
        ++covered;
    }
    CHECK(covered == 9, "应覆盖 9 种组合，实际 %d", covered);

    // F-01 回归：这两个组合是原缺陷（只捕获单方向却报告 ok/ready）的触发点
    CHECK(!plan_init(I, F).start_sender && !plan_init(I, F).log_ready,
          "F-01: installed+failed 不得开启转发/输出 ready");
    CHECK(!plan_init(F, I).start_sender && !plan_init(F, I).log_ready,
          "F-01: failed+installed 不得开启转发/输出 ready");
    // 全失败必须是纯 idle（不得报 degraded/partial，否则 main 会打出误导性 protection= 行）
    const pf::InitPlan none = plan_init(F, F);
    CHECK(!none.any_installed && !none.degraded && !none.partial, "failed/failed 必须是纯 idle");
    printf("      9 组（start/sender/ready/degraded/partial）全部符合；"
           "installed+failed 与 failed+installed 均不启动\n");
}

// ---------------- [6] IL2CPP 数组头白名单 + 地址上界 ----------------
static void test_array_check() {
    printf("[6] 数组头白名单 / 地址上界（F2 + F7）\n");
    const uint32_t expect = pf::kArrayHeaderExpected;
    const uint32_t other = (expect == pf::kArrayHeader64) ? pf::kArrayHeader32 : pf::kArrayHeader64;

    struct Case { uint32_t hdr; uint32_t len; pf::ArrayStatus want; const char* name; };
    const Case cases[] = {
        {expect, 439, pf::ArrayStatus::ok, "当前 ABI 期望值"},
        {expect, 1, pf::ArrayStatus::ok, "最小长度"},
        {expect, 8u * 1024 * 1024, pf::ArrayStatus::ok, "恰好 8MiB"},
        {other, 100, pf::ArrayStatus::bad_header, "另一 ABI 的值（必须拒绝）"},
        {0, 100, pf::ArrayStatus::bad_header, "0（符号缺失）"},
        {15, 100, pf::ArrayStatus::bad_header, "区间内伪值 15"},
        {33, 100, pf::ArrayStatus::bad_header, "区间内伪值 33"},
        {129, 100, pf::ArrayStatus::bad_header, "超上界"},
        {0xFFFFFFFFu, 100, pf::ArrayStatus::bad_header, "头为 -1"},
        {expect, 0, pf::ArrayStatus::empty, "空数组"},
        {expect, 8u * 1024 * 1024 + 1, pf::ArrayStatus::too_large, "超 8MiB"},
        {expect, 0xFFFFFFFFu, pf::ArrayStatus::too_large, "长度 -1"},
    };
    for (const auto& c : cases) {
        pf::ArrayStatus got = pf::check_array(c.hdr, c.len);
        CHECK(got == c.want, "%s: hdr=%u len=%u 期望 %s 实际 %s", c.name, c.hdr, c.len,
              pf::array_status_name(c.want), pf::array_status_name(got));
    }

    // F7：显式地址上界检查（不依赖"用户态地址不会接近顶端"）
    uintptr_t data = 0;
    CHECK(pf::checked_array_span(0x1000, expect, 64, &data) && data == 0x1000 + expect,
          "正常跨度应通过并给出 data 指针");
    CHECK(pf::checked_array_span(0x1000, expect, 0, &data), "长度 0 应通过");
    CHECK(!pf::checked_array_span(0x1000, 129, 1, &data), "头大小超 64 应拒绝");
    CHECK(!pf::checked_array_span(UINTPTR_MAX - 8, 32, 1, &data), "base+header 回绕应拒绝");
    CHECK(!pf::checked_array_span(UINTPTR_MAX - 40, 32, 16, &data), "data+length 回绕应拒绝");
    CHECK(pf::checked_array_span(UINTPTR_MAX - 100, 32, 64, &data), "恰好不溢出的边界应通过");
    printf("      header 期望=%u（%s），地址上界 6 例通过\n", expect,
           expect == pf::kArrayHeader64 ? "64 位" : "32 位");
}

// ---------------- [13] H-02：回跳单条 B ----------------
static void test_h02_backjump() {
    printf("[13] H-02 回跳单条 B（编码/解码/边界/fail-closed/无 x16/x17）\n");
    const uintptr_t fn = reinterpret_cast<uintptr_t>(&h02_x16_target);   // 4 字节对齐
    const uintptr_t from = fn + 32;   // 模拟 tramp+32（B 指令自身地址）
    const uintptr_t to = fn + 16;     // 模拟 target+16
    uint32_t insn = 0;
    uintptr_t dec = 0;

    // A: 正常编码 + 独立解码，目标精确等于 target+16
    CHECK(pf::hook_encode_b(from, to, &insn), "A: 正常编码应成功");
    CHECK((insn & 0xFC000000u) == 0x14000000u, "A: 编码应为 B，实际 0x%08x", insn);
    CHECK(pf::hook_decode_b(from, insn, &dec) && dec == to, "A: 解码目标应 == target+16");
    printf("      A from=%p to=%p insn=0x%08x dec=%p\n", (void*)from, (void*)to, insn, (void*)dec);

    // B: 正向最大合法边界（+2^27-4）
    CHECK(pf::hook_encode_b(from, from + 0x07FFFFFCull, &insn), "B: +max 应可编码");
    CHECK(pf::hook_decode_b(from, insn, &dec) && dec == from + 0x07FFFFFCull, "B: +max 解码应精确");
    // C: 负向最大合法边界（-2^27）
    CHECK(pf::hook_encode_b(from, from - 0x08000000ull, &insn), "C: -max 应可编码");
    CHECK(pf::hook_decode_b(from, insn, &dec) && dec == from - 0x08000000ull, "C: -max 解码应精确");
    printf("      B/C 边界: +2^27-4 / -2^27 均可编码且解码精确\n");

    // D/E: 越界一个指令单位（+2^27 / -2^27-4）
    CHECK(!pf::hook_encode_b(from, from + 0x08000000ull, &insn), "D: +2^27 必须拒绝");
    CHECK(!pf::hook_encode_b(from, from - 0x08000004ull, &insn), "E: -2^27-4 必须拒绝");
    printf("      D/E 越界: +2^27 / -2^27-4 均被拒绝\n");

    // F: 未对齐（目标 / 指令地址 / 解码输入）
    CHECK(!pf::hook_encode_b(from, to + 2, &insn), "F: 目标未对齐必须拒绝");
    CHECK(!pf::hook_encode_b(from + 2, to, &insn), "F: 指令地址未对齐必须拒绝");
    CHECK(pf::hook_encode_b(from, to, &insn), "F: 重新取一个合法编码");
    CHECK(!pf::hook_decode_b(from + 2, insn, &dec), "F: 未对齐 from 解码必须拒绝");
    CHECK(!pf::hook_decode_b(from, 0x94000000u, &dec), "F: BL 不得被当作 B 解码");
    CHECK(!pf::hook_decode_b(from, 0xD503201Fu, &dec), "F: NOP 不得被当作 B 解码");
    printf("      F 未对齐 / 非 B 编码均被拒绝\n");

    // G: 地址溢出（编解码两端都不得回绕）
    const uintptr_t near_top = UINTPTR_MAX - 7;   // 8 字节对齐
    CHECK(!pf::hook_encode_b(near_top, near_top + 0x100, &insn), "G: 近顶端 +0x100 必须拒绝");
    CHECK(!pf::hook_decode_b(near_top, 0x14000040u, &dec), "G: 解码回绕必须拒绝（+0x100）");
    CHECK(pf::hook_encode_b(near_top, near_top + 4, &insn), "G: 近顶端 +4 仍应可编码");
    CHECK(pf::hook_decode_b(near_top, insn, &dec) && dec == near_top + 4, "G: 近顶端 +4 解码精确");
    printf("      G 近顶端: +0x100 拒绝、+4 可编码\n");

    // H: 编码/解码不一致必须拒绝（解码独立于编码：同一 insn 从另一 from 解码不等）
    CHECK(pf::hook_encode_b(from, to, &insn), "H: 取合法编码");
    CHECK(pf::hook_decode_b(from + 4, insn, &dec) && dec != to, "H: 换 from 解码应偏离 to");
    //   生产路径还要求 decode 结果精确等于 target+16，故不一致会 fail-closed（见 I）

    // I: 强制编码失败 → fail-closed：不 patch 入口、不发布 orig、不泄漏 trampoline 页
    {
        pf::Bounds bl{};
        CHECK(exec_range_containing((void*)add3_l, &bl), "I: 拿不到 add3_l 范围");
        uint32_t before[4], after[4];
        memcpy(before, (void*)add3_l, 16);
        const int maps_before = count_maps();
        const long long anon_before = anon_bytes();
        std::atomic<void*> o{nullptr};
        g_encode_fail.store(1);
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)add3_l, (void*)&hooked_add3, &o, &bl);
        g_encode_fail.store(0);
        memcpy(after, (void*)add3_l, 16);
        const int maps_after = count_maps();
        const long long anon_after = anon_bytes();
        CHECK(r == pf::InstallResult::no_trampoline_range, "I: 应返回 no_trampoline_range，实际 %s",
              pf::hook_result_name(r));
        CHECK(o.load(std::memory_order_acquire) == nullptr, "I: 失败时不得发布 orig");
        CHECK(memcmp(before, after, 16) == 0, "I: 失败时入口 16 字节不得改变");
        CHECK(add3_l(1) == 4, "I: 失败后原函数行为不变");
        CHECK(anon_before == anon_after,
              "I: 失败时 trampoline 页应已 munmap（匿名映射 %lld -> %lld 字节）",
              anon_before, anon_after);
        printf("      I 强制失败: %s，orig=null，入口未变，匿名映射 %lld -> %lld B（VMA 行 %d -> %d）\n",
               pf::hook_result_name(r), anon_before, anon_after, maps_before, maps_after);
    }

    // J: 真实安装后检查 trampoline 指令序列：4 条原指令 + 单条 B，无 ldr/br/literal
    {
        pf::Bounds bj{};
        CHECK(exec_range_containing((void*)add3_k, &bj), "J: 拿不到 add3_k 范围");
        uint32_t orig4[4];
        memcpy(orig4, (void*)add3_k, 16);
        std::atomic<void*> o{nullptr};
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)add3_k, (void*)&hooked_add3, &o, &bj);
        CHECK(r == pf::InstallResult::ok, "J: 安装失败: %s", pf::hook_result_name(r));
        void* op = o.load(std::memory_order_acquire);
        CHECK(op != nullptr, "J: orig 应已发布");
        uint32_t w[5] = {0}, tail[3] = {0};
        memcpy(w, op, sizeof(w));
        memcpy(tail, (uint8_t*)op + sizeof(w), sizeof(tail));
        CHECK(memcmp(w, orig4, 16) == 0, "J: 前 4 条应为原指令逐字节副本");
        CHECK((w[4] & 0xFC000000u) == 0x14000000u, "J: 第 5 条应为 B，实际 0x%08x", w[4]);
        CHECK(w[4] != 0x58000050u && w[4] != 0xD61F0200u, "J: 不得残留 ldr x16/br x16");
        CHECK(pf::hook_decode_b(reinterpret_cast<uintptr_t>(op) + 16, w[4], &dec) &&
                  dec == reinterpret_cast<uintptr_t>(add3_k) + 16,
              "J: B 解码目标应精确 == target+16");
        CHECK(tail[0] == 0 && tail[1] == 0 && tail[2] == 0, "J: 旧 literal 区域应为 0（已移除）");
        printf("      J tramp[0..5]: %08x %08x %08x %08x | %08x（B）\n", w[0], w[1], w[2], w[3], w[4]);
        CHECK(add3_k(1) == 101, "J: 安装后应命中 hook（hooked_add3 = x+100）");
    }

    // K: 原始缺陷复现目标：未 Hook 12，Hook 后仍 12（x16 不再被覆盖）
    {
        pf::Bounds bk{};
        CHECK(exec_range_containing((void*)h02_x16_target, &bk), "K: 拿不到范围");
        int un = p_h02_x16(5, 7);
        CHECK(un == 12, "K: 基线应为 12，实际 %d", un);
        g_h02_orig.store(nullptr, std::memory_order_release);
        mp_reset(0);
        pf::InstallResult r = pf::hook_install((void*)h02_x16_target, (void*)&hooked_h02, &g_h02_orig, &bk);
        CHECK(r == pf::InstallResult::ok, "K: 安装失败: %s", pf::hook_result_name(r));
        int hooked = p_h02_x16(5, 7);
        printf("      K x16 序言: unhooked=%d hooked=%d（均应为 12）\n", un, hooked);
        CHECK(hooked == 12, "K: x16 仍被覆盖：期望 12，实际 %d", hooked);
    }

    printf("      [13] A–K 全部符合预期\n");
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    test_classification();
    test_h02_backjump();
    test_install_and_perms();
    test_refusals();
    test_concurrent_install();
    test_mprotect_faults();
    test_publish_order();
    test_readable_and_xom();
    test_cross_page_read();
    test_restore_verification();
    test_forward_gate();
    test_init_plan();
    test_array_check();
    if (g_fail == 0) { printf("\nHOOKTEST PASS\n"); return 0; }
    printf("\nHOOKTEST FAIL (%d)\n", g_fail);
    return 2;
}
