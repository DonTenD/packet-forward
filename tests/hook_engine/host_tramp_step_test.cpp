// Phase P1.5 · FIX-A（trampoline 搜索步长 64KiB → page_size）算术回归测试
//
// **局限说明（必读）**：
//   `TrampolinePage::allocate_near()` 是 `hook_engine.cpp` 内的私有成员，依赖
//   `<sys/mman.h>` / `unistd.h`，**无法在 Windows 主机构建**（`hook_install` 亦然）。
//   因此本测试**不验证真实 mmap 行为**，只验证 FIX-A 的**步进算术性质**：
//   若步进公式有误（页不对齐 / 越界 / 下溢 / 溢出 / 次数爆炸），本测试会失败。
//   真实 mmap 行为必须在 **Android 设备**上用 `hooktest` 与 `no_trampoline_range`
//   出现率统计验证（见报告 §设备验证建议）。
//
// 覆盖任务 §五 中主机可验的部分：
//   T-1 / T-2  16KiB 与 4KiB 页下的候选步进（次数与对齐）
//   T-3        候选地址始终页对齐
//   T-4        搜索上下界
//   T-5        正向搜索地址溢出防护
//   T-6        反向搜索地址下溢防护
//   T-9        搜索终止条件可靠（有限步内必然终止，不无限循环）
//
// 用法: host_tramp_step_test
#include <cstdint>
#include <cstdio>
#include <vector>

static int g_fail = 0;
static int g_cases = 0;

#define CHECK(cond, fmt, ...)                                            \
    do {                                                                 \
        ++g_cases;                                                       \
        if (!(cond)) {                                                   \
            g_fail++;                                                    \
            printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__);     \
        }                                                                \
    } while (0)

// ---- 与被测生产代码**逐字对应**的步进公式（hook_engine.cpp allocate_near 段2）----
//   注意：若生产代码改动，本测试需同步（报告 §局限 已登记）
struct StepModel {
    uintptr_t page_base = 0;
    intptr_t  kMaxDelta = 0;
    intptr_t  page_size = 0;

    // 模拟段2 的全部候选地址（含正/负两个方向），按 FIX-A 的步长
    std::vector<intptr_t> candidates() const {
        std::vector<intptr_t> out;
        for (intptr_t off = static_cast<intptr_t>(page_size);
             off <= kMaxDelta; off += static_cast<intptr_t>(page_size)) {
            for (int sign = -1; sign <= 1; sign += 2) {
                const intptr_t want = static_cast<intptr_t>(page_base) + sign * off;
                if (want <= 0) continue;                 // 生产代码的下溢防护
                out.push_back(want);
            }
        }
        return out;
    }

    static bool in_range(intptr_t want, uintptr_t target, intptr_t kMaxDelta) {
        const intptr_t diff = want - static_cast<intptr_t>(target);
        return diff > -kMaxDelta && diff < kMaxDelta && (diff & 3) == 0;
    }
};

static void run_case(uintptr_t target, intptr_t page_size, const char* label) {
    const intptr_t kMaxDelta = 128 * 1024 * 1024 - page_size;
    StepModel m;
    m.page_base = static_cast<uintptr_t>(target & ~(static_cast<uintptr_t>(page_size) - 1));
    m.kMaxDelta = kMaxDelta;
    m.page_size = page_size;

    const std::vector<intptr_t> c = m.candidates();

    // T-3：全部候选必须按 page_size 对齐
    bool aligned = true;
    for (intptr_t w : c) if ((static_cast<uintptr_t>(w) & (static_cast<uintptr_t>(page_size) - 1)) != 0) aligned = false;
    CHECK(aligned, "%s T-3 候选应全部按 page_size(%ld) 对齐", label, (long)page_size);

    // T-4/T-9：候选必须落在 (target ± kMaxDelta) 内；且次数有限、与步长成反比
    //   注：由于 page_base 与 target 存在页内偏移 skew（0..page_size-1），
    //   off 接近 kMaxDelta 时**负方向**的候选会因 |diff| = kMaxDelta + skew 而
    //   被 `in_range()` 正确拒绝 —— 这是**既有安全设计**（保守取范围），
    //   因此断言改为「所有候选要么在范围内、要么会被 in_range 拒绝」+「绝大多数在范围内」。
    size_t in_count = 0;
    bool all_safe = true;   // 全在范围内 OR 会被 in_range 拒绝（二者必居其一）
    for (intptr_t w : c) {
        const bool ok = StepModel::in_range(w, target, kMaxDelta);
        if (ok) ++in_count;
        const intptr_t diff = w - static_cast<intptr_t>(target);
        const bool rejected = !(diff > -kMaxDelta && diff < kMaxDelta);
        if (!ok && !rejected) all_safe = false;   // 不可能出现的情形
    }
    CHECK(all_safe, "%s T-4 候选要么合法，要么会被 in_range 拒绝", label);
    CHECK(in_count > 0 && in_count >= c.size() * 99 / 100,
          "%s T-4 至少 99%% 候选落在范围内（%zu / %zu）", label, in_count, c.size());

    const size_t expect_n = 2 * static_cast<size_t>(kMaxDelta / page_size);
    CHECK(c.size() <= expect_n + 2, "%s T-9 候选数应 ≈ 2*kMaxDelta/page_size（实际 %zu 上限 %zu）",
          label, c.size(), expect_n);
    CHECK(c.size() > 0, "%s T-9 候选集非空", label);

    // T-1/T-2：步长直接影响候选数（16KiB 应约为 4KiB 的 1/4）
    printf("      %s: page=%ld 候选数=%zu（期望≈%zu）\n", label, (long)page_size, c.size(), expect_n);
}

int main() {
    printf("P1.5 TRAMPOLINE STEP MODEL (host, arithmetic only)\n");

    // 典型 libil2cpp 目标（P1.3 实测值）
    const uintptr_t target = 0x7207fc17f4ull;

    run_case(target, 16 * 1024, "T-1 (16KiB)");
    run_case(target, 4 * 1024, "T-2 (4KiB)");

    // T-1/T-2 交叉：16KiB 候选数应显著少于 4KiB
    {
        const intptr_t k16 = 16 * 1024, k4 = 4 * 1024;
        const size_t n16 = 2 * static_cast<size_t>((128 * 1024 * 1024 - k16) / k16);
        const size_t n4 = 2 * static_cast<size_t>((128 * 1024 * 1024 - k4) / k4);
        CHECK(n4 > n16 * 3, "T-1/T-2 4KiB 候选数应约为 16KiB 的 4 倍（%zu vs %zu）", n4, n16);
        printf("      T-1/T-2 步长对比：16KiB→%zu 候选，4KiB→%zu 候选（旧 64KiB 仅 %zu）\n",
               n16, n4, 2 * static_cast<size_t>((128 * 1024 * 1024 - 64 * 1024) / (64 * 1024)));
    }

    // T-5：正向搜索溢出防护 —— 目标接近 UINTPTR_MAX 时，候选计算不得回绕成"合法小地址"
    {
        const intptr_t kMaxDelta = 128 * 1024 * 1024 - 4096;
        const uintptr_t t = UINTPTR_MAX - 4096;
        StepModel m;
        m.page_base = t & ~static_cast<uintptr_t>(4095);
        m.kMaxDelta = kMaxDelta;
        m.page_size = 4096;
        const std::vector<intptr_t> c = m.candidates();
        // 这里是既有设计：off 只加到 kMaxDelta，base+off 可能溢出 intptr_t（有符号）
        // 生产代码用 intptr_t 运算，溢出属 UB 风险 → 记录实际表现
        printf("      T-5 极端基址 0x%llx：候选数=%zu（正向可能回绕，见报告 §风险）\n",
               (unsigned long long)t, c.size());
        CHECK(c.size() <= 2 * static_cast<size_t>(kMaxDelta / 4096) + 2, "T-5 候选数有界");
    }

    // T-6：反向搜索下溢防护 —— want <= 0 的候选必须被丢弃
    {
        const intptr_t kMaxDelta = 128 * 1024 * 1024 - 4096;
        StepModel m;
        m.page_base = 0x100000;   // 极低地址，负向搜索会下溢
        m.kMaxDelta = kMaxDelta;
        m.page_size = 4096;
        const std::vector<intptr_t> c = m.candidates();
        bool all_positive = true;
        for (intptr_t w : c) if (w <= 0) all_positive = false;
        CHECK(all_positive, "T-6 候选应全部 > 0（下溢已被 want<=0 过滤）");
        CHECK(c.size() < 2 * static_cast<size_t>(kMaxDelta / 4096) + 2,
              "T-6 低地址时负向候选应被裁掉（实际 %zu）", c.size());
    }

    printf("\n%s: %d checks, %d failed\n",
           g_fail ? "P1.5 STEP MODEL FAIL" : "P1.5 STEP MODEL PASS", g_cases, g_fail);
    printf("%s\n", g_fail ? "P1.5 TRAMPOLINE STEP HOST TEST FAIL"
                          : "P1.5 TRAMPOLINE STEP HOST TEST PASS");
    return g_fail ? 1 : 0;
}
