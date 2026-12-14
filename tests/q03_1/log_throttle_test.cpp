// Q-03.1 独立验证：Hook 日志限频用的无锁原子状态（生产 log_throttle.h / config.h 同一实现）
//
//  A claim_log_budget：并发领取恰好上限次；耗尽后不再增长
//  B note_array_status / should_log_array_status：顺序语义 + 并发（无数据竞争、日志总数有上限）
//  C span overflow 预算：重复触发最多 kSpanOverflowLogLimit 条
//  D logFirst 配置钳制：缺失/负数/非数字/超上限/0/正常值
//  E 通过 load_config 的端到端钳制（临时 JSON，不触碰真实配置）
//
// 说明：main_zygisk.cpp 的两个 Hook 无法脱离 Zygisk/IL2CPP 独立链接，
//       本程序验证的是其日志限频所依赖的**同一份生产实现**；orig() 顺序/返回值由源码
//       diff + 设备 hooktest 回归覆盖（见报告）。

#include "log_throttle.h"
#include "config.h"

#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

// 生产类型必须是 lock-free 原子（不得退化为内部 mutex）
static_assert(std::atomic<uint32_t>::is_always_lock_free, "uint32 atomics must be lock-free");

int g_fail = 0;
#define CHECK(cond, fmt, ...)                                                     \
    do {                                                                          \
        if (!(cond)) { printf("  FAIL(line %d): " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

struct BudgetArg {
    std::atomic<uint32_t>* budget;
    uint32_t limit;
    int iters;
    std::atomic<uint64_t> ok{0};
};

void* budget_worker(void* p) {
    BudgetArg* a = static_cast<BudgetArg*>(p);
    for (int i = 0; i < a->iters; ++i) {
        if (pf::claim_log_budget(*a->budget, a->limit)) a->ok.fetch_add(1);
    }
    return nullptr;
}

// 返回总成功数；同时检查计数器不超过 limit
static uint64_t run_budget(std::atomic<uint32_t>& b, uint32_t limit, int threads, int iters) {
    BudgetArg args[16];
    pthread_t th[16];
    if (threads > 16) threads = 16;
    for (int i = 0; i < threads; ++i) {
        args[i].budget = &b;
        args[i].limit = limit;
        args[i].iters = iters;
        pthread_create(&th[i], nullptr, budget_worker, &args[i]);
    }
    uint64_t total = 0;
    for (int i = 0; i < threads; ++i) {
        pthread_join(th[i], nullptr);
        total += args[i].ok.load();
    }
    CHECK(b.load() <= limit, "计数器(%u)不得超过上限(%u)", b.load(), limit);
    return total;
}

void test_budget() {
    printf("[A] claim_log_budget：并发领取/饱和\n");
    {
        std::atomic<uint32_t> b{0};
        uint64_t ok = run_budget(b, 8, 8, 5000);
        printf("      limit=8 8线程×5000: ok=%llu used=%u\n", (unsigned long long)ok, b.load());
        CHECK(ok == 8, "应恰好 8 次成功，实际 %llu", (unsigned long long)ok);
        CHECK(b.load() == 8, "used 应饱和在 8，实际 %u", b.load());
        uint64_t more = run_budget(b, 8, 8, 10000);
        CHECK(more == 0, "耗尽后不应再成功，实际 %llu", (unsigned long long)more);
        CHECK(b.load() == 8, "耗尽后计数不得增长，实际 %u", b.load());
    }
    {
        std::atomic<uint32_t> b{0};
        uint64_t ok = run_budget(b, 0, 4, 1000);
        CHECK(ok == 0 && b.load() == 0, "limit=0 应永不成功");
    }
    {
        std::atomic<uint32_t> b{0};
        uint64_t ok = run_budget(b, 1, 8, 2000);
        printf("      limit=1 8线程×2000: ok=%llu used=%u\n", (unsigned long long)ok, b.load());
        CHECK(ok == 1 && b.load() == 1, "limit=1 应恰好 1 次");
    }
    {
        std::atomic<uint32_t> b{0};
        uint64_t ok = run_budget(b, 64, 16, 2000);
        printf("      limit=64 16线程×2000: ok=%llu used=%u\n", (unsigned long long)ok, b.load());
        CHECK(ok == 64 && b.load() == 64, "limit=64 应恰好 64 次");
    }
}

struct StatusArg {
    std::atomic<uint32_t>* last;
    std::atomic<uint32_t>* logged;
    int iters;
    uint32_t seed;
    int fixed;   // 1 = 每线程固定状态；0 = 交替状态
    std::atomic<uint64_t> trues{0};
};

void* status_worker(void* p) {
    StatusArg* a = static_cast<StatusArg*>(p);
    for (int i = 0; i < a->iters; ++i) {
        uint32_t cur = a->fixed ? (a->seed & 3u)
                                : ((a->seed * 131u + static_cast<uint32_t>(i) * 17u) & 3u);
        if (pf::should_log_array_status(*a->last, *a->logged, cur)) a->trues.fetch_add(1);
    }
    return nullptr;
}

void test_status() {
    printf("[B] note_array_status（原子交换）/ should_log_array_status（交换+预算）\n");
    {
        std::atomic<uint32_t> last{0xFFFFFFFFu};
        CHECK(pf::note_array_status(last, 1) == true, "首次状态应返回 true");
        CHECK(pf::note_array_status(last, 1) == false, "相同状态应返回 false");
        CHECK(pf::note_array_status(last, 2) == true, "状态变化应返回 true");
        CHECK(pf::note_array_status(last, 1) == true, "变回旧状态应返回 true");
        CHECK(pf::note_array_status(last, 1) == false, "再次相同应返回 false");
        CHECK(last.load() == 1, "最终状态应为 1，实际 %u", last.load());
    }
    {
        // 顺序语义 + 预算上限（生产组合）
        std::atomic<uint32_t> last{0xFFFFFFFFu}, logged{0};
        int allowed = 0;
        for (int i = 0; i < 100; ++i) {
            uint32_t st = static_cast<uint32_t>(1 + (i & 1));   // 1/2 交替，每次都算"变化"
            if (pf::should_log_array_status(last, logged, st)) ++allowed;
        }
        printf("      顺序交替 100 次: 允许日志=%d 预算使用=%u（上限 %u）\n", allowed,
               logged.load(), pf::kArrayStatusLogLimit);
        CHECK(allowed == static_cast<int>(pf::kArrayStatusLogLimit), "应恰好允许 %u 条",
              pf::kArrayStatusLogLimit);
        CHECK(logged.load() == pf::kArrayStatusLogLimit, "预算应饱和");
    }
    struct Run {
        const char* name;
        int fixed;
    };
    const Run runs[] = {{"每线程固定状态（0..3，互相翻转）", 1}, {"交替状态", 0}};
    for (const auto& r : runs) {
        std::atomic<uint32_t> last{0xFFFFFFFFu}, logged{0};
        StatusArg args[8];
        pthread_t th[8];
        for (int i = 0; i < 8; ++i) {
            args[i].last = &last;
            args[i].logged = &logged;
            args[i].iters = 100000;
            args[i].seed = static_cast<uint32_t>(i + 1);
            args[i].fixed = r.fixed;
            pthread_create(&th[i], nullptr, status_worker, &args[i]);
        }
        uint64_t trues = 0;
        for (int i = 0; i < 8; ++i) {
            pthread_join(th[i], nullptr);
            trues += args[i].trues.load();
        }
        printf("      %s 8线程×100000: 日志=%llu 预算=%u 最终状态=%u\n", r.name,
               (unsigned long long)trues, logged.load(), last.load());
        CHECK(trues == pf::kArrayStatusLogLimit, "并发下总日志应恰好 = 预算上限 %u，实际 %llu",
              pf::kArrayStatusLogLimit, (unsigned long long)trues);
        CHECK(logged.load() == pf::kArrayStatusLogLimit, "预算应饱和");
        CHECK(last.load() <= 3u, "最终状态应来自写入集合 {0..3}，实际 %u", last.load());
    }
}

void test_overflow_budget() {
    printf("[C] span overflow 预算：重复触发不会无限增长\n");
    std::atomic<uint32_t> b{0};
    uint64_t first = 0, rest = 0;
    for (int i = 0; i < 10000; ++i) {
        if (pf::claim_log_budget(b, pf::kSpanOverflowLogLimit)) ++first;
    }
    for (int i = 0; i < 100000; ++i) {
        if (pf::claim_log_budget(b, pf::kSpanOverflowLogLimit)) ++rest;
    }
    printf("      limit=%u 10000 次: 允许=%llu；再 100000 次: 允许=%llu；used=%u\n",
           pf::kSpanOverflowLogLimit, (unsigned long long)first, (unsigned long long)rest, b.load());
    CHECK(first == pf::kSpanOverflowLogLimit, "应恰好允许 %u 条", pf::kSpanOverflowLogLimit);
    CHECK(rest == 0, "耗尽后不得再输出");
    CHECK(b.load() == pf::kSpanOverflowLogLimit, "计数应饱和");
}

struct ClampCase { const char* js; int want; const char* name; };

void test_log_first_clamp() {
    printf("[D] logFirst 解析钳制（默认 %d / 上限 %d）\n", pf::kLogFirstDefault, pf::kLogFirstMax);
    const ClampCase cases[] = {
        {"{}", pf::kLogFirstDefault, "缺失"},
        {"{\"logFirst\": 5}", 5, "正常 5"},
        {"{\"logFirst\": 0}", 0, "0（关闭）"},
        {"{\"logFirst\": -3}", pf::kLogFirstDefault, "负数"},
        {"{\"logFirst\": 64}", pf::kLogFirstMax, "上限 64"},
        {"{\"logFirst\": 65}", pf::kLogFirstMax, "超上限 65"},
        {"{\"logFirst\": 100000}", pf::kLogFirstMax, "超大 100000"},
        {"{\"logFirst\": \"abc\"}", pf::kLogFirstDefault, "非数字"},
        {"{\"logFirst\": }", pf::kLogFirstDefault, "空值"},
        {"{\"logFirst\": 999999999999999999999}", pf::kLogFirstMax, "strtol 溢出"},
        {"{\"logFirst\": 7abc}", 7, "前缀数字（宽松）"},
    };
    for (const auto& c : cases) {
        int got = pf::detail::get_log_first(c.js, pf::kLogFirstDefault);
        CHECK(got == c.want, "%s: 期望 %d 实际 %d", c.name, c.want, got);
    }
    printf("      %zu 个用例\n", sizeof(cases) / sizeof(cases[0]));
}

void test_load_config() {
    printf("[E] load_config 端到端钳制（临时 JSON）\n");
    const char* path = "/data/local/tmp/q031_cfg.json";
    struct Case { const char* json; int want; const char* name; };
    const Case cases[] = {
        {"{\"enable\": true, \"logFirst\": 5}", 5, "5"},
        {"{\"enable\": true, \"logFirst\": 1000}", pf::kLogFirstMax, "1000->64"},
        {"{\"enable\": true, \"logFirst\": -1}", pf::kLogFirstDefault, "-1->默认"},
        {"{\"enable\": true}", pf::kLogFirstDefault, "缺失->默认"},
    };
    const char* pats[] = {path};
    for (const auto& c : cases) {
        FILE* f = fopen(path, "wb");
        if (!f) { CHECK(false, "无法写临时配置"); return; }
        fputs(c.json, f);
        fclose(f);
        pf::ConfigPaths paths{"/data/local/tmp/q031_no_such_notifier", pats, 1};
        pf::Config cfg = pf::load_config("com.bilibili.umamusu", &paths);
        CHECK(cfg.log_first == c.want, "%s: 期望 %d 实际 %d", c.name, c.want, cfg.log_first);
        CHECK(cfg.enable, "%s: enable 应为 true", c.name);
    }
    unlink(path);
    printf("      4 个用例\n");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("Q03.1 日志限频原子状态验证（生产 log_throttle.h / config.h）\n");
    test_budget();
    test_status();
    test_overflow_budget();
    test_log_first_clamp();
    test_load_config();
    if (g_fail == 0) { printf("Q031TEST PASS\n"); return 0; }
    printf("Q031TEST FAIL (%d)\n", g_fail);
    return 2;
}
