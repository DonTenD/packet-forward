// Phase P1.9.1 · `settle_wait()` 边界修复测试
//
// 动机：P1.9 的实现含 `if (left >= remain) return 0;` —— 当 `sleep(2)` **立即被
//   信号中断**（POSIX 返回剩余 2，即 `left == remain`）时被误判为"已完成"，
//   实际**一秒都没睡**。P1.9.1 修正为：`left == remain` 必须**继续等待**。
//
// 本测试**直接包含生产头 `jni/settle_wait.h`**，通过同名强符号覆盖 `sleep()`
//   注入确定性脚本（不修改生产代码、不依赖真实时序）。
//
// 覆盖：
//   S-1  无中断：请求 2 → 返回 0，调用 1 次，请求总和 2
//   S-2  一次中断：请求 2 → 返回 1 → 请求 1 → 返回 0，共 2 次，请求和 3
//   S-3  多次中断：请求 3 → 2 → 1 → 0，共 3 次，请求和 6
//   S-4  **立即中断（P1.9.1 核心）**：请求 2 → 返回 2（left == remain）→ **必须继续**，不得提前返回
//   S-5  **连续立即中断**：多次返回与请求相同的值 → 仍不得提前结束
//   S-6  返回 0 正常结束
//   S-7  total_sec = 0 → 不调用 sleep
//   S-8  每次请求值递减正确性（1,1 / 3,2,1 / 2,2 / 2,2,2,2 …）
//   S-9  异常返回值（left > remain）→ 停止（防死循环），不视为成功等待
//
// 用法: host_settle_wait_test
#include "settle_wait.h"

#include <cstdio>
#include <cstdlib>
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

// ---- `sleep` 替身：按脚本返回剩余秒数，并记录每次请求 ----------------------
static unsigned int g_sleep_calls = 0;
static unsigned int g_sleep_max_requests = 16;   // 安全阀：疑似死循环时中止
static std::vector<unsigned int> g_requests;     // 每次请求的秒数
static unsigned int g_script[16] = {0};
static int g_script_len = 0;
static int g_script_pos = 0;

extern "C" unsigned int sleep(unsigned int seconds) {
    ++g_sleep_calls;
    g_requests.push_back(seconds);
    if (g_sleep_calls > g_sleep_max_requests) {
        printf("  FATAL: sleep 调用次数超过安全阀（疑似死循环）\n");
        exit(2);
    }
    if (g_script_pos < g_script_len) return g_script[g_script_pos++];
    return 0;   // 脚本耗尽 ⇒ 视为睡满
}

static void reset(unsigned int max_calls = 16) {
    g_sleep_calls = 0;
    g_sleep_max_requests = max_calls;
    g_requests.clear();
    g_script_len = 0;
    g_script_pos = 0;
}

static void script(std::initializer_list<unsigned int> v) {
    g_script_len = 0;
    g_script_pos = 0;
    for (unsigned int x : v) {
        if (g_script_len < 16) g_script[g_script_len++] = x;
    }
}

int main() {
    printf("P1.9.1 SETTLE WAIT BOUNDARY (host)\n");

    // ---- S-1：无中断 ----
    {
        reset();
        script({0});
        CHECK(pf::settle_wait(2) == 0, "S-1 返回 0");
        CHECK(g_sleep_calls == 1, "S-1 sleep 调用 1 次（实际 %u）", g_sleep_calls);
        CHECK(g_requests.size() == 1 && g_requests[0] == 2, "S-1 请求值应为 2");
    }

    // ---- S-2：一次中断（请求 2 → 剩 1 → 请求 1 → 完成）----
    {
        reset();
        script({1, 0});
        CHECK(pf::settle_wait(2) == 0, "S-2 返回 0");
        CHECK(g_sleep_calls == 2, "S-2 sleep 调用 2 次（实际 %u）", g_sleep_calls);
        CHECK(g_requests.size() == 2 && g_requests[0] == 2 && g_requests[1] == 1,
              "S-2 请求序列应为 [2,1]");
    }

    // ---- S-3：多次中断（3 → 2 → 1 → 完成）----
    {
        reset();
        script({2, 1, 0});
        CHECK(pf::settle_wait(3) == 0, "S-3 返回 0");
        CHECK(g_sleep_calls == 3, "S-3 sleep 调用 3 次（实际 %u）", g_sleep_calls);
        CHECK(g_requests.size() == 3 && g_requests[0] == 3 && g_requests[1] == 2 &&
                  g_requests[2] == 1,
              "S-3 请求序列应为 [3,2,1]");
    }

    // ---- S-4：**立即中断**（核心回归）-----
    //   sleep(2) 立即被中断 ⇒ POSIX 返回 2（left == remain）。
    //   旧实现 `if (left >= remain) return 0;` 会**直接返回**（实际 0 秒未睡）。
    //   新实现必须继续：请求 2 → 返回 2 → 再请求 2 → 返回 0。
    {
        reset();
        script({2, 0});
        CHECK(pf::settle_wait(2) == 0, "S-4 返回 0");
        CHECK(g_sleep_calls == 2, "S-4 立即中断后**必须继续等待**（sleep 应调用 2 次，实际 %u）",
              g_sleep_calls);
        CHECK(g_requests.size() == 2 && g_requests[0] == 2 && g_requests[1] == 2,
              "S-4 请求序列应为 [2,2]（旧实现会是 [2]）");
    }

    // ---- S-5：连续立即中断（多次 left == remain，仍不得提前结束）----
    {
        reset();
        // 请求 2 连续 3 次都返回 2，第 4 次才睡满
        script({2, 2, 2, 0});
        CHECK(pf::settle_wait(2) == 0, "S-5 返回 0");
        CHECK(g_sleep_calls == 4, "S-5 连续立即中断应继续到睡满（sleep 应为 4 次，实际 %u）",
              g_sleep_calls);
        bool all_two = !g_requests.empty();
        for (unsigned int r : g_requests) if (r != 2) all_two = false;
        CHECK(all_two, "S-5 每次请求值均应为 2");
    }
    {
        // 请求 3 连续两次立即中断（返回 3），第三次睡满
        reset();
        script({3, 3, 0});
        CHECK(pf::settle_wait(3) == 0, "S-5b 返回 0");
        CHECK(g_sleep_calls == 3, "S-5b 应为 3 次（实际 %u）", g_sleep_calls);
    }

    // ---- S-6：返回 0 正常结束（已在 S-1..S-5 覆盖，此处单独断言）----
    {
        reset();
        script({0});
        CHECK(pf::settle_wait(1) == 0, "S-6 返回 0");
        CHECK(g_sleep_calls == 1, "S-6 只调用 1 次");
    }

    // ---- S-7：total_sec = 0 → 不调用 sleep ----
    {
        reset();
        CHECK(pf::settle_wait(0) == 0, "S-7 返回 0");
        CHECK(g_sleep_calls == 0, "S-7 不得调用 sleep（实际 %u）", g_sleep_calls);
    }

    // ---- S-8：请求值递减/保持的正确性（组合校验）----
    {
        // 递减：5 → 3 → 1 → 0
        reset();
        script({3, 1, 0});
        pf::settle_wait(5);
        CHECK(g_requests.size() == 3 && g_requests[0] == 5 && g_requests[1] == 3 &&
                  g_requests[2] == 1,
              "S-8 递减序列应为 [5,3,1]");
    }
    {
        // 保持：2 → 2 → 1 → 0（先立即中断，再部分中断）
        reset();
        script({2, 1, 0});
        pf::settle_wait(2);
        CHECK(g_requests.size() == 3 && g_requests[0] == 2 && g_requests[1] == 2 &&
                  g_requests[2] == 1,
              "S-8b 序列应为 [2,2,1]");
    }

    // ---- S-9：异常返回值（left > remain，违反 POSIX）→ 停止，防死循环 ----
    {
        reset(4);
        script({99});   // 请求 2，返回 99（不可能）
        unsigned int r = pf::settle_wait(2);
        CHECK(r == 0, "S-9 应安全返回（%u）", r);
        CHECK(g_sleep_calls == 1, "S-9 异常值不得反复调用（实际 %u）", g_sleep_calls);
    }

    printf("\n%s: %d checks, %d failed\n",
           g_fail ? "P1.9.1 SETTLE WAIT BOUNDARY FAIL" : "P1.9.1 SETTLE WAIT BOUNDARY PASS",
           g_cases, g_fail);
    printf("%s\n", g_fail ? "P1.9.1 SETTLE WAIT HOST TEST FAIL"
                          : "P1.9.1 SETTLE WAIT HOST TEST PASS");
    return g_fail ? 1 : 0;
}
