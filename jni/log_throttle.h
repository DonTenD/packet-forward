#pragma once
// Q-03.1：Hook 日志限频用的无锁原子状态。
//   * 不引入 mutex / 条件变量 / 任何阻塞式同步；
//   * 计数饱和在配置上限，不会无限增长；
//   * 供 main_zygisk.cpp 与独立测试共用同一实现。
#include <atomic>
#include <cstdint>

namespace pf {

// 单进程内 "array span overflow" 日志的硬上限：超过后完全静默（仍返回 nullptr 拒绝事件）。
// 取 3 是为了保留"确有异常"的证据，同时保证病态输入不会在每次 Hook 调用时刷屏。
constexpr uint32_t kSpanOverflowLogLimit = 3;

// 单进程内 "数组状态变化" 日志的硬上限。
// 说明：仅靠"变化即打"无法覆盖两个 call site 使用不同拒绝状态时的来回翻转
// （会退化为每事件一条）；因此再加一个饱和预算，最多 8 条/进程。
constexpr uint32_t kArrayStatusLogLimit = 8;

// 饱和式日志预算：最多允许 limit 次"成功领取"。
//   * 无锁、非阻塞：compare_exchange_weak 的重试次数受并发写者数量限制；
//   * 计数上限为 limit（领取失败时不再写入），因此不会无限增长；
//   * limit == 0 时永远返回 false（关闭该类日志）。
inline bool claim_log_budget(std::atomic<uint32_t>& used, uint32_t limit) {
    if (limit == 0) return false;
    uint32_t cur = used.load(std::memory_order_relaxed);
    for (;;) {
        if (cur >= limit) return false;
        if (used.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed,
                                       std::memory_order_relaxed)) {
            return true;
        }
    }
}

// 数组状态变化的"单次日志"判定：返回 true 表示本次观察到的状态与已记录状态不同。
// 并发语义（明确定义，不夸大）：
//   * 用原子 exchange 取代普通变量，消除数据竞争；
//   * 并发状态转换可能**合并**（某个中间状态未被任何线程观察到就再次变化）或
//     **偶发重复**（A→B→A 的乱序交错），但不会出现同一状态反复刷屏；
//   * 不阻塞、不重试、不分配。
inline bool note_array_status(std::atomic<uint32_t>& last, uint32_t current) {
    return last.exchange(current, std::memory_order_relaxed) != current;
}

// 数组状态变化日志的完整判定（生产使用本函数）：
//   1) 原子 exchange 判定"与上次记录不同"（消除数据竞争）；
//   2) 再用饱和预算限制总条数（≤ kArrayStatusLogLimit），
//      避免两个 call site 状态不同导致来回翻转时退化为每事件一条。
// 并发语义：无锁、无阻塞；并发转换可能合并/乱序，但总日志条数有上限、无未定义行为。
inline bool should_log_array_status(std::atomic<uint32_t>& last,
                                    std::atomic<uint32_t>& logged, uint32_t current) {
    if (!note_array_status(last, current)) return false;
    return claim_log_budget(logged, kArrayStatusLogLimit);
}

}  // namespace pf
