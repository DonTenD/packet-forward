#pragma once
#include <unistd.h>

namespace pf {

// [P1.9 / FIX-2 · P1.9.1 修订] 完整 settle 等待：保证**至少 total_sec 的墙钟时间**。
//
// 背景（P1.8-F）：旧实现 `for (i<2) sleep(1);` **丢弃 sleep() 返回值**。
//   POSIX 规定 `sleep()` 被信号中断时返回**剩余秒数**；忽略它会让实际等待
//   远短于预期（P1.8-F 实测 1.23–1.68 s，而非 2.0 s）。
//
// 语义（POSIX `sleep(3)`）：
//   * 返回 **0**            → 本次请求的秒数已睡满；
//   * 返回 **0 < left <= 请求值** → 被信号中断，`left` 为**剩余**秒数。
//     注意：`left == 请求值` 表示**立即被中断（实际几乎没有等待）**，
//     必须继续等待，**不得**当成完成（P1.9.1 修正的缺陷）。
//
// 保证范围（**不得替代就绪判据**）：
//   * 只保证"至少等待了 total_sec 秒"，**不**声明 IL2CPP runtime 已完全就绪；
//   * 不忙等、不重试放大、不创建线程；
//   * 收敛性：每轮 `remain = left`，且 POSIX 保证 `left < 请求值`（除非立即中断
//     时 `left == 请求值`），此时**已消耗的实际时间 > 0**（信号中断本身耗时未知，
//     但循环每轮都会重新发起请求，不会自旋）。仅当 `left > 请求值`（**违反 POSIX**）
//     时才停止，避免死循环。
//
// 参数：total_sec —— 目标等待秒数（0 直接返回）。
// 返回：恒为 0（语义保留：无剩余）。
//
// 注：header-only inline，避免改动 Android.mk 源文件列表；
//     生产路径（main_zygisk.cpp）与主机测试（tests/il2cpp_guard/）共用同一实现。
inline unsigned int settle_wait(unsigned int total_sec) {
    unsigned int remain = total_sec;
    while (remain > 0) {
        const unsigned int left = static_cast<unsigned int>(sleep(remain));
        if (left == 0) break;          // 本次请求已睡满
        if (left > remain) break;      // 违反 POSIX 的异常返回值：停止，防死循环
        remain = left;                 // 被中断（含 left == remain 的立即中断）：继续等剩余
    }
    return 0;
}

}  // namespace pf
