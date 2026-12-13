#pragma once
#include <cstdint>

namespace pf {

// Hook 安装结果（H-05）：区分"完全成功"与"Hook 已生效但页权限恢复失败"。
enum class InstallOutcome : uint8_t {
    failed = 0,               // 未安装（补丁前失败；目标未被修改、orig 未发布）
    installed = 1,            // Hook 已安装，目标页权限已恢复并通过回读校验
    installed_degraded = 2,   // Hook 已生效，但目标页权限恢复失败/未通过校验
};

// 初始化决策（纯函数，供 main 与 hooktest 共用）。
//
// **启动契约（F-01）**：只有 `installed + installed` 允许进入正常转发。
// 其余组合一律**不开启转发、不启动 sender、不输出正常 ready**：
//   * 部分安装（一个 installed、另一个 failed）→ 关闭转发，报告 partial（保留已生效 Hook）
//   * 任一 degraded                             → 关闭转发，报告 protection=degraded
//   * 全部 failed                               → 完全不启动（idle，不装任何 Hook）
//
// 之所以不能退化为"任一 Hook 生效即转发"：转发是**双向**语义，缺少任一方向都会让
// 模块看起来在工作（日志出现 hooked/ready），实际却只捕获一半流量；而权限降级时
// 更不该继续运行。两者都必须与"正常就绪"严格区分。
//
// 字段含义：
//   both_installed : 两个 Hook 都是 installed —— **唯一**允许正常启动的条件
//   any_installed  : 至少一个 Hook 已生效（含 degraded）；只用于区分"全失败 = idle"
//   degraded       : 至少一个 Hook 的页权限异常（上报优先级高于 partial）
//   partial        : 有 Hook 已生效但未达到 both_installed，且不属于 degraded
//   start_sender   : 是否**开启转发 + 启动 sender**（== both_installed）
//   log_ready      : 是否**输出正常 ready**（== both_installed）
struct InitPlan {
    bool both_installed;
    bool any_installed;
    bool degraded;
    bool partial;
    bool start_sender;
    bool log_ready;
};

constexpr InitPlan plan_init(InstallOutcome a, InstallOutcome b) {
    const bool both = (a == InstallOutcome::installed) && (b == InstallOutcome::installed);
    const bool any = (a != InstallOutcome::failed) || (b != InstallOutcome::failed);
    const bool deg = (a == InstallOutcome::installed_degraded) ||
                     (b == InstallOutcome::installed_degraded);
    // 部分安装：有 Hook 生效，但没到"双 installed"，且不是权限降级（degraded 优先上报）。
    const bool part = any && !both && !deg;
    return InitPlan{both, any, deg, part, both, both};
}

}  // namespace pf
