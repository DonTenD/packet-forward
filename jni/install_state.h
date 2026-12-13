#pragma once
#include <cstdint>

namespace pf {

// Hook 安装结果（H-05）：区分"完全成功"与"Hook 已生效但页权限恢复失败"。
enum class InstallOutcome : uint8_t {
    failed = 0,               // 未安装（补丁前失败）
    installed = 1,            // Hook 已安装，目标页权限已恢复并通过回读校验
    installed_degraded = 2,   // Hook 已生效，但目标页权限恢复失败/未通过校验
};

// 初始化决策（纯函数，供 main 与 hooktest 共用）：
//   any_installed : 至少一个 Hook 已生效（不得报告"未安装"）
//   degraded      : 至少一个 Hook 的页权限异常（保守地关闭转发）
//   start_sender  : 是否启动 sender（degraded 时为 false）
//   log_ready     : 是否输出正常 ready（degraded 时为 false）
struct InitPlan {
    bool any_installed;
    bool degraded;
    bool start_sender;
    bool log_ready;
};

constexpr InitPlan plan_init(InstallOutcome a, InstallOutcome b) {
    const bool any = (a != InstallOutcome::failed) || (b != InstallOutcome::failed);
    const bool deg = (a == InstallOutcome::installed_degraded) ||
                     (b == InstallOutcome::installed_degraded);
    return InitPlan{any, deg, any && !deg, any && !deg};
}

}  // namespace pf
