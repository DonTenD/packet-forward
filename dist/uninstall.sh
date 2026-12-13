#!/system/bin/sh
# pf_ura_forward · 卸载提示（不做破坏性清理）
#
# 设计原则（Phase 6B §八）：
#   * 只清理本模块**明确拥有**的模块目录内文件 —— 该目录由管理器自动删除，本脚本无需处理
#   * canonical 配置**默认保留**（/data/adb/pf_ura_forward/）
#   * 不删除游戏目录里的其他用户文件，**不删除遮蔽文件**
#   * 不清理日志 / tombstone / 其他模块数据
#
# 若你确实想连配置一起清掉，请手动执行（本脚本不会替你做）：
#   rm -rf /data/adb/pf_ura_forward
#   rm -f  /sdcard/Android/data/com.bilibili.umamusu/pf.json
set -u

PKG=com.bilibili.umamusu
PF_ROOT=/data/adb/pf_ura_forward
MIRROR=/sdcard/Android/data/$PKG/pf.json
SHADOW=/data/data/$PKG/files/pf.json
PAYLOAD=/data/data/$PKG/arm64-v8a.so

echo "pf_ura_forward 已卸载。以下内容**被保留**（未删除）："
[ -d "$PF_ROOT" ] && echo "  - 配置目录：$PF_ROOT"
[ -f "$MIRROR" ]  && echo "  - 游戏可读镜像：$MIRROR"
[ -f "$SHADOW" ]  && echo "  - 更高优先级配置（非本模块创建，不会被动）：$SHADOW"
[ -f "$PAYLOAD" ] && echo "  - x86 模拟器用 arm64 payload：$PAYLOAD"
echo
echo "如需彻底清理，请手动执行上面列出的路径（谨慎操作）。"
echo "注意：残留的镜像/配置会在你重新安装本模块后继续生效，请确认地址仍是你自己的接收端。"
exit 0
