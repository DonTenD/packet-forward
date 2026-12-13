#!/system/bin/sh
# pf_ura_forward · 模块 Action 入口
#
# 用途：在 Magisk（或任何提供 Action 按钮的管理器）里点按钮时，尽量打开本模块的 WebUI。
# 策略：
#   1) 若已安装 KsuWebUIStandalone（唯一已核实契约的第三方宿主）→ 用其 WebUI 打开本模块
#   2) 否则 → 只打印指引（不投递任何未经核实的 Intent）
#
# 已核实的宿主契约（源码级）：
#   package  io.github.a13e300.ksuwebui
#   activity .WebUIActivity  (exported=true)
#   extras   id = <module id>，name = <显示名>（name 可选，缺省=id）
#   webroot  /data/adb/modules/<id>/webroot
set -u

MODDIR=${0%/*}
[ -d "$MODDIR" ] || MODDIR=/data/adb/modules/pf_ura_forward
MODID=pf_ura_forward
NAME="PacketForward"

HOST_PKG=io.github.a13e300.ksuwebui
HOST_ACT=$HOST_PKG/.WebUIActivity

echo "pf_ura_forward · WebUI 入口"
echo

# ---- 已配置状态（只读，不修改任何东西）--------------------------------------
if [ -x "$MODDIR/backend.sh" ] || [ -f "$MODDIR/backend.sh" ]; then
  echo "当前配置："
  sh "$MODDIR/backend.sh" get 2>/dev/null
  echo
fi

# ---- 1) 第三方宿主（Magisk 场景）-------------------------------------------
if command -v pm >/dev/null 2>&1 && pm path "$HOST_PKG" >/dev/null 2>&1; then
  echo "检测到 WebUI 宿主：$HOST_PKG"
  if command -v am >/dev/null 2>&1; then
    if am start -n "$HOST_ACT" --es id "$MODID" --es name "$NAME" >/dev/null 2>&1; then
      echo "已打开 WebUI。"
      exit 0
    fi
  fi
  echo "启动宿主失败。请手动打开该 App 并选择模块「$MODID」。"
  exit 1
fi

# ---- 2) 未安装宿主：只给指引 ------------------------------------------------
cat <<'EOF'
未检测到 WebUI 宿主（本机可能不是 KernelSU/APatch）。

请任选其一：
  a) KernelSU / APatch 用户：直接在管理器的「模块」页打开本模块的 WebUI，无需安装任何东西。
  b) Magisk 用户：安装第三方 WebUI 宿主 KsuWebUIStandalone
       (io.github.a13e300.ksuwebui)，再点本按钮；或安装 MMRL / WebUI X，
       在应用内选择本模块打开（其外部启动契约未核实，本模块不会自动跳转）。
  c) 无宿主：直接手工编辑游戏可读配置，然后重启游戏：
       /sdcard/Android/data/com.bilibili.umamusu/pf.json
     把 "packetNotifier" 改成 "http://<你的接收端IP>:<端口>"，
     并保证 "enable": true。
EOF

if [ -x "$MODDIR/backend.sh" ] || [ -f "$MODDIR/backend.sh" ]; then
  echo
  echo "后端状态："
  sh "$MODDIR/backend.sh" status 2>/dev/null
fi
exit 0
