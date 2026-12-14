#!/usr/bin/env bash
# 只读自检：verify 模式下证明「Hook 没有修改输入/帧」
#
# 用法：
#   bash tools/verify-readonly.sh                  # 设备流程：改配置 → 冷启动 → 抓 logcat → 判定
#   bash tools/verify-readonly.sh --check-log FILE # 仅对已有日志做判定（主机/离线可复现）
#
# 判定规则（设备流程与 --check-log 共用同一函数，避免两套判据漂移）：
#   1) 至少各有 1 条 `VERIFY req` / `VERIFY resp`
#   2) 所有 `VERIFY req` 行必须含 `in_same=1`（缺失或为其它值 → FAIL）
#   3) 所有 `VERIFY resp` 行必须含 `frame_same=1`（缺失或为其它值 → FAIL）
#   4) 日志中不得出现 payload 片段输出（`head=`）—— F-09 的回归闸门
#   5) 旧字段 `returned_is_orig` 已删除（B.5/F-08），脚本**不再**以它为判据
#
# 退出码：0=PASS，1=FAIL，2=用法/环境错误
set -u
export MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/../.." || exit 2
ADB=${ADB:-/c/ProgramApp/Tools/platform-tools/adb}
PKG=${PKG:-com.bilibili.umamusu}

say() { printf '\n=== %s ===\n' "$*"; }

# ---------------------------------------------------------------- 判定（纯函数）
# 返回 0=PASS / 1=FAIL；同时打印各项计数。
evaluate_log() { # $1 = 日志文件
  local f=${1:-}
  if [ -z "$f" ] || [ ! -f "$f" ]; then
    echo "  evaluate_log: 日志文件不存在: ${f:-<empty>}"
    return 2
  fi
  local req resp bad_in bad_frame head_leak
  req=$(grep -c 'VERIFY req' "$f" 2>/dev/null || true)
  resp=$(grep -c 'VERIFY resp' "$f" 2>/dev/null || true)
  bad_in=$(grep 'VERIFY req' "$f" 2>/dev/null | grep -vc 'in_same=1' || true)
  bad_frame=$(grep 'VERIFY resp' "$f" 2>/dev/null | grep -vc 'frame_same=1' || true)
  head_leak=$(grep -c 'head=' "$f" 2>/dev/null || true)

  echo "  VERIFY req 行数            : $req"
  echo "  VERIFY resp 行数           : $resp"
  echo "  req 缺 in_same=1 / 值异常  : $bad_in"
  echo "  resp 缺 frame_same=1 / 异常: $bad_frame"
  echo "  含 payload 片段(head=)    : $head_leak   (必须为 0)"

  local rc=0
  [ "${req:-0}" -ge 1 ] || { echo "  ✗ 没有 VERIFY req（数据不足或 verify 未开启）"; rc=1; }
  [ "${resp:-0}" -ge 1 ] || { echo "  ✗ 没有 VERIFY resp（数据不足或 verify 未开启）"; rc=1; }
  [ "${bad_in:-0}" = "0" ] || { echo "  ✗ 存在未通过 in_same 校验的请求"; rc=1; }
  [ "${bad_frame:-0}" = "0" ] || { echo "  ✗ 存在未通过 frame_same 校验的响应"; rc=1; }
  [ "${head_leak:-0}" = "0" ] || { echo "  ✗ 日志中出现 payload 片段（head=），违反 F-09"; rc=1; }

  if [ "$rc" = "0" ]; then
    echo "  >>> READONLY PASS"
  else
    echo "  >>> READONLY FAIL"
  fi
  return "$rc"
}

# ---------------------------------------------------------------- 离线模式
if [ "${1:-}" = "--check-log" ]; then
  evaluate_log "${2:-}"
  exit $?
fi
if [ "${1:-}" != "" ]; then
  echo "用法: $0 [--check-log <file>]"
  exit 2
fi

# ---------------------------------------------------------------- 设备流程
say "打开 verify 模式"
node -e "
const fs=require('fs');const p='work/temp/pf.json';const j=JSON.parse(fs.readFileSync(p,'utf8'));
j.verify=true; j.logFirst=4; fs.writeFileSync(p, JSON.stringify(j,null,2));
console.log(JSON.stringify(j));
"

$ADB push work/temp/pf.json /data/local/tmp/pf.json | tail -1
$ADB shell "su -c 'chmod 0644 /data/local/tmp/pf.json'"

say "冷启动游戏（配置在 capture 线程启动时读取）"
$ADB logcat -c
$ADB shell am force-stop $PKG
sleep 2
$ADB shell am start -n $PKG/com.uo.sdk.SplashActivity >/dev/null 2>&1
sleep 70

say "自检结果"
TMPLOG=$(mktemp 2>/dev/null || echo "/data/local/tmp/pf-verify.$$.log")
$ADB logcat -d 2>/dev/null | grep " PF " > "$TMPLOG"
grep -E "VERIFY" "$TMPLOG" | tail -10
PROTO_ERR=$(grep -ciE "connect .* failed|drop|not loaded" "$TMPLOG" 2>/dev/null || true)
echo "  连接/丢弃异常行: $PROTO_ERR（仅提示，不参与判定）"
evaluate_log "$TMPLOG"
RC=$?
rm -f "$TMPLOG" 2>/dev/null
exit "$RC"
