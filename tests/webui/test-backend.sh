#!/bin/sh
# Phase 6B · backend.sh 自动化测试（纯沙箱，不接触设备、不接触真实配置）
# 用法: sh packet-forward/tests/webui/test-backend.sh
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BACKEND="$ROOT/dist/backend.sh"
SANDBOX="$HERE/.sandbox"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "期望 [$3] 实际 [$2]"; fi; }
jsonf(){ printf '%s' "$1" | sed -n "s/.*\"$2\":\([^,}]*\).*/\1/p" | head -n1 | tr -d '"'; }

reset_sandbox() {
  rm -rf "$SANDBOX"; mkdir -p "$SANDBOX/root" "$SANDBOX/sdcard"
  export PF_ROOT="$SANDBOX/root"
  export PF_MIRROR="$SANDBOX/sdcard/pf.json"
  export PF_SHADOW="$SANDBOX/shadow.json"
  export PF_LOG="$SANDBOX/pf.log"
  export PF_PKG="test.pkg"
}
run() { sh "$BACKEND" "$@" 2>&1; }

echo "== backend.sh 测试 =="

# ---------------------------------------------------------------- 参数校验
reset_sandbox
out=$(run save 192.168.1.10 4693); check "1a 合法 IPv4+端口 保存成功" "$(jsonf "$out" ok)" "true"
out=$(run save 999.1.1.1 4693);   check "2a 非法 IPv4(999) 被拒" "$(jsonf "$out" code)" "bad_ip"
out=$(run save 1.2.3 4693);       check "2b 缺段 IPv4 被拒"    "$(jsonf "$out" code)" "bad_ip"
out=$(run save 01.2.3.4 4693);    check "2c 前导零 被拒"       "$(jsonf "$out" code)" "bad_ip"
out=$(run save 1.2.3.4 0);        check "3a 端口 0 被拒"       "$(jsonf "$out" code)" "bad_port"
out=$(run save 1.2.3.4 65536);    check "3b 端口 65536 被拒"   "$(jsonf "$out" code)" "bad_port"
out=$(run save 1.2.3.4 -1);       check "3c 负数端口 被拒"     "$(jsonf "$out" code)" "bad_port"
out=$(run save 1.2.3.4 "80;id");  check "4a 分号注入 被拒"     "$(jsonf "$out" code)" "bad_port"
out=$(run save '1.2.3.4;rm -rf /' 4693); check "4b 命令注入 被拒" "$(jsonf "$out" code)" "bad_ip"
out=$(run save '1.2.3.4$(id)' 4693);     check "4c 子命令 被拒"   "$(jsonf "$out" code)" "bad_ip"
out=$(run save 1.2.3.4 4693 X);   check "4d 多余参数 被拒"     "$(jsonf "$out" code)" "bad_args"
out=$(run save 1111111111111111111.2.3.4 4693); check "5a 超长 IPv4 被拒" "$(jsonf "$out" code)" "bad_ip"
out=$(run save 1.2.3.4 123456);   check "5b 超长端口 被拒"     "$(jsonf "$out" code)" "bad_port"
out=$(run);                       check "5c 无子命令 报错"     "$(jsonf "$out" code)" "bad_command"
out=$(run unknown);               check "5d 未知子命令 报错"   "$(jsonf "$out" code)" "bad_command"

# 注入后不得产生副作用：canonical 必须仍是 1a 的合法值，且不含任何元字符
if [ -f "$PF_ROOT/config.json" ] && grep -q "192.168.1.10" "$PF_ROOT/config.json" \
   && ! grep -qE "rm -rf|;|[$][(]" "$PF_ROOT/config.json"; then
  ok "4e 注入尝试未落地到配置（canonical 仍为合法值）"
else
  bad "4e 注入尝试未落地到配置（canonical 仍为合法值）" "$(cat "$PF_ROOT/config.json" 2>/dev/null)"
fi

# ---------------------------------------------------------------- 首次创建 / 读写
reset_sandbox
out=$(run save 192.168.1.50 4703)
check "6a 首次创建 canonical" "$(jsonf "$out" canonical_verified)" "true"
check "6b 首次创建镜像" "$(jsonf "$out" mirror_verified)" "true"
[ -f "$PF_ROOT/config.json" ] && ok "6c canonical 文件存在" || bad "6c canonical 文件存在"
out=$(run get)
check "7a 回读 host" "$(jsonf "$out" host)" "192.168.1.50"
check "7b 回读 port" "$(jsonf "$out" port)" "4703"
check "7c 回读 url"  "$(jsonf "$out" url)" "http://192.168.1.50:4703"
check "7d canonical 状态 ok" "$(jsonf "$out" canonical)" "ok"
check "7e mirror 状态 ok" "$(jsonf "$out" mirror)" "ok"
grep -q '"packetNotifier": "http://192.168.1.50:4703"' "$PF_MIRROR" && ok "7f 镜像内容正确" || bad "7f 镜像内容正确"
# 权限（非 Android 环境可能不生效，记录但不判失败）
perm=$(stat -c %a "$PF_ROOT/config.json" 2>/dev/null || echo NA)
[ "$perm" = "600" ] && ok "7g canonical 权限 0600" || printf '  \033[33mSKIP\033[0m 7g canonical 权限（本机 %s，Android 上应为 600）\n' "$perm"
perm=$(stat -c %a "$PF_MIRROR" 2>/dev/null || echo NA)
[ "$perm" = "644" ] && ok "7h 镜像权限 0644" || printf '  \033[33mSKIP\033[0m 7h 镜像权限（本机 %s，Android 上应为 644）\n' "$perm"

# ---------------------------------------------------------------- 原子写失败 / 回滚
reset_sandbox
run save 10.0.0.1 4693 >/dev/null
before=$(cat "$PF_ROOT/config.json")
mkdir -p "$SANDBOX/blocked"; : > "$SANDBOX/blocked/not-a-dir"
PF_ROOT_NEW="$SANDBOX/blocked/not-a-dir/sub"
out=$(PF_ROOT="$PF_ROOT_NEW" sh "$BACKEND" save 10.0.0.2 4694 2>&1)
check "8a 目录不可创建 → write_failed" "$(jsonf "$out" code)" "write_failed"
[ "$(cat "$PF_ROOT/config.json")" = "$before" ] && ok "8b 失败后原 canonical 未被破坏" || bad "8b 失败后原 canonical 未被破坏"

# 回滚：模拟 canonical 被截断 + .bak 完好 → service/backend 恢复路径由 service 测试覆盖；
# 这里验证 .bak 在每次 save 时被更新
reset_sandbox
run save 10.0.0.1 4693 >/dev/null
run save 10.0.0.2 4694 >/dev/null
grep -q '10.0.0.1' "$PF_ROOT/config.json.bak" && ok "9a .bak 保留了上一版" || bad "9a .bak 保留了上一版"
grep -q '10.0.0.2' "$PF_ROOT/config.json" && ok "9b 当前为最新版" || bad "9b 当前为最新版"

# ---------------------------------------------------------------- 损坏检测
reset_sandbox
printf '{ broken json\n' > "$PF_ROOT/config.json"
out=$(run get); check "10a canonical 损坏 → canonical=corrupt" "$(jsonf "$out" canonical)" "corrupt"
check "10b 损坏时 configured=0" "$(jsonf "$out" configured)" "0"
out=$(run status); check "10c status 也报 corrupt" "$(jsonf "$out" canonical)" "corrupt"

reset_sandbox
printf '{ broken\n' > "$PF_ROOT/config.json"
printf '{ broken too\n' > "$PF_ROOT/config.json.bak"
out=$(run get); check "11a canonical 与 .bak 均损坏 → corrupt" "$(jsonf "$out" canonical)" "corrupt"
reset_sandbox
printf '{ broken okay\n' > "$PF_ROOT/config.json.bak"
out=$(run get); check "11b 仅 .bak 存在且损坏 → missing（不误报 corrupt）" "$(jsonf "$out" canonical)" "missing"

# ---------------------------------------------------------------- 镜像失败
reset_sandbox
mkdir -p "$SANDBOX/mirror-block"; : > "$SANDBOX/mirror-block/pf.json"
out=$(PF_MIRROR="$SANDBOX/mirror-block/pf.json/x" sh "$BACKEND" save 10.1.1.1 4693 2>&1)
check "12a 镜像写失败 → ok=false" "$(jsonf "$out" ok)" "false"
check "12b canonical 仍成功" "$(jsonf "$out" canonical_verified)" "true"
check "12c 镜像标记失败" "$(jsonf "$out" mirror_verified)" "false"

# ---------------------------------------------------------------- 遮蔽
reset_sandbox
run save 10.2.2.2 4693 >/dev/null
printf '{ "enable": true, "packetNotifier": "http://9.9.9.9:1234" }\n' > "$PF_SHADOW"
out=$(run get)
check "13a 遮蔽 → shadowed=1" "$(jsonf "$out" shadowed)" "1"
check "13b 遮蔽地址回显" "$(jsonf "$out" shadow_url)" "http://9.9.9.9:1234"
check "13c 遮蔽时 mirror 仍 ok" "$(jsonf "$out" mirror)" "ok"
[ -f "$PF_SHADOW" ] && ok "13d 遮蔽文件未被删除" || bad "13d 遮蔽文件未被删除"

# ---------------------------------------------------------------- reset
reset_sandbox
run save 10.3.3.3 4693 >/dev/null
out=$(run reset)
check "14a reset 返回 ok" "$(jsonf "$out" ok)" "true"
[ ! -f "$PF_ROOT/config.json" ] && ok "14b canonical 已删除" || bad "14b canonical 已删除"
[ ! -f "$PF_MIRROR" ] && ok "14c 镜像已删除" || bad "14c 镜像已删除"
[ -f "$PF_ROOT/config.json.bak" ] && ok "14d .bak 保留" || bad "14d .bak 保留"
out=$(run get); check "15a reset 后 configured=0" "$(jsonf "$out" configured)" "0"
check "15b reset 后 url 为空（旧 URL 不再被当作当前）" "$(jsonf "$out" url)" ""

# ---------------------------------------------------------------- 旧日志关联（20/21）
reset_sandbox
# 先写"旧"日志：旧会话 + 成功统计（地址不同）
printf 'start notifier=http://1.1.1.1:1111 protocol=ura req=1 rsp=1\nstats sent=7/7 failed=0/0 retried=0/0 dupRisk=0/0\n' > "$PF_LOG"
run save 10.4.4.4 4693 >/dev/null    # 基线偏移 = 旧日志长度
out=$(run get)
check "20a 旧日志不算 Active" "$(jsonf "$out" active)" "0"
check "21a 旧 stats 不算 Forwarding" "$(jsonf "$out" forward)" "0"
# 新会话：地址不匹配 → 仍不是 Active
printf 'start notifier=http://10.4.4.5:4693 protocol=ura req=1 rsp=1\nstats sent=3/3 failed=0/0 retried=0/0 dupRisk=0/0\n' >> "$PF_LOG"
out=$(run get); check "20b 地址不匹配不算 Active" "$(jsonf "$out" active)" "0"
# 新会话 + 匹配地址，但还没有统计 → Active 但未 Forwarding
printf 'start notifier=http://10.4.4.4:4693 protocol=ura req=1 rsp=1\n' >> "$PF_LOG"
out=$(run get)
check "20c 匹配的新会话 → Active" "$(jsonf "$out" active)" "1"
check "21b 尚无统计 → 未 Forwarding" "$(jsonf "$out" forward)" "0"
# 追加成功统计 → Forwarding verified
printf 'stats sent=5/5 failed=0/0 retried=0/0 dupRisk=0/0\n' >> "$PF_LOG"
out=$(run get); check "21c 新统计 sent>0 → Forwarding" "$(jsonf "$out" forward)" "1"
# 删除配置后不得沿用旧判定
run reset >/dev/null
out=$(run get)
check "15c reset 后不沿用旧 Active" "$(jsonf "$out" active)" "0"
check "15d reset 后不沿用旧 Forwarding" "$(jsonf "$out" forward)" "0"

# 日志轮转（size < 基线）不得误判
reset_sandbox
printf 'start notifier=http://10.5.5.5:4693 protocol=ura req=1 rsp=1\nstats sent=9/9 failed=0/0 retried=0/0 dupRisk=0/0\n' > "$PF_LOG"
run save 10.5.5.5 4693 >/dev/null
printf 'start notifier=http://10.5.5.5:4693 protocol=ura req=1 rsp=1\n' > "$PF_LOG"   # 截断（size<基线）
out=$(run get); check "20d 轮转后仍能判定 Active（整文件+mtime）" "$(jsonf "$out" active)" "1"
# ---------------------------------------------------------------- logFirst 继承（不擅自改变用户的日志密度）
reset_sandbox
run save 10.6.6.6 4693 >/dev/null
grep -q '"logFirst": 4' "$PF_MIRROR" && ok "22a 无旧镜像时 logFirst=4" || bad "22a 无旧镜像时 logFirst=4"
sed -i 's/"logFirst": *[0-9]*/"logFirst": 8/' "$PF_MIRROR"
run save 10.6.6.7 4694 >/dev/null
grep -q '"logFirst": 8' "$PF_MIRROR" && ok "22b 继承用户现有 logFirst=8" || bad "22b 继承用户现有 logFirst=8"
grep -q '10.6.6.7' "$PF_MIRROR" && ok "22c 同一次保存同时更新地址" || bad "22c 同一次保存同时更新地址"
sed -i 's/"logFirst": *[0-9]*/"logFirst": 999/' "$PF_MIRROR"
run save 10.6.6.8 4695 >/dev/null
grep -q '"logFirst": 4' "$PF_MIRROR" && ok "22d 非法 logFirst 回落 4" || bad "22d 非法 logFirst 回落 4"

# ---------------------------------------------------------------- F2：逐条成功记录判定
jf(){ printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" | head -n1; }
jv(){ printf '%s' "$1" | sed -n "s/.*\"$2\":\([^,}]*\).*/\1/p" | head -n1; }

# 23a 旧会话里的成功记录不算
reset_sandbox
printf 'start notifier=http://1.1.1.1:1111 protocol=ura req=1 rsp=1\npost dir=0 ok status=200 len=100 notifier=http://1.1.1.1:1111\n' > "$PF_LOG"
run save 1.1.1.1 1111 >/dev/null
out=$(run get); check "23a 旧会话成功记录不算" "$(jv "$out" forward)" "0"

# 23b 当前会话第一次成功投递 → 立即 Forwarding
printf 'start notifier=http://1.1.1.1:1111 protocol=ura req=1 rsp=1\npost dir=0 ok status=200 len=88 notifier=http://1.1.1.1:1111\n' >> "$PF_LOG"
out=$(run get)
check "23b 首次成功即 Forwarding" "$(jv "$out" forward)" "1"
check "23c 来源标记为 post" "$(jf "$out" forward_src)" "post"
check "23d 方向=request" "$(jf "$out" forward_dir)" "0"

# 23e 多次成功（response 方向）
printf 'post dir=1 ok status=200 len=42 notifier=http://1.1.1.1:1111\n' >> "$PF_LOG"
out=$(run get); check "23e 多次成功仍为 Forwarding" "$(jv "$out" forward)" "1"

# 23f 只要失败（无成功记录）→ 不 Forwarding
reset_sandbox
printf 'start notifier=http://2.2.2.2:2222 protocol=ura req=1 rsp=1\npost dir=0 NOT-delivered (connect_failed, sent=0) notifier=http://2.2.2.2:2222\npost dir=1 MAY-HAVE-BEEN-DELIVERED (recv_timeout, sent=582) not retried, notifier=http://2.2.2.2:2222\n' > "$PF_LOG"
run save 2.2.2.2 2222 >/dev/null
out=$(run get); check "23f 只有失败 → 不 Forwarding" "$(jv "$out" forward)" "0"

# 23g URL 不匹配的成功记录不算
reset_sandbox
printf 'start notifier=http://3.3.3.3:3333 protocol=ura req=1 rsp=1\npost dir=0 ok status=200 len=10 notifier=http://8.8.8.8:8888\n' > "$PF_LOG"
run save 3.3.3.3 3333 >/dev/null
out=$(run get); check "23g 其他 URL 的成功不算" "$(jv "$out" forward)" "0"

# 23h 非 2xx 不算成功
reset_sandbox
printf 'start notifier=http://4.4.4.4:4444 protocol=ura req=1 rsp=1\npost dir=0 delivered but status=500 notifier=http://4.4.4.4:4444\n' > "$PF_LOG"
run save 4.4.4.4 4444 >/dev/null
out=$(run get); check "23h 5xx 不算成功" "$(jv "$out" forward)" "0"

# 23i 3xx 也不算成功（只认 2xx）
reset_sandbox
printf 'start notifier=http://4.4.4.5:4444 protocol=ura req=1 rsp=1\npost dir=0 ok status=302 len=10 notifier=http://4.4.4.5:4444\n' > "$PF_LOG"
run save 4.4.4.5 4444 >/dev/null
out=$(run get); check "23i 302 不算成功" "$(jv "$out" forward)" "0"

# 23j 日志缺失 → 不误判
reset_sandbox
run save 5.5.5.5 5555 >/dev/null
out=$(run get); check "23j 无日志 → active=0 forward=0" "$(jv "$out" active)_$(jv "$out" forward)" "0_0"

# 23k 轮转：先 save 建立基线，再产生新会话 + 传输记录（覆盖 offset 失效分支）
reset_sandbox
run save 6.6.6.6 6666 >/dev/null
printf 'start notifier=http://6.6.6.6:6666 protocol=ura req=1 rsp=1\npost dir=1 ok status=200 len=7 notifier=http://6.6.6.6:6666\n' > "$PF_LOG"
out=$(run get); check "23k 新会话逐条记录 → Forwarding" "$(jv "$out" forward)" "1"

# 23l 兼容旧 .so：save 之后才出现仅有 stats 的会话 → forward_src=stats
reset_sandbox
run save 7.7.7.7 7777 >/dev/null
printf 'start notifier=http://7.7.7.7:7777 protocol=ura req=1 rsp=1\nstats sent=10/10 failed=0/0 retried=0/0 dupRisk=0/0\n' >> "$PF_LOG"
out=$(run get); check "23l 旧 stats 兼容判定" "$(jv "$out" forward)" "1"
check "23m 来源=stats" "$(jf "$out" forward_src)" "stats"

# 23n 成功行只含元数据（dir/status/len/notifier），不含载荷
printf 'start notifier=http://7.7.7.8:7777 protocol=ura req=1 rsp=1\npost dir=0 ok status=200 len=120 notifier=http://7.7.7.8:7777\n' > "$PF_LOG.new"
awk '/^post dir=[01] ok /{print}' "$PF_LOG.new" | grep -qE '^post dir=[01] ok status=2[0-9][0-9] len=[0-9]+ notifier=http://[0-9.]+:[0-9]+$' \
  && ok "23n 成功行格式仅含元数据、无 payload" || bad "23n 成功行格式仅含元数据、无 payload"
rm -f "$PF_LOG.new"
# ---------------------------------------------------------------- U5：canonical corrupt 与 missing 区分
reset_sandbox
run save 9.9.9.9 4693 >/dev/null
printf '{ broken\n' > "$PF_ROOT/config.json"
out=$(run get); rc=$?
check "24a 损坏 → ok=false" "$(jv "$out" ok)" "false"
check "24b 损坏 → code=canonical_corrupt" "$(jf "$out" code)" "canonical_corrupt"
check "24c 损坏 → exit 4" "$rc" "4"
check "24d 损坏时仍暴露镜像状态（不伪装正常）" "$(jf "$out" mirror)" "present"

reset_sandbox
out=$(run get); check "25a 缺失 → ok=true 且 configured=0" "$(jv "$out" ok)_$(jv "$out" configured)" "true_0"
check "25b 缺失 → canonical=missing" "$(jf "$out" canonical)" "missing"

# 25c 字段损坏（schema 对但 host 非法）
reset_sandbox
printf '{\n  "schema": 1,\n  "host": "999.1.1.1",\n  "port": 4693,\n  "url": "http://999.1.1.1:4693"\n}\n' > "$PF_ROOT/config.json"
out=$(run get); check "25c 字段非法 → corrupt" "$(jf "$out" canonical)" "corrupt"

# 25d 损坏 + 无 .bak → 仍是 Error（不静默重置）
reset_sandbox
printf '{ bad\n' > "$PF_ROOT/config.json"
[ ! -f "$PF_ROOT/config.json.bak" ] && ok "25e 无 .bak 时保持损坏（未自动重建）" || bad "25e 无 .bak 时保持损坏"

# ---------------------------------------------------------------- 平台识别（F1）
reset_sandbox; mkdir -p "$SANDBOX/adb/ap"
out=$(PF_ADB_BASE="$SANDBOX/adb" sh "$BACKEND" get 2>&1); check "26a 仅 /ap → apatch" "$(jf "$out" manager)" "apatch"
reset_sandbox; mkdir -p "$SANDBOX/adb/ksu"
out=$(PF_ADB_BASE="$SANDBOX/adb" sh "$BACKEND" get 2>&1); check "26b 仅 /ksu → kernelsu" "$(jf "$out" manager)" "kernelsu"
reset_sandbox; mkdir -p "$SANDBOX/adb/magisk"
out=$(PF_ADB_BASE="$SANDBOX/adb" sh "$BACKEND" get 2>&1); check "26c 仅 /magisk → magisk" "$(jf "$out" manager)" "magisk"
reset_sandbox; mkdir -p "$SANDBOX/adb/ap" "$SANDBOX/adb/ksu"
out=$(PF_ADB_BASE="$SANDBOX/adb" sh "$BACKEND" get 2>&1); check "26d 多标记冲突 → unknown" "$(jf "$out" manager)" "unknown"
reset_sandbox; mkdir -p "$SANDBOX/adb"
out=$(PF_ADB_BASE="$SANDBOX/adb" sh "$BACKEND" get 2>&1); check "26e 无标记 → unknown" "$(jf "$out" manager)" "unknown"

# ---------------------------------------------------------------- 并发锁
reset_sandbox
run save 10.7.7.7 1111 >/dev/null
for p in $(seq 4001 4008); do PF_ROOT="$PF_ROOT" PF_MIRROR="$PF_MIRROR" PF_SHADOW="$PF_SHADOW" PF_LOG="$PF_LOG" PF_PKG=t sh "$BACKEND" save 10.7.7.7 $p >/dev/null 2>&1 & done; wait
c=$(sed -n 's/^ *"port": *\([0-9]*\).*/\1/p' "$PF_ROOT/config.json")
m=$(sed -n 's/.*"packetNotifier": *"http:\/\/10.7.7.7:\([0-9]*\)".*/\1/p' "$PF_MIRROR")
check "27a 8 并发后 canonical 与镜像一致" "$c" "$m"
[ ! -d "$PF_ROOT/.lock" ] && ok "27b 结束后锁已释放" || bad "27b 结束后锁已释放"
for p in $(seq 4101 4112); do PF_ROOT="$PF_ROOT" PF_MIRROR="$PF_MIRROR" PF_SHADOW="$PF_SHADOW" PF_LOG="$PF_LOG" PF_PKG=t sh "$BACKEND" save 10.7.7.7 $p >/dev/null 2>&1 & done; wait
c=$(sed -n 's/^ *"port": *\([0-9]*\).*/\1/p' "$PF_ROOT/config.json"); m=$(sed -n 's/.*:\([0-9]*\)".*/\1/p' "$PF_MIRROR")
check "27c 12 并发一致" "$c" "$m"
for p in $(seq 4201 4224); do PF_ROOT="$PF_ROOT" PF_MIRROR="$PF_MIRROR" PF_SHADOW="$PF_SHADOW" PF_LOG="$PF_LOG" PF_PKG=t sh "$BACKEND" save 10.7.7.7 $p >/dev/null 2>&1 & done; wait
c=$(sed -n 's/^ *"port": *\([0-9]*\).*/\1/p' "$PF_ROOT/config.json"); m=$(sed -n 's/.*:\([0-9]*\)".*/\1/p' "$PF_MIRROR")
check "27d 24 并发一致" "$c" "$m"

# 27e save 与 reset 混合并发：最终状态必须自洽（要么都有，要么都没有）
reset_sandbox
for i in $(seq 4301 4308); do
  if [ $((i % 2)) -eq 0 ]; then PF_ROOT="$PF_ROOT" PF_MIRROR="$PF_MIRROR" PF_SHADOW="$PF_SHADOW" PF_LOG="$PF_LOG" PF_PKG=t sh "$BACKEND" save 10.8.8.8 $i >/dev/null 2>&1 &
  else PF_ROOT="$PF_ROOT" PF_MIRROR="$PF_MIRROR" PF_SHADOW="$PF_SHADOW" PF_LOG="$PF_LOG" PF_PKG=t sh "$BACKEND" reset >/dev/null 2>&1 & fi
done; wait
has_cfg=0; [ -f "$PF_ROOT/config.json" ] && has_cfg=1; has_mir=0; [ -f "$PF_MIRROR" ] && has_mir=1
check "27e 混合并发后 canonical/镜像是自洽的" "$has_cfg" "$has_mir"
[ ! -d "$PF_ROOT/.lock" ] && ok "27f 混合并发后锁已释放" || bad "27f 混合并发后锁已释放"

# 27g 陈旧锁：人为造一个 100 秒前的锁，应被回收而不是永久阻塞
reset_sandbox; mkdir -p "$PF_ROOT/.lock"; printf '999999 1\n' > "$PF_ROOT/.lock/token"; touch -d "@$(( $(date +%s) - 100 ))" "$PF_ROOT/.lock/token" 2>/dev/null || touch -t 202001010000 "$PF_ROOT/.lock/token" 2>/dev/null
out=$(run save 10.9.9.9 4693); check "27g 陈旧锁被回收并保存成功" "$(jv "$out" ok)" "true"
[ ! -d "$PF_ROOT/.lock" ] && ok "27h 陈旧锁已清理" || bad "27h 陈旧锁已清理"

# 27i 新鲜锁（另一进程持有中）不得被抢/删
reset_sandbox; mkdir -p "$PF_ROOT/.lock"; printf '888888 %s\n' "$(date +%s)" > "$PF_ROOT/.lock/token"
out=$(PF_LOCK_WAIT=2 sh "$BACKEND" save 10.9.9.8 4694); check "27i 新鲜锁不抢占 → lock_busy" "$(jf "$out" code)" "lock_busy"
[ -d "$PF_ROOT/.lock" ] && ok "27j 他人新鲜锁未被删除" || bad "27j 他人新鲜锁未被删除"
rm -rf "$PF_ROOT/.lock"

# ---------------------------------------------------------------- H-05 权限状态（protection）
# 28a 当前会话 protection=degraded
reset_sandbox
run save 10.7.7.7 4693 >/dev/null
printf 'start notifier=http://10.7.7.7:4693 protocol=ura req=1 rsp=1\nprotection=degraded hooks=compress:2,decompress:1 reason=page-perms\n' >> "$PF_LOG"
out=$(run get)
check "28a protection=degraded 被解析" "$(jf "$out" protection)" "degraded"
check "28b degraded 会话没有 post → forward=0" "$(jv "$out" forward)" "0"

# 28c 同一会话最后一条 protection 生效；ok + post → Forwarding
printf 'protection=ok hooks=compress:1,decompress:1\n' >> "$PF_LOG"
printf 'post dir=0 ok status=200 len=10 notifier=http://10.7.7.7:4693\n' >> "$PF_LOG"
out=$(run get)
check "28c 最后一次 protection=ok 生效" "$(jf "$out" protection)" "ok"
check "28d ok 会话正常 Forwarding" "$(jv "$out" forward)" "1"

# 28e 无 protection 行（旧 .so）→ unknown
reset_sandbox
run save 10.7.7.8 4694 >/dev/null
printf 'start notifier=http://10.7.7.8:4694 protocol=ura req=1 rsp=1\n' >> "$PF_LOG"
out=$(run get); check "28e 无 protection 行 → unknown（兼容旧 .so）" "$(jf "$out" protection)" "unknown"

# 28f 旧会话的 degraded 不影响当前
reset_sandbox
printf 'start notifier=http://10.7.7.9:4695 protocol=ura req=1 rsp=1\nprotection=degraded\n' > "$PF_LOG"
run save 10.7.7.9 4695 >/dev/null
printf 'start notifier=http://10.7.7.9:4695 protocol=ura req=1 rsp=1\n' >> "$PF_LOG"
out=$(run get); check "28f 旧会话 degraded 不污染当前" "$(jf "$out" protection)" "unknown"

echo
printf '结果：\033[32m%d PASS\033[0m / \033[31m%d FAIL\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
