#!/bin/sh
# Phase 6B · service.sh（开机同步）测试
# 覆盖：canonical→镜像同步、两种迁移、损坏回退、canonical 优先不被旧输入覆盖
# 用法: sh packet-forward/tests/webui/test-service.sh
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SERVICE="$ROOT/dist/service.sh"
SB="$HERE/.sandbox-service"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "期望 [$3] 实际 [$2]"; fi; }

new_sb() {
  rm -rf "$SB"; mkdir -p "$SB/root" "$SB/sdcard" "$SB/mod"
  export PF_ROOT="$SB/root"
  export PF_OUT_DIR="$SB/sdcard"
  export PF_LEGACY="$SB/mod/notifier.txt"
  export PF_LOG="$SB/pf.log"
  export PF_PKG="test.pkg"
}
svc() { sh "$SERVICE" >/dev/null 2>&1; }
mirror_url() { sed -n 's/.*"packetNotifier": *"\([^"]*\)".*/\1/p' "$PF_OUT_DIR/pf.json" 2>/dev/null | head -n1; }
canon_host() { sed -n 's/^ *"host": *"\([^"]*\)".*$/\1/p' "$PF_ROOT/config.json" 2>/dev/null | head -n1; }

echo "== service.sh 测试 =="

# 1) canonical 存在 → 生成镜像
new_sb
cat > "$PF_ROOT/config.json" <<'EOF'
{
  "schema": 1,
  "generator": "pf_ura_forward/backend-1",
  "updated_at": 100,
  "host": "192.168.1.10",
  "port": 4693,
  "url": "http://192.168.1.10:4693",
  "saved_log_offset": 0,
  "migrated_from": "webui"
}
EOF
svc
check "S1a canonical → 镜像生成" "$(mirror_url)" "http://192.168.1.10:4693"
grep -q '"enable": true' "$PF_OUT_DIR/pf.json" && ok "S1b 镜像 enable=true" || bad "S1b 镜像 enable=true"

# 2) canonical 优先：旧 notifier.txt 存在也不得覆盖
printf 'http://9.9.9.9:9999\n' > "$PF_LEGACY"
svc
check "S2a canonical 具优先权（旧 notifier.txt 不覆盖）" "$(mirror_url)" "http://192.168.1.10:4693"
check "S2b canonical 未被改写" "$(canon_host)" "192.168.1.10"

# 3) 迁移：canonical 缺失 + notifier.txt 有效
new_sb
printf 'http://192.168.1.77:4700\n' > "$PF_LEGACY"
svc
check "S3a 从 notifier.txt 迁移" "$(canon_host)" "192.168.1.77"
check "S3b 迁移后生成镜像" "$(mirror_url)" "http://192.168.1.77:4700"
grep -q '"migrated_from": "notifier.txt"' "$PF_ROOT/config.json" && ok "S3c 记录迁移来源" || bad "S3c 记录迁移来源"

# 4) 迁移：canonical 缺失 + 只有旧镜像
new_sb
printf '{ "enable": true, "packetNotifier": "http://192.168.1.88:4701" }\n' > "$PF_OUT_DIR/pf.json"
svc
check "S4a 从旧镜像迁移" "$(canon_host)" "192.168.1.88"
check "S4b 迁移后镜像规范化为 backend 格式" "$(mirror_url)" "http://192.168.1.88:4701"

# 5) canonical 损坏 + .bak 可用 → 恢复并同步
new_sb
printf '{ broken\n' > "$PF_ROOT/config.json"
cat > "$PF_ROOT/config.json.bak" <<'EOF'
{
  "schema": 1,
  "updated_at": 1,
  "host": "192.168.1.99",
  "port": 4693,
  "url": "http://192.168.1.99:4693"
}
EOF
svc
check "S5a 从 .bak 恢复 canonical" "$(canon_host)" "192.168.1.99"
check "S5b 恢复后镜像同步" "$(mirror_url)" "http://192.168.1.99:4693"

# 6) canonical 损坏且 .bak 损坏 → 不动镜像、记录错误
new_sb
printf '{ broken\n' > "$PF_ROOT/config.json"
printf '{ broken too\n' > "$PF_ROOT/config.json.bak"
printf '{ "enable": true, "packetNotifier": "http://1.2.3.4:1234" }\n' > "$PF_OUT_DIR/pf.json"
before=$(cat "$PF_OUT_DIR/pf.json")
svc
check "S6a 损坏时镜像保持不动" "$(cat "$PF_OUT_DIR/pf.json")" "$before"
grep -q "corrupt" "$PF_ROOT/sync.log" 2>/dev/null && ok "S6b 记录错误到 sync.log" || bad "S6b 记录错误到 sync.log"

# 7) 完全未配置 → 不创建任何文件
new_sb
svc
[ ! -f "$PF_ROOT/config.json" ] && ok "S7a 未配置时不创建 canonical" || bad "S7a 未配置时不创建 canonical"
[ ! -f "$PF_OUT_DIR/pf.json" ] && ok "S7b 未配置时不创建镜像" || bad "S7b 未配置时不创建镜像"

# 8) notifier.txt 无效内容被忽略
new_sb
printf '# 未配置\n' > "$PF_LEGACY"
svc
[ ! -f "$PF_ROOT/config.json" ] && ok "S8a 无效 notifier.txt 不产生配置" || bad "S8a 无效 notifier.txt 不产生配置"

# 9) 遮蔽文件永不被触碰
new_sb
mkdir -p "$SB/shadowdir"; SH="$SB/shadowdir/pf.json"
printf '{ "x": 1 }\n' > "$SH"
cat > "$PF_ROOT/config.json" <<'EOF'
{ "schema": 1, "host": "10.0.0.1", "port": 4693, "url": "http://10.0.0.1:4693" }
EOF
PF_SHADOW="$SH" svc
[ -f "$SH" ] && ok "S9a 遮蔽文件未被删除/改写" || bad "S9a 遮蔽文件未被删除/改写"

# ---------------------------------------------------------------- x86_64 引导入口的 payload 拷贝
# 10) x86_64 宿主 + arm64 应用 → 把 arm64 payload 拷进应用私有目录
new_sb
export PF_HOST_ABI=x86_64 PF_APP_ABI=arm64-v8a
export PF_APP_DATA="$SB/appdata/com.bilibili.umamusu"
export PF_APP_UID=$(id -u 2>/dev/null || echo 0)
mkdir -p "$PF_APP_DATA"
svc
[ -f "$PF_APP_DATA/arm64-v8a.so" ] && ok "S10a x86_64+arm64 → payload 已拷贝" || bad "S10a x86_64+arm64 → payload 已拷贝"
check "S10b payload 与 dist 源逐字节一致" \
  "$(cmp -s "$PF_APP_DATA/arm64-v8a.so" "$ROOT/dist/zygisk/arm64-v8a.so" && echo same || echo diff)" "same"
check "S10c payload 权限 0644" "$(stat -c %a "$PF_APP_DATA/arm64-v8a.so" 2>/dev/null)" "644"
grep -q 'payload: copied' "$PF_ROOT/sync.log" 2>/dev/null && ok "S10d 拷贝记录写入 sync.log" || bad "S10d 拷贝记录写入 sync.log"

# 11) arm64 真机 → 不拷贝（Zygisk 直接加载 arm64 .so）
new_sb
export PF_HOST_ABI=arm64-v8a PF_APP_DATA="$SB/appdata-arm64"
mkdir -p "$PF_APP_DATA"
svc
[ ! -f "$PF_APP_DATA/arm64-v8a.so" ] && ok "S11a arm64 宿主不拷贝 payload" || bad "S11a arm64 宿主不拷贝 payload"

# 12) x86_64 宿主 + 32 位应用 → 跳过（目前只支持 arm64）
new_sb
export PF_HOST_ABI=x86_64 PF_APP_ABI=armeabi-v7a PF_APP_DATA="$SB/appdata-v7a"
mkdir -p "$PF_APP_DATA"
svc
[ ! -f "$PF_APP_DATA/arm64-v8a.so" ] && ok "S12a 32 位应用跳过 payload" || bad "S12a 32 位应用跳过 payload"
grep -q 'payload: skipped' "$PF_ROOT/sync.log" 2>/dev/null && ok "S12b 记录跳过原因" || bad "S12b 记录跳过原因"

# 13) 源缺失 → 不崩、记录
new_sb
export PF_HOST_ABI=x86_64 PF_APP_ABI=arm64-v8a PF_APP_DATA="$SB/appdata-nosrc" PF_PAYLOAD_SRC="$SB/nope/arm64-v8a.so"
mkdir -p "$PF_APP_DATA"
svc
export PF_PAYLOAD_SRC="$ROOT/dist/zygisk/arm64-v8a.so"
[ ! -f "$PF_APP_DATA/arm64-v8a.so" ] && ok "S13a 源缺失时不生成文件" || bad "S13a 源缺失时不生成文件"
grep -q 'payload: source missing' "$PF_ROOT/sync.log" 2>/dev/null && ok "S13b 源缺失写入 sync.log" || bad "S13b 源缺失写入 sync.log"

# 14) 应用未安装（目录不存在）→ 记录且不崩
new_sb
export PF_HOST_ABI=x86_64 PF_APP_ABI=arm64-v8a PF_APP_DATA="$SB/appdata-absent"
svc
grep -q 'payload: app data missing' "$PF_ROOT/sync.log" 2>/dev/null && ok "S14a 应用未安装时记录" || bad "S14a 应用未安装时记录"
unset PF_HOST_ABI PF_APP_ABI PF_APP_DATA PF_APP_UID PF_PAYLOAD_SRC 2>/dev/null || true

echo
printf '结果：\033[32m%d PASS\033[0m / \033[31m%d FAIL\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
