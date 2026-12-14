#!/bin/sh
# Phase 6B · action.sh 测试（用 stub 模拟 pm/am，不接触设备）
# 用法: sh packet-forward/tests/webui/test-action.sh
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ACTION="$ROOT/dist/action.sh"
SB="$HERE/.sandbox-action"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }

setup_stubs() { # $1 = host installed? (0=yes)
  rm -rf "$SB"; mkdir -p "$SB/bin" "$SB/run"
  cat > "$SB/bin/pm" <<'EOS'
#!/bin/sh
if [ "$1" = "path" ]; then
  if [ "${HOST_PRESENT:-1}" = "1" ]; then echo "package:/data/app/x/base.apk"; exit 0; fi
  exit 1
fi
exit 1
EOS
  cat > "$SB/bin/am" <<'EOS'
#!/bin/sh
echo "$*" >> "$AM_LOG"
exit 0
EOS
  cat > "$SB/bin/log" <<'EOS'
#!/bin/sh
exit 0
EOS
  chmod +x "$SB/bin/pm" "$SB/bin/am" "$SB/bin/log"
}

echo "== action.sh 测试 =="

# ---- 宿主未安装：只给指引，不得调用 am ----
setup_stubs; : > "$SB/run/am.log"
HOST_PRESENT=0 PATH="$SB/bin:$PATH" AM_LOG="$SB/run/am.log" MODDIR="$ROOT/dist" \
  sh "$ACTION" > "$SB/run/out.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] && ok "18a 宿主缺失时退出码 0" || bad "18a 宿主缺失时退出码 0" "rc=$rc"
grep -q "KsuWebUIStandalone" "$SB/run/out.txt" && ok "18b 指引包含宿主名称" || bad "18b 指引包含宿主名称"
grep -q "/sdcard/Android/data/com.bilibili.umamusu/pf.json" "$SB/run/out.txt" \
  && ok "18c 指引包含手工降级路径" || bad "18c 指引包含手工降级路径"
[ -s "$SB/run/am.log" ] && bad "18d 宿主缺失时不得调用 am" "$(cat "$SB/run/am.log")" || ok "18d 宿主缺失时不得调用 am"

# ---- 宿主已安装：使用已核实契约 ----
setup_stubs; : > "$SB/run/am.log"
HOST_PRESENT=1 PATH="$SB/bin:$PATH" AM_LOG="$SB/run/am.log" MODDIR="$ROOT/dist" \
  sh "$ACTION" > "$SB/run/out2.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] && ok "19a 宿主存在时退出码 0" || bad "19a 宿主存在时退出码 0" "rc=$rc"
LINE=$(cat "$SB/run/am.log" 2>/dev/null | head -n1)
case "$LINE" in
  *"start -n io.github.a13e300.ksuwebui/.WebUIActivity"*) ok "19b Activity 契约正确" ;;
  *) bad "19b Activity 契约正确" "$LINE" ;;
esac
case "$LINE" in
  *"--es id pf_ura_forward"*) ok "19c id extra 正确" ;;
  *) bad "19c id extra 正确" "$LINE" ;;
esac
case "$LINE" in
  *"--es name PacketForward"*) ok "19d name extra 正确" ;;
  *) bad "19d name extra 正确" "$LINE" ;;
esac
case "$LINE" in
  *mmrl*|*WebUI-X*|*webuix*) bad "19e 不得投递未核实的第三方 intent" "$LINE" ;;
  *) ok "19e 不得投递未核实的第三方 intent" ;;
esac

# ---- 脚本语法 ----
for f in "$ROOT/dist/backend.sh" "$ROOT/dist/service.sh" "$ROOT/dist/action.sh" "$ROOT/dist/uninstall.sh"; do
  if sh -n "$f" 2>/dev/null; then ok "语法通过 $(basename "$f")"; else bad "语法通过 $(basename "$f")"; fi
done

echo
printf '结果：\033[32m%d PASS\033[0m / \033[31m%d FAIL\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
