#!/usr/bin/env bash
# Phase B.5 · verify-readonly.sh 的正/反样本测试（证明它不再恒 PASS）
#
# 用法: bash packet-forward/tests/log_guard/test_verify_readonly.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SCRIPT="$ROOT/tools/verify-readonly.sh"
SB="$HERE/.sandbox"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }

rm -rf "$SB"; mkdir -p "$SB"

run() { # $1 = 样本文件；输出 "$rc"
  sh "$SCRIPT" --check-log "$1" > "$SB/out.txt" 2>&1
  echo $?
}
expect() { # $1=名称 $2=文件 $3=期望 rc
  local rc; rc=$(run "$2")
  if [ "$rc" = "$3" ]; then ok "$1 (rc=$rc)"; else bad "$1" "期望 rc=$3 实际 rc=$rc；输出：$(tr '\n' '|' < "$SB/out.txt")"; fi
}

# ---- 正样本：req/resp 各 1 条，且 in_same=1 / frame_same=1
cat > "$SB/good.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_same=1 in_hash=0123456789abcdef
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=1 frame_hash=fedcba9876543210
EOF
expect "正样本（两条 VERIFY 且都 =1）" "$SB/good.log" 0

# ---- 反样本 1：请求输入被改动（in_same=0）
cat > "$SB/bad_in.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_same=0 in_hash=0123456789abcdef
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=1 frame_hash=fedcba9876543210
EOF
expect "反样本：in_same=0 必须 FAIL" "$SB/bad_in.log" 1

# ---- 反样本 2：响应帧被改动（frame_same=0）
cat > "$SB/bad_frame.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_same=1 in_hash=0123456789abcdef
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=0 frame_hash=fedcba9876543210
EOF
expect "反样本：frame_same=0 必须 FAIL" "$SB/bad_frame.log" 1

# ---- 反样本 3：缺少 in_same 字段（旧实现会当作 0 条错误）
cat > "$SB/missing_in.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_hash=0123456789abcdef
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=1 frame_hash=fedcba9876543210
EOF
expect "反样本：req 行缺 in_same=1 必须 FAIL" "$SB/missing_in.log" 1

# ---- 反样本 4：只有请求方向（数据不足）
head -1 "$SB/good.log" > "$SB/only_req.log"
expect "反样本：只有 req 必须 FAIL" "$SB/only_req.log" 1

# ---- 反样本 5：完全没有 VERIFY 行
echo '12-13 23:00:00.000  1234  1234 I PF      : evt=REQ seq=1 tid=1 len=439 push=0 id=-' > "$SB/no_verify.log"
expect "反样本：无 VERIFY 必须 FAIL" "$SB/no_verify.log" 1

# ---- 反样本 6：F-09 回归闸门（日志里出现 payload 片段 head=）
cat > "$SB/head_leak.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_same=1 in_hash=0123456789abcdef
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=1 frame_hash=fedcba9876543210
12-13 23:00:00.002  1234  1234 I PF      : evt=REQ seq=1 tid=1234 len=439 push=0 id=AAAA head=de0012a97669657765725f6964
EOF
expect "反样本：日志含 head=（F-09）必须 FAIL" "$SB/head_leak.log" 1

# ---- 旧字段不再参与判定：带 returned_is_orig=0 但其余正常 → 仍 PASS
cat > "$SB/old_field.log" <<'EOF'
12-13 23:00:00.000  1234  1234 I PF      : VERIFY req  in_len=439 in_same=1 in_hash=0123456789abcdef returned_is_orig=0
12-13 23:00:00.001  1234  1234 I PF      : VERIFY resp frame_len=650 frame_same=1 frame_hash=fedcba9876543210 returned_is_orig=0
EOF
expect "旧字段 returned_is_orig=0 不再参与判定（应 PASS）" "$SB/old_field.log" 0

# ---- 用法错误
sh "$SCRIPT" --bogus > "$SB/out.txt" 2>&1; rc=$?
if [ "$rc" = "2" ]; then ok "非法参数返回 2"; else bad "非法参数返回 2" "实际 $rc"; fi
sh "$SCRIPT" --check-log "$SB/does-not-exist.log" > "$SB/out.txt" 2>&1; rc=$?
if [ "$rc" = "2" ]; then ok "日志文件缺失返回 2"; else bad "日志文件缺失返回 2" "实际 $rc"; fi

echo
echo "结果: $PASS PASS / $FAIL FAIL"
rm -rf "$SB"
[ "$FAIL" = "0" ] && exit 0 || exit 1
