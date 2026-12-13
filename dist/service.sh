#!/system/bin/sh
# pf_ura_forward · 开机同步脚本
#
# 职责（顺序）：
#   1) 给游戏授予 Android 17+ 的本地网络权限
#   2) 确保 canonical 配置目录存在（0700）
#   3) canonical 缺失时，从旧版输入做**一次性迁移**（notifier.txt → 旧镜像）
#   4) 从 canonical 生成游戏可读镜像（原子写 0644 + 回读校验）
#
# 说明：
#   * canonical = 唯一真相：/data/adb/pf_ura_forward/config.json（WebUI 写入）
#   * 镜像       = 派生数据：/sdcard/Android/data/<pkg>/pf.json（本脚本生成）
#   * 模块进程读不到 /data/adb（SELinux），所以只能靠镜像
#   * 不写遮蔽路径 /data/data/<pkg>/files/pf.json，不删除任何用户文件
#   * 不启动常驻服务；不改动 capture_thread 时序（本脚本与 .so 无关）
set -u

MODDIR=${0%/*}
[ -d "$MODDIR" ] || MODDIR=/data/adb/modules/pf_ura_forward

PKG=${PF_PKG:-com.bilibili.umamusu}
PF_ROOT=${PF_ROOT:-/data/adb/pf_ura_forward}
CFG=$PF_ROOT/config.json
BAK=$PF_ROOT/config.json.bak
SYNC_LOG=$PF_ROOT/sync.log
OUT_DIR=${PF_OUT_DIR:-/sdcard/Android/data/$PKG}
OUT=$OUT_DIR/pf.json
LEGACY=${PF_LEGACY:-$MODDIR/notifier.txt}

log() { # 尽量同时进 logcat 与 sync.log（logcat 仅在 Android 上写）
  if [ -x /system/bin/log ]; then /system/bin/log -t PF "$1" 2>/dev/null; fi
  [ -d "$PF_ROOT" ] && printf '%s %s\n' "$(date +%s 2>/dev/null || echo 0)" "$1" >> "$SYNC_LOG" 2>/dev/null
  return 0
}

valid_ipv4() {
  case "${1:-}" in ''|*[!0-9.]*) return 1 ;; esac
  case "$1" in *.*.*.*) : ;; *) return 1 ;; esac
  _ifs=$IFS; IFS=.; set -- $1; IFS=$_ifs
  [ $# -eq 4 ] || return 1
  for _o in "$@"; do
    [ -n "$_o" ] || return 1
    [ ${#_o} -le 3 ] || return 1
    case "$_o" in 0) : ;; 0*) return 1 ;; esac   # 拒绝前导零（与前端一致）
    [ "$_o" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}

valid_port() {
  case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
  [ ${#1} -le 5 ] || return 1
  [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null || return 1
  return 0
}

cfg_valid_file() {
  [ -f "$1" ] || return 1
  _s=$(sed -n 's/^ *"schema": *\([0-9][0-9]*\).*$/\1/p' "$1" 2>/dev/null | head -n 1)
  [ "${_s:-}" = "1" ] || return 1
  _h=$(sed -n 's/^ *"host": *"\([^"]*\)".*$/\1/p' "$1" 2>/dev/null | head -n 1)
  _p=$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*$/\1/p' "$1" 2>/dev/null | head -n 1)
  valid_ipv4 "${_h:-}" || return 1
  valid_port "${_p:-}" || return 1
  return 0
}

log_size() { [ -f "$PF_LOG" ] && stat -c %s "$PF_LOG" 2>/dev/null || echo 0; }
PF_LOG=${PF_LOG:-/data/data/$PKG/files/pf.log}

render_canonical() { # $1=host $2=port $3=ts $4=offset $5=from
  cat <<EOF
{
  "schema": 1,
  "generator": "pf_ura_forward/backend-1",
  "updated_at": $3,
  "host": "$1",
  "port": $2,
  "url": "http://$1:$2",
  "saved_log_offset": $4,
  "migrated_from": "$5"
}
EOF
}

mirror_logfirst() { # 与 backend.sh 保持一致：继承现有镜像的 logFirst，缺省 4
  _lf=""
  [ -r "$OUT" ] && _lf=$(sed -n 's/.*"logFirst": *\([0-9][0-9]*\).*/\1/p' "$OUT" 2>/dev/null | head -n 1)
  case "${_lf:-}" in
    ''|*[!0-9]*) echo 4 ;;
    *) if [ "$_lf" -ge 0 ] && [ "$_lf" -le 64 ]; then echo "$_lf"; else echo 4; fi ;;
  esac
}

render_mirror() { # $1=host $2=port  （必须与 backend.sh 的输出逐字节一致）
  _lfi=$(mirror_logfirst)
  cat <<EOF
{
  "enable": true,
  "packetNotifier": "http://$1:$2",
  "protocol": "ura",
  "requests": true,
  "responses": true,
  "maxBytes": 8388608,
  "timeoutMs": 3000,
  "logFirst": $_lfi,
  "verify": false
}
EOF
}

write_atomic() { # $1=target $2=src $3=mode
  _t=$1; _s=$2; _m=$3
  mkdir -p "${_t%/*}" 2>/dev/null || return 3
  _tmp="$_t.tmp.$$"
  cp -f "$_s" "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 3; }
  chmod "$_m" "$_tmp" 2>/dev/null
  cmp -s "$_tmp" "$_s" 2>/dev/null || { rm -f "$_tmp"; return 4; }
  mv -f "$_tmp" "$_t" 2>/dev/null || { rm -f "$_tmp"; return 3; }
  cmp -s "$_t" "$_s" 2>/dev/null || return 4
  return 0
}

# ---- 1) 固定等待与权限（仅在 Android 设备上执行，便于测试）----------------
if [ -d /system/bin ] && command -v getprop >/dev/null 2>&1; then
  until [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; do sleep 2; done
  sleep 5
  command -v cmd >/dev/null 2>&1 && cmd appops set --uid "$PKG" ACCESS_LOCAL_NETWORK allow 2>/dev/null
fi

mkdir -p "$PF_ROOT" 2>/dev/null
chmod 700 "$PF_ROOT" 2>/dev/null

# ---- 1.5) x86/x86_64 宿主：把 arm64 payload 放进应用私有目录 ------------------
# 原因：Zygisk 在 x86_64 上只加载 zygisk/x86_64.so（引导入口），而游戏是 arm64
# （primaryCpuAbi=arm64-v8a，经 libnb/houdini 翻译）。引导入口会 dlopen 本函数放进去的
# arm64 payload；app 进程读不到 /data/adb，所以必须由 root 复制到 /data/data/<pkg>/ 并
# chown 成应用 uid。这里与配置无关（未配置也要拷，否则装好模块后仍不会生效）。
# 路径可用环境变量覆盖（仅供自动化测试；生产环境不会设置）：
#   PF_HOST_ABI PF_APP_ABI PF_APP_DATA PF_APP_UID PF_PAYLOAD_SRC
copy_payload() { # $1=pkg
  _pkg=$1
  _src=${PF_PAYLOAD_SRC:-$MODDIR/zygisk/arm64-v8a.so}
  _dir=${PF_APP_DATA:-/data/data/$_pkg}
  _dst=$_dir/arm64-v8a.so
  [ -f "$_src" ] || { log "payload: source missing ($_src)"; return 1; }
  [ -d "$_dir" ]  || { log "payload: app data missing ($_dir) （应用未安装？）"; return 2; }
  cp -f "$_src" "$_dst.tmp.$$" 2>/dev/null || { rm -f "$_dst.tmp.$$"; log "payload: copy failed"; return 3; }
  chmod 0644 "$_dst.tmp.$$" 2>/dev/null
  cmp -s "$_dst.tmp.$$" "$_src" 2>/dev/null || { rm -f "$_dst.tmp.$$"; log "payload: copy verify failed"; return 4; }
  mv -f "$_dst.tmp.$$" "$_dst" 2>/dev/null || { rm -f "$_dst.tmp.$$"; log "payload: replace failed"; return 3; }
  _uid=${PF_APP_UID:-$(stat -c %u "$_dir" 2>/dev/null)}
  [ -n "${_uid:-}" ] && chown "$_uid:$_uid" "$_dst" 2>/dev/null
  command -v restorecon >/dev/null 2>&1 && restorecon "$_dst" 2>/dev/null
  cmp -s "$_src" "$_dst" 2>/dev/null || { log "payload: readback mismatch ($_dst)"; return 4; }
  log "payload: copied to $_dst (uid=${_uid:-?})"
  # 第二个候选路径：部分 ROM 的 classloader 命名空间只放行 /data/data/<pkg>/lib
  _libdir=$_dir/lib/arm64
  if mkdir -p "$_libdir" 2>/dev/null; then
    if cp -f "$_src" "$_libdir/arm64-v8a.so.tmp.$" 2>/dev/null; then
      chmod 0644 "$_libdir/arm64-v8a.so.tmp.$" 2>/dev/null
      if mv -f "$_libdir/arm64-v8a.so.tmp.$" "$_libdir/arm64-v8a.so" 2>/dev/null; then
        [ -n "${_uid:-}" ] && chown "$_uid:$_uid" "$_libdir/arm64-v8a.so" 2>/dev/null
        command -v restorecon >/dev/null 2>&1 && restorecon "$_libdir/arm64-v8a.so" 2>/dev/null
        log "payload: also copied to $_libdir/arm64-v8a.so"
      fi
    fi
  fi
  return 0
}

_host_abi=${PF_HOST_ABI:-$(getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')}
case "$_host_abi" in
  x86|x86_64)
    _app_abi=${PF_APP_ABI:-$(dumpsys package "$PKG" 2>/dev/null \
      | sed -n 's/.*primaryCpuAbi=\([^ ]*\).*/\1/p' | head -n 1 | tr -d '\r')}
    case "$_app_abi" in
      armeabi*) log "payload: skipped (app is 32-bit '$_app_abi'; x86 bootstrap supports arm64 only)" ;;
      *)        copy_payload "$PKG" ;;
    esac
    ;;
  *) : ;;   # arm64 真机：Zygisk 直接加载 arm64 .so，不需要 payload 拷贝
esac

# ---- 2) 选配置源：canonical 优先；缺失才迁移；损坏则安全降级 ----------------
SRC=missing
HOST=""; PORT=""

if [ -f "$CFG" ]; then
  if cfg_valid_file "$CFG"; then
    SRC=canonical
    HOST=$(sed -n 's/^ *"host": *"\([^"]*\)".*$/\1/p' "$CFG" | head -n 1)
    PORT=$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*$/\1/p' "$CFG" | head -n 1)
  elif [ -f "$BAK" ] && cfg_valid_file "$BAK"; then
    log "canonical corrupt, restoring from .bak"
    cp -f "$BAK" "$CFG" 2>/dev/null && chmod 600 "$CFG" 2>/dev/null
    if cfg_valid_file "$CFG"; then
      SRC=canonical_restored
      HOST=$(sed -n 's/^ *"host": *"\([^"]*\)".*$/\1/p' "$CFG" | head -n 1)
      PORT=$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*$/\1/p' "$CFG" | head -n 1)
    else
      log "restore from .bak failed; keeping files untouched"
      SRC=corrupt
    fi
  else
    log "canonical corrupt and no usable .bak; NOT touching mirror"
    SRC=corrupt
  fi
else
  # canonical 缺失 → 迁移（一次性）。canonical 存在时绝不接受旧输入覆盖。
  if [ -f "$LEGACY" ]; then
    _u=$(head -n 1 "$LEGACY" 2>/dev/null | tr -d '\r\n ')
    case "$_u" in
      http://*)
        _rest=${_u#http://}
        case "$_rest" in */*) _rest=${_rest%%/*} ;; esac
        case "$_rest" in
          *:*) _h=${_rest%:*}; _p=${_rest##*:} ;;
          *)   _h=$_rest; _p=4693 ;;
        esac
        if valid_ipv4 "$_h" && valid_port "$_p"; then
          _exp=$PF_ROOT/.mig.$$
          render_canonical "$_h" "$_p" "$(date +%s 2>/dev/null || echo 0)" "$(log_size)" "notifier.txt" > "$_exp" 2>/dev/null
          if write_atomic "$CFG" "$_exp" 600; then
            SRC=migrated_notifier; HOST=$_h; PORT=$_p
            log "migrated canonical from notifier.txt ($_h:$_p)"
          else
            log "migration from notifier.txt failed"
          fi
          rm -f "$_exp" 2>/dev/null
        else
          log "notifier.txt present but not a valid http://host:port; ignored"
        fi
        ;;
    esac
  fi
  # 仍无 canonical：尝试从旧镜像迁移（保留其地址，不删文件）
  if [ "$SRC" = "missing" ] && [ -r "$OUT" ]; then
    _u=$(sed -n 's/.*"packetNotifier": *"\([^"]*\)".*/\1/p' "$OUT" 2>/dev/null | head -n 1)
    case "$_u" in
      http://*)
        _rest=${_u#http://}
        case "$_rest" in */*) _rest=${_rest%%/*} ;; esac
        case "$_rest" in
          *:*) _h=${_rest%:*}; _p=${_rest##*:} ;;
          *)   _h=$_rest; _p=4693 ;;
        esac
        if valid_ipv4 "$_h" && valid_port "$_p"; then
          _exp=$PF_ROOT/.mig.$$
          render_canonical "$_h" "$_p" "$(date +%s 2>/dev/null || echo 0)" "$(log_size)" "mirror" > "$_exp" 2>/dev/null
          if write_atomic "$CFG" "$_exp" 600; then
            SRC=migrated_mirror; HOST=$_h; PORT=$_p
            log "migrated canonical from existing mirror ($_h:$_p)"
          fi
          rm -f "$_exp" 2>/dev/null
        fi
        ;;
    esac
  fi
fi

# ---- 3) 生成镜像 -----------------------------------------------------------
case "$SRC" in
  corrupt)
    # 安全降级：不动镜像（可能仍是旧的有效值），只记录错误
    log "sync skipped: canonical corrupt (state=Error)"
    exit 0
    ;;
  missing)
    if [ ! -f "$OUT" ]; then log "no configuration (idle)"; else log "no canonical; existing mirror left untouched"; fi
    exit 0
    ;;
esac

_exp=$PF_ROOT/.mirror.$$
render_mirror "$HOST" "$PORT" > "$_exp" 2>/dev/null
if write_atomic "$OUT" "$_exp" 644; then
  log "synced mirror from $SRC ($HOST:$PORT)"
else
  log "ERROR: mirror sync failed (src=$SRC host=$HOST port=$PORT)"
fi
rm -f "$_exp" 2>/dev/null
exit 0
