#!/system/bin/sh
# pf_ura_forward 唯一配置写入口（WebUI 后端）
#
# 子命令（仅这四个）：
#   get                      读取当前配置与状态
#   save <ipv4> <port>       保存（原子写 canonical + 生成镜像 + 回读校验）
#   reset                    恢复默认（删除本模块自有配置，保留 .bak）
#   status                   详细状态（含 Active / Forwarding / Blocked 判定）
#
# 输出：stdout 上一行 JSON；退出码 0 成功 / 2 参数非法 / 3 写失败 / 4 校验失败 / 5 内部错误
#
# 安全约束：
#   * 不做 eval；不把前端字符串拼进命令；参数只允许受限字符集
#   * 所有用户输入在脚本内二次校验
#   * 只操作本模块自有路径；不删除遮蔽文件、不触碰其他模块数据
#
# 路径可用环境变量覆盖（仅供自动化测试；生产环境不会设置）：
#   PF_ROOT PF_MIRROR PF_SHADOW PF_LOG PF_PKG
set -u

MODDIR_DEFAULT=/data/adb/modules/pf_ura_forward
PF_ROOT=${PF_ROOT:-/data/adb/pf_ura_forward}
PF_PKG=${PF_PKG:-com.bilibili.umamusu}
PF_MIRROR=${PF_MIRROR:-/sdcard/Android/data/$PF_PKG/pf.json}
PF_SHADOW=${PF_SHADOW:-/data/data/$PF_PKG/files/pf.json}
PF_LOG=${PF_LOG:-/data/data/$PF_PKG/files/pf.log}

CFG=$PF_ROOT/config.json
BAK=$PF_ROOT/config.json.bak
SYNC_LOG=$PF_ROOT/sync.log
LOCK=$PF_ROOT/.lock

# 锁定参数（可用环境变量覆盖，仅供测试）
PF_LOCK_STALE=${PF_LOCK_STALE:-30}      # 秒：锁目录 mtime 超过此值视为陈旧
PF_LOCK_WAIT=${PF_LOCK_WAIT:-20}       # 秒：最多等锁多久
PF_ADB_BASE=${PF_ADB_BASE:-/data/adb}  # 仅供测试；生产环境即 /data/adb

GENERATOR="pf_ura_forward/backend-2"

# ---------------------------------------------------------------- 输出小工具
jsonstr() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

fail() { # $1=code $2=message(ascii)
  printf '{"ok":false,"code":"%s","message":"%s"}\n' "$1" "$2"
  case "$1" in
    bad_ip|bad_port|bad_args|bad_command) exit 2 ;;
    write_failed) exit 3 ;;
    verify_failed|parse_failed) exit 4 ;;
    *) exit 5 ;;
  esac
}

note() { # 追加同步日志（仅当目录可写；失败不影响主流程）
  [ -d "$PF_ROOT" ] || return 0
  printf '%s %s\n' "$(date +%s 2>/dev/null || echo 0)" "$1" >> "$SYNC_LOG" 2>/dev/null || true
}

# ---------------------------------------------------------------- 互斥锁
# 用 mkdir 做原子锁（Android/toybox 可用，无需 flock）。
# 陈旧锁判定不依赖 PID 存在与否，而看 token 的年龄：
#   1) 锁内 token 文件的 mtime（若存在）  2) 否则锁目录自身 mtime
# 超过 PF_LOCK_STALE 秒视为持有者已异常死亡 → 原子改名抢占。
lock_age() { # 输出锁的年龄（秒）；无锁输出空
  [ -d "$LOCK" ] || { echo ""; return 0; }
  _now=$(date +%s 2>/dev/null || echo 0)
  _mt=0
  if [ -f "$LOCK/token" ]; then
    _mt=$(stat -c %Y "$LOCK/token" 2>/dev/null || echo 0)
  fi
  [ "${_mt:-0}" -gt 0 ] 2>/dev/null || _mt=$(stat -c %Y "$LOCK" 2>/dev/null || echo 0)
  [ "${_mt:-0}" -gt 0 ] 2>/dev/null || _mt=$_now
  echo $((_now - _mt))
}

lock_acquire() {
  mkdir -p "$PF_ROOT" 2>/dev/null || return 3
  _try=0
  while [ "$_try" -lt "$PF_LOCK_WAIT" ]; do
    if mkdir "$LOCK" 2>/dev/null; then
      printf '%s %s\n' "$$" "$(date +%s 2>/dev/null || echo 0)" > "$LOCK/token" 2>/dev/null
      return 0
    fi
    _age=$(lock_age)
    if [ -n "${_age:-}" ] && [ "${_age:-0}" -ge "$PF_LOCK_STALE" ] 2>/dev/null; then
      # 陈旧锁：原子改名后删除（改名成功者才拥有处置权，避免互删）
      _stale="$LOCK.stale.$$"
      if mv "$LOCK" "$_stale" 2>/dev/null; then
        rm -rf "$_stale" 2>/dev/null
        note "stale_lock_reclaimed age=${_age}s"
      fi
      continue
    fi
    _try=$((_try + 1))
    sleep 1
  done
  return 5   # 等锁超时
}

lock_release() {
  [ -d "$LOCK" ] || return 0
  rm -rf "$LOCK" 2>/dev/null
  return 0
}

# ---------------------------------------------------------------- 平台识别
# 依据审计确认的文件系统标记（不是 bridge！），由后端（root）判定。
# 多个或零个标记 → unknown（不猜）。
mgr_detect() {
  _n=0; _m=""
  [ -d "$PF_ADB_BASE/ap" ] && { _n=$((_n + 1)); _m=apatch; }
  [ -d "$PF_ADB_BASE/ksu" ] && { _n=$((_n + 1)); _m=kernelsu; }
  [ -d "$PF_ADB_BASE/magisk" ] && { _n=$((_n + 1)); _m=magisk; }
  if [ "$_n" -eq 1 ]; then echo "$_m"; else echo unknown; fi
}

# ---------------------------------------------------------------- 校验
valid_ipv4() {
  case "${1:-}" in ''|*[!0-9.]*) return 1 ;; esac
  case "$1" in *.*.*.*) : ;; *) return 1 ;; esac
  _old_ifs=$IFS; IFS=.; set -- $1; IFS=$_old_ifs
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

log_size() {
  [ -f "$PF_LOG" ] || { echo 0; return 0; }
  stat -c %s "$PF_LOG" 2>/dev/null || echo 0
}

# ---------------------------------------------------------------- canonical 读写
# 我们生成的 canonical 是"一行一个键"的固定格式；解析失败即视为损坏
cfg_get() { # $1=key（字符串值）
  [ -f "$CFG" ] || return 1
  sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*$/\1/p" "$CFG" 2>/dev/null | head -n 1
}
cfg_num() { # $1=key（数字值）
  [ -f "$CFG" ] || return 1
  sed -n "s/^ *\"$1\": *\([0-9][0-9]*\).*$/\1/p" "$CFG" 2>/dev/null | head -n 1
}

cfg_valid_file() { # $1=file
  [ -f "$1" ] || return 1
  _s=$(sed -n 's/^ *"schema": *\([0-9][0-9]*\).*$/\1/p' "$1" 2>/dev/null | head -n 1)
  [ "${_s:-}" = "1" ] || return 1
  _h=$(sed -n 's/^ *"host": *"\([^"]*\)".*$/\1/p' "$1" 2>/dev/null | head -n 1)
  _p=$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*$/\1/p' "$1" 2>/dev/null | head -n 1)
  valid_ipv4 "${_h:-}" || return 1
  valid_port "${_p:-}" || return 1
  return 0
}

render_canonical() { # $1=host $2=port $3=updated_at $4=offset $5=migrated_from
  cat <<EOF
{
  "schema": 1,
  "generator": "$GENERATOR",
  "updated_at": $3,
  "host": "$1",
  "port": $2,
  "url": "http://$1:$2",
  "saved_log_offset": $4,
  "migrated_from": "$5"
}
EOF
}

mirror_logfirst() { # 继承用户现有镜像的 logFirst（不擅自改变日志密度）；无则用脚本默认 4
  _lf=""
  [ -r "$PF_MIRROR" ] && _lf=$(sed -n 's/.*"logFirst": *\([0-9][0-9]*\).*/\1/p' "$PF_MIRROR" 2>/dev/null | head -n 1)
  case "${_lf:-}" in
    ''|*[!0-9]*) echo 4 ;;
    *) if [ "$_lf" -ge 0 ] && [ "$_lf" -le 64 ]; then echo "$_lf"; else echo 4; fi ;;
  esac
}

render_mirror() { # $1=host $2=port [$3=logFirst（可选，缺省沿用现有镜像值/4）]
  _lfi=${3:-}
  [ -n "$_lfi" ] || _lfi=$(mirror_logfirst)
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

# 原子写：$1=目标 $2=期望内容文件 $3=权限
write_atomic() {
  _target=$1; _src=$2; _mode=$3
  _dir=${_target%/*}
  mkdir -p "$_dir" 2>/dev/null || return 3
  _tmp="$_target.tmp.$$"
  cp -f "$_src" "$_tmp" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 3; }
  chmod "$_mode" "$_tmp" 2>/dev/null || true
  # 回读校验（写盘后立即比对）
  cmp -s "$_tmp" "$_src" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 4; }
  mv -f "$_tmp" "$_target" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 3; }
  # 替换后再校验一次目标内容
  cmp -s "$_target" "$_src" 2>/dev/null || return 4
  return 0
}

shadow_present() { [ -r "$PF_SHADOW" ] && return 0; return 1; }
shadow_url() { sed -n 's/.*"packetNotifier": *"\([^"]*\)".*/\1/p' "$PF_SHADOW" 2>/dev/null | head -n 1; }

# ---------------------------------------------------------------- pf.log 关联判定
# 说明：pf.log 无时间戳，故用"保存时的字节偏移"作为会话基线。
#   Active      = 基线之后出现 "start notifier=<当前URL>"
#   Forwarding  = 该 start 之后出现 "stats sent=n/m" 且 n>0
#   Protection  = 该 start 之后最后一条 "protection=ok|degraded"（H-05；旧 .so 无此行为 unknown）
# 偏移失效（日志被截断，size < 基线）时退化为"整文件 + 文件 mtime >= updated_at"。
log_analysis() { # $1=url ; 输出 JSON 片段："active":0,"forward":0,"last_start":"…","log_note":"…"
  _url=$1
  _off=0; _upd=0
  [ -f "$CFG" ] && { _off=$(cfg_num saved_log_offset); _upd=$(cfg_num updated_at); }
  _off=${_off:-0}; _upd=${_upd:-0}
  _size=$(log_size)

  if [ ! -f "$PF_LOG" ] || [ "${_size:-0}" -eq 0 ]; then
    echo "\"active\":0,\"forward\":0,\"protection\":\"unknown\",\"last_start\":\"\",\"log_note\":\"no_log\""; return 0
  fi

  if [ "${_size:-0}" -ge "${_off:-0}" ] && [ "${_off:-0}" -gt 0 ]; then
    _seg=$(tail -c +$((_off + 1)) "$PF_LOG" 2>/dev/null)
    _note=offset
  else
    # 日志被截断/轮转：整文件参与，并附加 mtime 条件
    _mt=$(stat -c %Y "$PF_LOG" 2>/dev/null || echo 0)
    if [ "${_off:-0}" -gt 0 ] && [ "${_mt:-0}" -lt "${_upd:-0}" ]; then
      echo "\"active\":0,\"forward\":0,\"protection\":\"unknown\",\"last_start\":\"\",\"log_note\":\"rotated_stale\""; return 0
    fi
    _seg=$(cat "$PF_LOG" 2>/dev/null)
    _note=whole_file
  fi

  # 取“最后一个 start notifier= 之后”的片段：用行号切片（POSIX、无 GNU 依赖、可移植）
  _last=$(printf '%s\n' "$_seg" | grep '^start notifier=' | tail -n 1 | cut -d= -f2 | cut -d' ' -f1)
  _active=0
  if [ -n "$_last" ] && [ "$_last" = "$_url" ]; then _active=1; fi

  _forward=0; _fw_dir=""; _fw_src=""; _prot=unknown
  if [ "$_active" = "1" ]; then
    _startline=$(printf '%s\n' "$_seg" | grep -n '^start notifier=' | tail -n 1 | cut -d: -f1)
    if [ -n "${_startline:-}" ] && [ "${_startline:-0}" -gt 0 ]; then
      _tail=$(printf '%s\n' "$_seg" | tail -n +"$_startline")
      # H-05：该会话最后一次权限状态（ok|degraded）；缺省 unknown（旧 .so）
      _pv=$(printf '%s\n' "$_tail" | grep '^protection=' | tail -n 1 | cut -d= -f2 | cut -d' ' -f1)
      case "${_pv:-}" in ok|degraded) _prot=$_pv ;; esac
      # ① 首选：逐条成功记录 "post dir=N ok status=2xx len=L notifier=<当前URL>"
      #    —— 与当前会话、当前配置 URL 强关联（F2）
      _okline=$(printf '%s\n' "$_tail" | grep '^post dir=[01] ok status=2[0-9][0-9] ' \
                | grep " notifier=$_url\$" | head -n 1)
      if [ -n "${_okline:-}" ]; then
        _forward=1; _fw_src=post
        _fw_dir=$(printf '%s' "$_okline" | sed -n 's/^post dir=\([01]\).*/\1/p')
      else
        # ② 兼容旧版本 .so（无逐条成功记录）：退回 stats 汇总
        _sent=$(printf '%s\n' "$_tail" | grep '^stats sent=' | tail -n 1 \
                | cut -d= -f2 | cut -d'/' -f1)
        if [ -n "${_sent:-}" ] && [ "${_sent:-0}" -gt 0 ] 2>/dev/null; then
          _forward=1; _fw_src=stats
        fi
      fi
    fi
  fi
  echo "\"active\":$_active,\"forward\":$_forward,\"protection\":\"$_prot\",\"forward_src\":\"$_fw_src\",\"forward_dir\":\"$_fw_dir\",\"last_start\":\"$(jsonstr "$_last")\",\"log_note\":\"$_note\""
}

# ---------------------------------------------------------------- 子命令
cmd_get() {
  _configured=0; _host=""; _port=""; _url=""; _src=""; _st=missing
  if [ -f "$CFG" ]; then
    if cfg_valid_file "$CFG"; then
      _st=ok; _configured=1
      _host=$(cfg_get host); _port=$(cfg_num port); _url=$(cfg_get url)
      _src=$(cfg_get migrated_from); [ -n "$_src" ] || _src=unknown
    else
      _st=corrupt
    fi
  fi
  _shadow=0; _surl=""
  if shadow_present; then _shadow=1; _surl=$(shadow_url); fi
  _mst=missing
  if [ -f "$PF_MIRROR" ]; then
    if [ "$_configured" = "1" ]; then
      _exp=$PF_ROOT/.expect.$$; render_mirror "$_host" "$_port" > "$_exp" 2>/dev/null
      if cmp -s "$PF_MIRROR" "$_exp" 2>/dev/null; then _mst=ok; else _mst=stale; fi
      rm -f "$_exp" 2>/dev/null
    else
      _mst=present
    fi
  fi
  _la=$(log_analysis "$_url")
  _mgr=$(mgr_detect)
  # 损坏必须明确报错，而不是伪装成“未配置”（U5）
  if [ "$_st" = "corrupt" ]; then
    printf '{"ok":false,"code":"canonical_corrupt","message":"config.json invalid","configured":0,"canonical":"corrupt","manager":"%s","mirror":"%s","shadowed":%s,"shadow_url":"%s",%s}\n' \
      "$_mgr" "$_mst" "$_shadow" "$(jsonstr "$_surl")" "$_la"
    exit 4
  fi
  printf '{"ok":true,"configured":%s,"canonical":"%s","manager":"%s","host":"%s","port":%s,"url":"%s","source":"%s","mirror":"%s","shadowed":%s,"shadow_url":"%s",%s}\n' \
    "$_configured" "$_st" "$_mgr" "$_host" "${_port:-0}" "$(jsonstr "$_url")" "$_src" "$_mst" "$_shadow" "$(jsonstr "$_surl")" "$_la"
}

cmd_status() {
  cmd_get
}

cmd_save() {
  [ $# -eq 2 ] || fail bad_args "usage: save <ipv4> <port>"
  _ip=$1; _port=$2
  valid_ipv4 "$_ip" || fail bad_ip "invalid ipv4"
  valid_port "$_port" || fail bad_port "invalid port"

  mkdir -p "$PF_ROOT" 2>/dev/null || fail write_failed "cannot create config dir"
  chmod 700 "$PF_ROOT" 2>/dev/null || true

  # 互斥：覆盖 save 全过程（canonical + 镜像联动）
  lock_acquire || fail lock_busy "another save in progress"
  trap 'lock_release' EXIT INT TERM HUP

  _url="http://$_ip:$_port"
  _now=$(date +%s 2>/dev/null || echo 0)
  _off=$(log_size)

  _new=$PF_ROOT/.new.$$; _exp=$PF_ROOT/.exp.$$
  render_canonical "$_ip" "$_port" "$_now" "$_off" "webui" > "$_new" 2>/dev/null \
    || { rm -f "$_new"; fail write_failed "render canonical failed"; }

  # 备份旧配置（存在才备份）
  if [ -f "$CFG" ]; then
    cp -f "$CFG" "$BAK" 2>/dev/null && chmod 600 "$BAK" 2>/dev/null || true
  fi

  write_atomic "$CFG" "$_new" 600
  _rc=$?
  if [ "$_rc" -ne 0 ]; then
    rm -f "$_new" 2>/dev/null
    # 回滚：若 canonical 已被破坏而 .bak 可用则恢复
    if [ -f "$BAK" ] && ! cfg_valid_file "$CFG"; then cp -f "$BAK" "$CFG" 2>/dev/null; chmod 600 "$CFG" 2>/dev/null; fi
    [ "$_rc" = "4" ] && fail verify_failed "canonical verify failed"
    fail write_failed "canonical write failed"
  fi
  cmp -s "$CFG" "$_new" 2>/dev/null || { rm -f "$_new"; fail verify_failed "canonical readback mismatch"; }
  _canon_ok=1
  rm -f "$_new" 2>/dev/null

  # 生成镜像
  render_mirror "$_ip" "$_port" > "$_exp" 2>/dev/null
  _mirror_ok=0
  write_atomic "$PF_MIRROR" "$_exp" 644
  _rc2=$?
  if [ "$_rc2" -eq 0 ]; then _mirror_ok=1; fi
  rm -f "$_exp" 2>/dev/null

  _shadow=0; shadow_present && _shadow=1
  if [ "$_mirror_ok" = "1" ]; then
    note "save ok url=$_url mirror=ok"
    printf '{"ok":true,"saved":true,"mirrored":true,"canonical_verified":true,"mirror_verified":true,"shadowed":%s,"url":"%s","state":"Mirrored"}\n' \
      "$_shadow" "$(jsonstr "$_url")"
    exit 0
  fi
  note "save partial url=$_url mirror=failed rc=$_rc2"
  printf '{"ok":false,"saved":true,"mirrored":false,"canonical_verified":true,"mirror_verified":false,"shadowed":%s,"url":"%s","state":"MirrorFailed","code":"%s","message":"mirror write failed"}\n' \
    "$_shadow" "$(jsonstr "$_url")" "$([ "$_rc2" = "4" ] && echo verify_failed || echo write_failed)"
  exit 3
}

cmd_reset() {
  [ $# -eq 0 ] || fail bad_args "usage: reset"
  mkdir -p "$PF_ROOT" 2>/dev/null || fail write_failed "cannot create config dir"
  lock_acquire || fail lock_busy "another operation in progress"
  trap 'lock_release' EXIT INT TERM HUP
  _removed=""
  if [ -f "$CFG" ]; then
    cp -f "$CFG" "$BAK" 2>/dev/null && chmod 600 "$BAK" 2>/dev/null || true
    rm -f "$CFG" 2>/dev/null && _removed="config.json"
  fi
  if [ -f "$PF_MIRROR" ]; then
    rm -f "$PF_MIRROR" 2>/dev/null && _removed="$_removed${_removed:+,}pf.json"
  fi
  note "reset removed=${_removed:-none}"
  printf '{"ok":true,"removed":"%s","kept":"%s"}\n' "$_removed" "$([ -f "$BAK" ] && echo config.json.bak)"
  exit 0
}

# ---------------------------------------------------------------- 入口
_cmd=${1:-}
[ $# -gt 0 ] && shift
case "$_cmd" in
  get)    cmd_get ;;
  status) cmd_status ;;
  save)   cmd_save "$@" ;;
  reset)  cmd_reset "$@" ;;
  "")     fail bad_command "missing command" ;;
  *)      fail bad_command "unknown command" ;;
esac
