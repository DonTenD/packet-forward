/* pf_ura_forward WebUI
 * 纯静态、无外部依赖；所有写操作都交给模块内的 backend.sh（固定子命令）。
 * 桥接契约（与 npm kernelsu 包一致，已核实）：
 *     ksu.exec(command, JSON.stringify(options), callbackName)
 *     window[callbackName] = (errno, stdout, stderr) => {…}
 * 兼容 APatch：window.apatch.ksu（若存在同名 exec）。
 */
'use strict';

var BACKEND = '/data/adb/modules/pf_ura_forward/backend.sh';
var MODULE_ID = 'pf_ura_forward';

/* ------------------------------------------------------------------ 纯函数（可单测） */
function isIPv4(s) {
  if (typeof s !== 'string') return false;
  if (s.length < 7 || s.length > 15) return false;
  var parts = s.split('.');
  if (parts.length !== 4) return false;
  for (var i = 0; i < 4; i++) {
    var p = parts[i];
    if (!/^\d{1,3}$/.test(p)) return false;
    if (p.length > 1 && p[0] === '0') return false;   // 拒绝 01 这类写法
    if (Number(p) > 255) return false;
  }
  return true;
}

function isPort(s) {
  if (typeof s !== 'string') return false;
  if (!/^\d{1,5}$/.test(s)) return false;
  if (s.length > 1 && s[0] === '0') return false;
  var n = Number(s);
  return n >= 1 && n <= 65535;
}

function buildUrl(ip, port) {
  return 'http://' + ip + ':' + port;
}

/* 由 backend.sh 的 get/status 输出推导展示状态。
 * 注意：Active / Forwarding 一律来自后端对 pf.log 的关联判定，
 * 前端绝不用"文件存在/保存成功"推断。 */
function deriveState(d) {
  if (!d || typeof d !== 'object') return { key: 'Error', cls: 'bad', detail: '后端无有效输出' };
  if (d.ok === false) {
    return { key: 'Error', cls: 'bad', detail: (d.code || 'error') + (d.message ? '：' + d.message : '') };
  }
  if (d.shadowed) {
    return {
      key: 'Blocked',
      cls: 'bad',
      detail: '检测到更高优先级配置' + (d.shadow_url ? '（' + d.shadow_url + '）' : '') + '，本模块配置不会生效'
    };
  }
  if (d.canonical === 'corrupt') {
    return {
      key: 'Error',
      cls: 'bad',
      detail: '权威配置已损坏（config.json 无法解析）。不会使用旧镜像冒充正常配置；请在页面重新保存，或用 service.sh 从 .bak 恢复（见 sync.log）。'
    };
  }
  if (!d.configured) {
    return { key: '未配置', cls: 'warn', detail: '当前没有有效配置，模块将保持 idle（不装 Hook、不发数据）' };
  }
  if (d.protection === 'degraded') {
    return {
      key: 'Protection degraded',
      cls: 'bad',
      detail: 'Hook 已安装，但目标页权限未能恢复；已停止转发（重启游戏后重试）'
    };
  }
  if (d.active === 1 || d.active === '1') {
    if (d.forward === 1 || d.forward === '1') {
      return { key: 'Forwarding verified', cls: 'ok', detail: '本次配置已在游戏内生效，并有成功投递统计' };
    }
    return { key: 'Active', cls: 'ok', detail: '游戏已读取当前配置（来自 pf.log 的启动记录）' };
  }
  if (d.mirror === 'ok') {
    return { key: 'Pending restart', cls: 'warn', detail: '已保存并同步，重启游戏后生效' };
  }
  if (d.mirror === 'stale') {
    return { key: 'Mirrored', cls: 'warn', detail: '镜像与 canonical 不一致（可能被外部修改），建议重新保存' };
  }
  return { key: 'Saved', cls: 'warn', detail: '配置已保存，但游戏可读镜像尚未确认' };
}

/* ------------------------------------------------------------------ 桥接 */
var bridgeState = { name: 'none', exec: null };

function detectBridge(w) {
  w = w || (typeof window !== 'undefined' ? window : {});
  /* 这里只关心“哪个 exec 可用”，**不推断平台**（F1）。
     APatch(11307) 实测只注入 window.ksu；因此“有 ksu”不等于“是 KernelSU”。 */
  var ksuExec = (w.ksu && typeof w.ksu.exec === 'function') ? w.ksu.exec.bind(w.ksu) : null;
  var apExec = (w.apatch && w.apatch.ksu && typeof w.apatch.ksu.exec === 'function')
    ? w.apatch.ksu.exec.bind(w.apatch.ksu) : null;
  if (ksuExec) {
    bridgeState = { name: 'ksu', exec: ksuExec };
  } else if (apExec) {
    bridgeState = { name: 'apatch.ksu', exec: apExec };
  } else {
    bridgeState = { name: 'none', exec: null };
  }
  return bridgeState;
}

/* 管理平台身份：只能来自后端（文件系统标记判定），不得由 bridge 推断。
   F1：APatch 也提供 window.ksu，所以“有 ksu” ≠ “是 KernelSU”。 */
var MGR_LABEL = {
  apatch: 'APatch',
  kernelsu: 'KernelSU',
  magisk: 'Magisk',
  unknown: 'Unknown'
};

function managerLabel(mgr) {
  return MGR_LABEL[mgr] || MGR_LABEL.unknown;
}

/* 仅描述 bridge 事实，不得当成平台身份 */
function bridgeLabel(w) {
  w = w || (typeof window !== 'undefined' ? window : {});
  if (w.ksu && typeof w.ksu.exec === 'function') return 'KSU-compatible (ksu)';
  if (w.apatch && w.apatch.ksu && typeof w.apatch.ksu.exec === 'function') return 'KSU-compatible (apatch.ksu)';
  return 'none';
}

var cbSeq = 0;
function execCmd(cmd, opts) {
  return new Promise(function (resolve, reject) {
    if (!bridgeState.exec) { reject(new Error('bridge_unavailable')); return; }
    var name = '__pf_cb_' + Date.now() + '_' + (cbSeq++);
    var done = false;
    var w = (typeof window !== 'undefined') ? window : {};
    w[name] = function (errno, stdout, stderr) {
      if (done) return;
      done = true;
      delete w[name];
      resolve({ errno: Number(errno), stdout: String(stdout || ''), stderr: String(stderr || '') });
    };
    try {
      bridgeState.exec(cmd, JSON.stringify(opts || {}), name);
    } catch (e) {
      done = true;
      delete w[name];
      reject(e);
    }
  });
}

function shArg(s) {
  /* 参数在调用前已被严格校验（仅 [0-9.] / [0-9]）；这里再加一层单引号包裹 */
  return "'" + String(s).replace(/'/g, "'\\''") + "'";
}

/* ------------------------------------------------------------------ 后端调用 */
function parseJsonLine(text) {
  var lines = String(text || '').trim().split('\n');
  for (var i = lines.length - 1; i >= 0; i--) {
    var l = lines[i].trim();
    if (l.charAt(0) === '{') {
      try { return JSON.parse(l); } catch (e) { /* 继续找 */ }
    }
  }
  return null;
}

async function callBackend(sub, args) {
  var cmd = 'sh ' + shArg(BACKEND) + ' ' + sub;
  if (args && args.length) {
    for (var i = 0; i < args.length; i++) cmd += ' ' + shArg(args[i]);
  }
  var r = await execCmd(cmd, { cwd: '/' });
  var data = parseJsonLine(r.stdout);
  if (!data) {
    var msg = (r.stderr || '').trim().split('\n').pop() || ('exit=' + r.errno + ' 无 JSON 输出');
    throw new Error(msg);
  }
  return data;
}

/* ------------------------------------------------------------------ 页面 */
var el = {};
function $(id) { return (typeof document !== 'undefined') ? document.getElementById(id) : null; }

function setState(s) {
  if (!el.state) return;
  el.state.textContent = s.key;
  el.state.className = 'badge ' + (s.cls || '');
  if (el.stateDetail) el.stateDetail.textContent = s.detail || '';
}

function showError(msg) {
  if (!el.errorCard) return;
  if (msg) { el.errorCard.classList.remove('hidden'); el.errorText.textContent = String(msg); }
  else { el.errorCard.classList.add('hidden'); el.errorText.textContent = ''; }
}

function showBlocked(d) {
  if (!el.blockedCard) return;
  if (d && d.shadowed) {
    el.blockedCard.classList.remove('hidden');
    el.blockedUrl.textContent = d.shadow_url ? ('当前遮蔽文件中的地址：' + d.shadow_url) : '';
  } else {
    el.blockedCard.classList.add('hidden');
  }
}

function updatePreview() {
  if (!el.ip || !el.preview) return;
  var ip = el.ip.value.trim(), port = el.port.value.trim();
  el.preview.textContent = (isIPv4(ip) && isPort(port)) ? buildUrl(ip, port) : '—';
  el.ip.classList.toggle('invalid', ip !== '' && !isIPv4(ip));
  el.port.classList.toggle('invalid', port !== '' && !isPort(port));
}

function applyData(d) {
  // 平台身份只认后端（文件系统标记）；bridge 单独显示，二者不混用（F1）
  if (el.platform) el.platform.textContent = managerLabel(d && d.manager);
  showError(null);
  showBlocked(d);
  setState(deriveState(d));
  if (d && d.configured) {
    if (el.ip) el.ip.value = d.host || '';
    if (el.port) el.port.value = String(d.port || '');
  }
  updatePreview();
}

async function refresh() {
  try {
    var d = await callBackend('get');
    applyData(d);
    if (el.backend) el.backend.textContent = '可用';
    return d;
  } catch (e) {
    if (el.backend) el.backend.textContent = '不可用';
    setState({ key: 'Error', cls: 'bad', detail: String(e.message || e) });
    showError('后端调用失败：' + (e.message || e));
    return null;
  }
}

async function onSave() {
  var ip = (el.ip.value || '').trim();
  var port = (el.port.value || '').trim();
  if (!isIPv4(ip)) { showError('IPv4 地址无效（示例 192.168.1.10，不接受前导零）'); return; }
  if (!isPort(port)) { showError('端口无效（1–65535）'); return; }
  showError(null);
  el.save.disabled = true;
  try {
    var d = await callBackend('save', [ip, port]);
    if (el.out) el.out.textContent = 'canonical=' + (d.canonical_verified ? 'ok' : 'fail') +
      ' mirror=' + (d.mirror_verified ? 'ok' : 'fail') + ' url=' + (d.url || '');
    if (d.ok === false) showError('保存未完全成功：' + (d.code || 'unknown'));
    await refresh();
  } catch (e) {
    showError('保存失败：' + (e.message || e));
    setState({ key: 'Error', cls: 'bad', detail: String(e.message || e) });
  } finally {
    el.save.disabled = false;
  }
}

async function onReset() {
  if (typeof window !== 'undefined' && window.confirm &&
      !window.confirm('恢复默认会删除本模块的配置（保留一份 .bak）与游戏可读镜像。继续？')) return;
  showError(null);
  try {
    var d = await callBackend('reset');
    if (el.out) el.out.textContent = 'removed=' + (d.removed || 'none');
    await refresh();
  } catch (e) {
    showError('恢复默认失败：' + (e.message || e));
  }
}

function init() {
  el = {
    platform: $('platform'), bridge: $('bridge'), backend: $('backend'),
    state: $('state'), stateDetail: $('state-detail'),
    blockedCard: $('blocked-card'), blockedUrl: $('blocked-url'),
    errorCard: $('error-card'), errorText: $('error-text'),
    ip: $('ip'), port: $('port'), preview: $('preview'), out: $('out'),
    save: $('save'), reset: $('reset'), refresh: $('refresh')
  };

  var b = detectBridge();
  // 平台身份先显示“待判定”，等后端（文件系统标记）回填；bridge 独立字段
  if (el.platform) el.platform.textContent = '待判定…';
  if (el.bridge) el.bridge.textContent = bridgeLabel();

  if (el.ip) el.ip.addEventListener('input', updatePreview);
  if (el.port) el.port.addEventListener('input', updatePreview);
  if (el.save) el.save.addEventListener('click', onSave);
  if (el.reset) el.reset.addEventListener('click', onReset);
  if (el.refresh) el.refresh.addEventListener('click', refresh);

  updatePreview();
  if (b.exec) refresh();
  else setState({ key: 'Blocked', cls: 'bad', detail: 'JavaScript 桥接不可用：无法读写配置' });
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
}

/* 供 Node 单测使用 */
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    isIPv4: isIPv4, isPort: isPort, buildUrl: buildUrl, deriveState: deriveState,
    parseJsonLine: parseJsonLine, shArg: shArg, BACKEND: BACKEND, MODULE_ID: MODULE_ID,
    detectBridge: detectBridge, managerLabel: managerLabel, bridgeLabel: bridgeLabel,
    MGR_LABEL: MGR_LABEL
  };
}
