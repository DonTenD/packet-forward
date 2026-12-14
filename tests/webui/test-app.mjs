// Phase 6B · 前端纯函数测试（Node，无需浏览器、无需设备）
// 用法: node packet-forward/tests/webui/test-app.mjs
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const app = require(path.join(here, '../../dist/webroot/app.js'));

let pass = 0, fail = 0;
const ok = (m) => { pass++; console.log(`  \x1b[32mPASS\x1b[0m ${m}`); };
const bad = (m, extra) => { fail++; console.log(`  \x1b[31mFAIL\x1b[0m ${m}${extra ? `\n       ${extra}` : ''}`); };
const eq = (m, a, b) => (JSON.stringify(a) === JSON.stringify(b) ? ok(m) : bad(m, `期望 ${JSON.stringify(b)} 实际 ${JSON.stringify(a)}`));

console.log('== 前端纯函数测试 ==');

// ---- IPv4 ----
for (const v of ['192.168.1.1', '10.0.0.1', '0.0.0.0', '255.255.255.255', '1.1.1.1'])
  eq(`合法 IPv4: ${v}`, app.isIPv4(v), true);
for (const v of ['256.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', '1.2.3.4;id', '1.2.3.4 ',
                 ' 1.2.3.4', '1.2.3.', '.1.2.3', 'abc', '', '1.2.3.-1', '1.2.3.0004'])
  eq(`非法 IPv4 被拒: ${JSON.stringify(v)}`, app.isIPv4(v), false);

// ---- 端口 ----
for (const v of ['1', '80', '4693', '65535']) eq(`合法端口: ${v}`, app.isPort(v), true);
for (const v of ['0', '65536', '-1', 'abc', '04693', '1.5', '', '99999', '80;id'])
  eq(`非法端口被拒: ${JSON.stringify(v)}`, app.isPort(v), false);

// ---- URL ----
eq('buildUrl', app.buildUrl('192.168.1.18', '4693'), 'http://192.168.1.18:4693');

// ---- 状态机 ----
const st = (d) => app.deriveState(d).key;
eq('未配置 → 未配置', st({ ok: true, configured: 0 }), '未配置');
eq('遮蔽 → Blocked', st({ ok: true, configured: 1, shadowed: 1 }), 'Blocked');
eq('后端 ok=false → Error', st({ ok: false, code: 'write_failed' }), 'Error');
eq('active+forward → Forwarding verified', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 1 }), 'Forwarding verified');
eq('protection=degraded → Protection degraded（即使 active+forward）', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 1, protection: 'degraded' }), 'Protection degraded');
eq('protection=degraded 无 forward → Protection degraded', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 0, protection: 'degraded' }), 'Protection degraded');
eq('protection=ok + active+forward → Forwarding verified', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 1, protection: 'ok' }), 'Forwarding verified');
eq('旧 .so 无 protection 字段 → 仍 Forwarding verified', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 1 }), 'Forwarding verified');
eq('active 无 forward → Active', st({ ok: true, configured: 1, mirror: 'ok', active: 1, forward: 0 }), 'Active');
eq('已镜像但未 active → Pending restart', st({ ok: true, configured: 1, mirror: 'ok', active: 0, forward: 0 }), 'Pending restart');
eq('镜像 stale → Mirrored', st({ ok: true, configured: 1, mirror: 'stale', active: 0 }), 'Mirrored');
eq('镜像缺失 → Saved', st({ ok: true, configured: 1, mirror: 'missing', active: 0 }), 'Saved');
eq('null 输入 → Error', st(null), 'Error');
// 关键防误判：只有"文件/保存成功"不允许被当作 Active
for (const d of [
  { ok: true, configured: 1, mirror: 'ok' },
  { ok: true, configured: 1, mirror: 'ok', active: 0 },
  { ok: true, configured: 1, mirror: 'stale' }
]) {
  const k = st(d);
  (k !== 'Active' && k !== 'Forwarding verified') ? ok(`不得把"仅已保存/已镜像"判为 Active（得到 ${k}）`)
                                                 : bad('不得把"仅已保存/已镜像"判为 Active', k);
}
// shadow 优先于 active（遮蔽时实际不生效）
eq('遮蔽优先于 active', st({ ok: true, configured: 1, shadowed: 1, active: 1, forward: 1 }), 'Blocked');

// ---- 输出解析 ----
eq('parseJsonLine 取最后一行 JSON',
   app.parseJsonLine('noise\n{"a":1}\n{"ok":true}\n'), { ok: true });
eq('parseJsonLine 忽略非 JSON 行', app.parseJsonLine('log line\n'), null);
eq('parseJsonLine 容忍前导噪声', app.parseJsonLine('sh: warning\n{"ok":true,"x":"}"}'), { ok: true, x: '}' });

// ---- 参数包裹（防注入的最后一道） ----
eq('shArg 普通值', app.shArg('192.168.1.1'), "'192.168.1.1'");
eq('shArg 单引号转义', app.shArg("a'b"), "'a'\\''b'");
eq('shArg 拒绝型输入也不会闭合引号', app.shArg('x;id'), "'x;id'");

// ---- 常量 ----
eq('backend 路径固定', app.BACKEND, '/data/adb/modules/pf_ura_forward/backend.sh');
eq('module id 固定', app.MODULE_ID, 'pf_ura_forward');

// ---- F1：平台身份 与 Bridge 必须分开（bridge 推不出平台）----
const mk = (ksu, apatch) => ({ ksu, apatch });
const K = { exec: () => {} };
const A = { ksu: { exec: () => {} } };

// Bridge 只描述事实
eq("bridge: ksu → KSU-compatible (ksu)", app.bridgeLabel(mk(K, undefined)), "KSU-compatible (ksu)");
eq("bridge: apatch.ksu → (apatch.ksu)", app.bridgeLabel(mk(undefined, A)), "KSU-compatible (apatch.ksu)");
eq("bridge: 无 → none", app.bridgeLabel(mk(undefined, undefined)), "none");

// 关键回归：APatch 用 ksu bridge 时，Bridge 显示 ksu，但**平台身份不能由它推断**
eq("APatch 环境 bridge 就是 ksu", app.bridgeLabel(mk(K, undefined)), "KSU-compatible (ksu)");
eq("manager: 后端判 apatch → APatch（即使 bridge 是 ksu）", app.managerLabel("apatch"), "APatch");
eq("manager: kernelsu → KernelSU", app.managerLabel("kernelsu"), "KernelSU");
eq("manager: magisk → Magisk", app.managerLabel("magisk"), "Magisk");
eq("manager: unknown → Unknown", app.managerLabel("unknown"), "Unknown");
eq("manager: 多标记冲突(后端给 unknown) → Unknown", app.managerLabel("unknown"), "Unknown");
eq("manager: 缺失/非法 → Unknown", app.managerLabel(undefined), "Unknown");
eq("manager: 非法字符串 → Unknown", app.managerLabel("somehost"), "Unknown");
// 旧 API 已移除，确保不会再被 bridge 误导
eq("platformName 已移除（避免由 bridge 推断平台）", typeof app.platformName, "undefined");
eq("detectBridge 不再返回 platform 字段", app.detectBridge(mk(K, undefined)).platform, undefined);

// ---- U5：canonical 损坏必须是 Error，未配置才是“未配置”----
eq("canonical=corrupt → Error", app.deriveState({ ok: false, code: "canonical_corrupt", canonical: "corrupt", configured: 0 }).key, "Error");
eq("canonical=missing → 未配置", app.deriveState({ ok: true, canonical: "missing", configured: 0 }).key, "未配置");
eq("corrupt 优先于 shadowed 之前的 ok:false 判定", app.deriveState({ ok: false, code: "canonical_corrupt", canonical: "corrupt" }).key, "Error");
// 损坏时不得因镜像存在而显示正常
eq("corrupt + mirror 有值 → 仍 Error", app.deriveState({ ok: false, code: "canonical_corrupt", canonical: "corrupt", mirror: "ok" }).key, "Error");

// ---- F2：forward 判定后的展示（forward_src 仅用于说明）----
eq("active+forward(post) → Forwarding verified", app.deriveState({ ok: true, configured: 1, mirror: "ok", active: 1, forward: 1, forward_src: "post" }).key, "Forwarding verified");
eq("active+forward(stats 兼容) → 仍 Forwarding verified", app.deriveState({ ok: true, configured: 1, mirror: "ok", active: 1, forward: 1, forward_src: "stats" }).key, "Forwarding verified");

console.log(`\n结果：\x1b[32m${pass} PASS\x1b[0m / \x1b[31m${fail} FAIL\x1b[0m`);
process.exit(fail === 0 ? 0 : 1);
