// H-02 审计辅助：从 dump.cs 提取方法 RVA，统计"可复制序言"中 x16/x17 的写-后-读暴露面。
// 用法： node h02_exposure_scan.mjs <dump.cs> <libil2cpp.so>
// 说明：读侧检测为近似（Rn/Rm/Rt2 字段 == 16），用于量级评估，不替代逐函数反汇编。
import fs from 'node:fs';

const dumpPath = process.argv[2];
const soPath = process.argv[3];
const src = fs.readFileSync(dumpPath, 'utf8');
const so = fs.readFileSync(soPath);
const FIRST_LOAD_END = 0x72814b4;

const rvas = [];
const re = /\/\/ RVA: 0x([0-9a-fA-F]+)/g;
let m;
while ((m = re.exec(src))) rvas.push(parseInt(m[1], 16));
const uniq = [...new Set(rvas)];

const u32 = (o) => so.readUInt32LE(o);

// --- 与 jni/hook_engine.cpp 同步的分类器 ---
const isBranchImm = (i) => (i & 0x7C000000) === 0x14000000 || (i & 0xFC000000) === 0x94000000 ||
  (i & 0xFF000010) === 0x54000000;
const isCondBr = (i) => (i & 0x7E000000) === 0x34000000 || (i & 0x7E000000) === 0x36000000;
const isAddrPcrel = (i) => (i & 0x9F000000) === 0x10000000 || (i & 0x9F000000) === 0x90000000;
const isLoadLiteral = (i) => (i & 0x3B000000) === 0x18000000;
const isBlr = (i) => (i & 0xFFFFFC1F) === 0xD63F0000;
const isRet = (i) => (i & 0xFFFFFC1F) === 0xD65F0000;
const isBr = (i) => (i & 0xFFFFFC1F) === 0xD61F0000;
const isEret = (i) => (i & 0xFFFFFC1F) === 0xD69F0000;
const isLdraa = (i) => (i & 0xFFA00000) === 0xF8200000;
const isLdrab = (i) => (i & 0xFFA00000) === 0xF8A00000;
const isPacOrBti = (i) => {
  if ((i & 0xFFFFFF1F) === 0xD503241F) return true;
  return [0xD503211F, 0xD503215F, 0xD503219F, 0xD50321DF, 0xD503231F, 0xD503235F, 0xD503239F,
    0xD50323DF, 0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF].includes(i);
};
const isPairGroup = (i) => (i & 0x3A000000) === 0x28000000;
const isSingleGroup = (i) => {
  const s = i & 0x3B000000;
  return s === 0x38000000 || s === 0x39000000 || s === 0x3A000000;
};
const isAllowlisted = (i) => {
  const m23 = i & 0xFF800000;
  if ([0x91000000, 0x91800000, 0xD1000000, 0xD1800000, 0x11000000, 0x11800000, 0x51000000, 0x51800000].includes(m23)) return true;
  if ([0x52800000, 0xD2800000, 0x12800000, 0x92800000, 0x72800000, 0xF2800000].includes(m23)) return true;
  const m28 = i & 0x1F000000;
  if (m28 === 0x0A000000 || m28 === 0x8A000000) return true;
  if (isPairGroup(i)) return true;
  if (isSingleGroup(i)) {
    if ((i & 0xFFC00000) === 0xF9800000) return false;
    return true;
  }
  if (i === 0xD503201F) return true;
  return false;
};
const classify = (i) => {
  if (i === 0 || i === 0xFFFFFFFF) return 'unknown';
  if (isBranchImm(i) || isCondBr(i) || isAddrPcrel(i) || isLoadLiteral(i)) return 'pcrel';
  if (isBlr(i)) return 'changes_lr';
  if (isLdraa(i) || isLdrab(i)) return 'pac_literal';
  if (isPacOrBti(i)) return 'pac_or_bti';
  if (isEret(i)) return 'eret';
  if (isRet(i) || isBr(i)) return 'terminal';
  if (!isAllowlisted(i)) return 'unknown';
  return 'safe';
};

// 目的寄存器（近似）：只用于判断"前 4 条是否写 x16/x17"
function dests(i) {
  const out = [];
  if ((i >> 26) & 1) return out;   // V=1：SIMD/FP 寄存器，不是 GPR x16/x17
  const d = i & 31;
  const m23 = i & 0xFF800000;
  const m28 = i & 0x1F000000;
  if ([0x91000000, 0x91800000, 0xD1000000, 0xD1800000, 0x11000000, 0x11800000, 0x51000000, 0x51800000].includes(m23) ||
      [0x52800000, 0xD2800000, 0x12800000, 0x92800000, 0x72800000, 0xF2800000].includes(m23) ||
      m28 === 0x0A000000 || m28 === 0x8A000000) {
    out.push(d);
  } else if (isPairGroup(i)) {
    if (((i >> 22) & 1) === 1) { out.push(i & 31, (i >> 10) & 31); }   // LDP 类
  } else if (isSingleGroup(i)) {
    const opc = (i >> 22) & 3;
    if (opc === 1 || opc === 2) out.push(i & 31);                       // LDR 类
  }
  return out.filter((r) => r !== 31);
}

// 读侧近似：Rn / Rm / 成对第 2 数据寄存器
function readsReg(i, r) {
  if ((i >> 26) & 1) return false;  // V=1：SIMD/FP
  if (((i >> 5) & 31) === r) return true;
  if (((i >> 16) & 31) === r) return true;
  if (isPairGroup(i) && ((i >> 10) & 31) === r) return true;
  return false;
}

let total = 0, inText = 0, copyable = 0;
let w16 = 0, w16read = 0, w17 = 0, w17read = 0;
const examples16 = [];
for (const rva of uniq) {
  total++;
  if (rva + 16 > FIRST_LOAD_END) continue;
  const insns = [0, 1, 2, 3].map((k) => u32(rva + k * 4));
  if (insns.every((i) => i === 0)) continue;
  inText++;
  let ok = true;
  for (let k = 0; k < 4; ++k) {
    const v = classify(insns[k]);
    if (v === 'safe') continue;
    if (v === 'terminal' && k === 3) continue;
    ok = false; break;
  }
  if (!ok) continue;
  copyable++;
  const writes16 = insns.some((i) => dests(i).includes(16));
  const writes17 = insns.some((i) => dests(i).includes(17));
  if (writes16) {
    w16++;
    let hit = -1;
    for (let k = 4; k < 20; ++k) {
      const a = rva + k * 4;
      if (a + 4 > FIRST_LOAD_END) break;
      if (readsReg(u32(a), 16)) { hit = k; break; }
    }
    if (hit >= 0) {
      w16read++;
      if (examples16.length < 6) examples16.push({ rva, insns, hit });
    }
  }
  if (writes17) {
    w17++;
    let hit = false;
    for (let k = 4; k < 20; ++k) {
      const a = rva + k * 4;
      if (a + 4 > FIRST_LOAD_END) break;
      if (readsReg(u32(a), 16 + 1)) { hit = true; break; }
    }
    if (hit) w17read++;
  }
}
const p = (a, b) => (b ? (100 * a / b).toFixed(2) : '0.00') + '%';
console.log(`dump.cs RVA 总数(去重)      : ${total}`);
console.log(`libil2cpp 首 LOAD 内可读      : ${inText}`);
console.log(`前 4 条全部可复制(白名单)      : ${copyable}  (${p(copyable, inText)} of readable)`);
console.log(`  其中前 4 条写 x16           : ${w16}  (${p(w16, copyable)} of copyable)`);
console.log(`  且 index>=4 读 x16(近 16 条) : ${w16read}  (${p(w16read, copyable)} of copyable)`);
console.log(`  其中前 4 条写 x17           : ${w17}`);
console.log(`  且 index>=4 读 x17(近 16 条) : ${w17read}`);
for (const e of examples16) {
  console.log(`  e.g. RVA=0x${e.rva.toString(16)} insns=${e.insns.map((x) => '0x' + x.toString(16).padStart(8, '0')).join(' ')} first_x16_read@+${e.hit * 4}`);
}
