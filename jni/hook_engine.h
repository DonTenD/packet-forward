#pragma once
#include <atomic>
#include <cstdint>

namespace pf {

// 目标必须满足：落在可执行映射内，且从 target 到 target+16 不越界
struct Bounds {
    uintptr_t begin;   // 可执行段起始（含）
    uintptr_t end;     // 可执行段结束（不含）
    bool valid() const { return begin && end && begin < end; }
};

enum class InstallResult : uint8_t {
    ok = 0,
    bad_args = 1,
    out_of_bounds = 2,          // 目标或 target+16 不在给定可执行范围内
    pcrel_in_prologue = 3,      // 前 4 条指令含 PC 相对指令（B/BL/B.cond/CBZ/TBZ/ADR/ADRP/LDR-literal）
    short_function = 4,         // 前 3 条指令内出现 RET/BR（函数 < 16B 或疑似数据）
    no_trampoline_range = 5,    // 无法在 ±128MB 内分配 stub/trampoline，或回跳 B 无法编码（B.imm26 不够）
    mprotect_failed = 6,        // 页权限申请/还原失败（目标未写；或读权限临时加/还失败）
    unsupported_instruction = 7,// 白名单外，或明确不支持：BLR / LDRAA / LDRAB / PAC / BTI / ERET / 未知
    installed_restore_failed = 8, // **Hook 已安装**，但目标页权限还原失败，可能残留 RW
    target_unreadable = 9,      // 无法确认目标 16 字节可读（无 /proc/self/maps、不可读且不可执行、越界）
};

// 单条指令的复制安全性判定（暴露给测试；hook_install 使用同一函数）
enum class InsnVerdict : uint8_t {
    safe = 0,        // 复制到 trampoline 后语义一致
    pcrel,           // 依赖 PC，需重定位 → 拒绝
    changes_lr,      // BLR：写 LR；在 trampoline 中返回地址语义改变 → 拒绝
    pac_literal,     // LDRAA/LDRAB：指针认证加载（寄存器/SP 基址 + 认证） → 拒绝
    pac_or_bti,      // PACIA/AUTIA/… / BTI：依赖 SP、LR 或间接分支目标 → 拒绝
    eret,            // ERET：依赖 ELR/SPSR，非普通函数序言 → 拒绝
    terminal,        // RET/BR：第 3 条允许，前 3 条视为函数过短
    unknown,         // 白名单外/保留编码 → 拒绝
};

InsnVerdict hook_classify_insn(uint32_t insn);
const char* hook_verdict_name(InsnVerdict v);

// H-02：直接 `B` 回跳的编码/解码（纯函数；hook_install 与测试使用同一实现）。
//  from = B 指令自身地址（必须 4 字节对齐），to = 目标地址（必须 4 字节对齐）。
//  encode 内部会用 decode 独立回验 to；任何对齐/范围/回绕/编码不一致一律返回 false。
bool hook_encode_b(uintptr_t from, uintptr_t to, uint32_t* out);
bool hook_decode_b(uintptr_t from, uint32_t insn, uintptr_t* out);

struct HookInfo {
    uint32_t patch_bytes = 0;    // 实际写入的代码字节数（应为 4）
    uint32_t pages_touched = 0;  // 被 mprotect 修改过的页数（应为 1）
    bool restore_ok = false;     // 目标页是否成功还原为原始权限
    int32_t tramp_delta_kb = 0;  // stub/trampoline 页相对目标的距离（KB）
    char err[96] = {0};
};
const HookInfo& hook_last_info();

// arm64 原子入口补丁：
//   目标处只写 1 条 B（4 字节，4 字节对齐 → 单次 store 原子），跳到近邻 stub；
//   stub = ldr x16,#8; br x16; <hook>；
//   trampoline = 原 4 条指令 + **单条 `B target+16`**（H-02 修复：不再用 ldr/br + x16，
//   因此回跳不读写 x16/x17，不会再破坏被复制指令写入的 x16）。
//   回跳 B 在写入/发布/打补丁之前完成编码 + 独立解码回验；失败则 no_trampoline_range。
//
// **发布顺序契约（H-01）**：
//   1) 先确认 [target, target+16) 覆盖的每一页可读（XOM 页逐页临时加 R，读完逐页还原；见 H-04）；
//   2) 写 trampoline + clear_cache + mprotect(R-X)；
//   3) 目标页取得写权限（orig_prot | W）；
//   4) **release 发布** `*orig_out = tramp + 16`，随后插入显式 Store-Store 屏障
//      （ARM64 `dmb ish`），保证取指观察到补丁时 orig 已可见；
//   5) 原子 4 字节 store 安装入口 B；
//   6) clear_cache，并按**原始权限**还原目标页。
//   任何在 (4) 之前失败的路径都不得留下非空 orig。
//   回调必须用 acquire 读取 orig。
InstallResult hook_install(void* target, void* hook, std::atomic<void*>* orig_out, const Bounds* bounds);
const char* hook_result_name(InstallResult r);
const char* hook_last_error();

}  // namespace pf
