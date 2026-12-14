// A2 运行时映射诊断（P1.9.2.8 设计的最小实现）。
//
// 启用方式：编译期 `-DPF_DIAG_BASE_SELECT=1`（默认 **0 = 关闭**）。
//   * 关闭时：本头文件只提供 inline 空实现，base_diag.cpp 为空 TU，调用点被优化掉；
//     所有既有判定/返回值与未引入本模块时**逐位一致**（有 host 双构建回归测试）。
//   * 打开时：只在**既有**读取路径上附带记录 —— 不新增 maps 扫描、不新增内存解引用、
//     不改变任何判定（fail-closed 的返回值仍由原有 gate 决定）。
//
// 硬约束（P1.9.2.8 §2.1）：
//   1. 不修改 maps_next() 的 sscanf 格式 / `n` 语义；
//   2. 不修改候选筛选谓词、ELF 校验门控、Hook 行为、fail-closed；
//   3. 不新增 sleep / 重试 / 运行时配置项；
//   4. 不记录业务 payload，不记录 base 起点以外的内存。
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>

#ifndef PF_DIAG_BASE_SELECT
#define PF_DIAG_BASE_SELECT 0
#endif

namespace pf {
namespace diag {

// 七项映射身份（P1.9.2.8 §4.1）。仅当 valid=true 时各字段有意义。
//   注意：/proc/<pid>/maps 里 dev 是十六进制 `xx:xx`，inode 是**十进制**。
struct MapIdent {
    uintptr_t begin;
    uintptr_t end;
    uintptr_t offset;
    char perms[5];
    unsigned dev_major;
    unsigned dev_minor;
    unsigned long long inode;   // maps 里的十进制值
    char path[160];
    bool valid;
};

// 谓词拒绝点（只用于计数/明细，不参与判定）。
enum class RejectStage : uint8_t { offset, path, perms, size };

// `build_view()` 的失败原因（P1.9.2.8 §4.3：把合并的 bad_header 拆开）。
// gating_* 与今天的判定一一对应；non-gating 只记录、不参与判定。
enum class ViewCode : uint8_t {
    ok = 0,
    base_null,              // gating: build_view 入口
    maps_unreadable,        // gating: fopen("/proc/self/maps") 失败
    range_unreadable,       // gating: 64B 不在同一可读映射内
    magic_mismatch,         // gating: EI_MAG0 != 0x7f（今天只查这 1 字节）
    class_mismatch,         // gating: EI_CLASS != ELFCLASS64
    phentsize_mismatch,     // gating: e_phentsize != sizeof(Elf64_Phdr)
    phnum_out_of_range,     // gating: e_phnum <= 0 或 > kMaxPhnum
    phoff_overflow,         // gating: e_phoff/phsize 越界或回绕
    phdr_unreadable,        // gating: phdr 表不在同一可读映射内
    endian_mismatch,        // non-gating: EI_DATA
    machine_mismatch,       // non-gating: e_machine
    version_mismatch,       // non-gating: EI_VERSION / e_version
    ident_tail_mismatch,    // non-gating: EI_MAG1..3 != "ELF"
    unknown,                // 诊断自身无法判定（绝不用于改变判定）
};

// 主机测试用的身份注入钩子类型（两个构建下都存在，避免关闭态无法引用）。
typedef bool (*RangeIdentHook)(uintptr_t addr, size_t len, MapIdent* out);

// 诊断行持久化回调（P1.9.2.12）：把每一条 `A2 …` 行原样交给模块的 pf.log 写入器。
//   * 存在原因：logd 的 main ring 仅 256 KiB，且按 UID 淘汰 —— 游戏自身的高频日志
//     会把启动阶段的 `A2 …` 行整段淘汰（P1.9.2.11 已实测 0 条幸存）。
//   * 只做镜像写入，**不参与任何判定**，不新增 reads/maps 扫描。
//   * line 不带换行符；len = strlen(line)。
typedef void (*LineSink)(const char* line, size_t len);

#if PF_DIAG_BASE_SELECT

const char* view_code_name(ViewCode c);
bool view_code_is_gating(ViewCode c);   // 与今天的 bad_header 判定一一对应
bool view_code_passes(ViewCode c);      // true = 今天会继续往下走

// ---- 纯函数（host 可测） -------------------------------------------------
MapIdent make_ident(uintptr_t begin, uintptr_t end, uintptr_t offset, const char* perms,
                    unsigned dev_major, unsigned dev_minor, unsigned long long inode,
                    const char* path);
bool ident_equal(const MapIdent& a, const MapIdent& b);
// 把身份渲染成一行：`b=.. e=.. p=.. off=.. dev=.. ino=.. path=".."`（路径转义）。
void format_ident(const MapIdent& id, char* out, size_t cap);
// 从一行原始 maps 文本里补出 dev/inode（dev 十六进制、inode 十进制）；
// 若文本与 begin 不符，置 *stale=true（仍返回解析结果）。
void fill_from_line(MapIdent* id, const char* raw_line, bool* stale);
// 从已打开的 FILE* 回读 off 字节起的一行（仅诊断用；失败返回 false 且不改写 out）。
bool read_line_at(FILE* f, unsigned long long off, char* out, size_t cap);

// ---- 主机测试注入点（生产构建不会用到） --------------------------------
// PF_TEST_RANGE_PROVIDER 构建下，测试用它在"匹配到的区间"上提供身份；
// 生产构建从不设置该指针（保持 nullptr）。
RangeIdentHook& range_ident_hook();
// 仅主机测试：模拟 fopen("/proc/self/maps") 失败（生产构建从不调用，默认 true）。
bool& test_maps_readable();
// 仅主机测试：把诊断状态清零（含重试/预算计数），便于逐用例隔离。
void test_reset_state();
// 诊断行镜像写盘器（nullptr = 不镜像）。由 main_zygisk.cpp 在 capture_thread 里安装。
void set_line_sink(LineSink sink);
LineSink line_sink();

// ---- 选择阶段（只由 capture_thread 调用） -------------------------------
void reset_selection();                       // open_il2cpp() 入口
void note_phdr_entry(const char* dlpi_name);  // phdr_cb 每条 entry
void note_phdr_registered(const char* name);  // phdr_cb 命中 libil2cpp.so 时
void note_reject(RejectStage stage, unsigned long ordinal);
void note_final_candidate(unsigned long ordinal, const MapIdent& id, const char* raw_line,
                          bool raw_stale, const unsigned char magic4[4], bool accepted);
void note_selected_from_phdr(const char* path, uintptr_t addr);
uintptr_t selected_base();
bool has_selection();
void seal_selection();

// ---- 使用阶段（只由 capture_thread 调用；build_view 内部） ---------------
void begin_lookup(const char* symbol);                    // elf_lookup_symbol 入口
void note_view(uintptr_t base, ViewCode code, const MapIdent* matched_or_null);

#else   // ---------------- 关闭态：全部空实现 ----------------

inline const char* view_code_name(ViewCode) { return "diag-off"; }
inline bool view_code_is_gating(ViewCode) { return false; }
inline bool view_code_passes(ViewCode) { return true; }
inline MapIdent make_ident(uintptr_t, uintptr_t, uintptr_t, const char*, unsigned, unsigned,
                           unsigned long long, const char*) {
    return MapIdent{0, 0, 0, {0}, 0, 0, 0, {0}, false};
}
inline bool ident_equal(const MapIdent&, const MapIdent&) { return false; }
inline void format_ident(const MapIdent&, char*, size_t) {}
inline void fill_from_line(MapIdent*, const char*, bool*) {}
inline bool read_line_at(FILE*, unsigned long long, char*, size_t) { return false; }
inline RangeIdentHook& range_ident_hook() { static RangeIdentHook h = nullptr; return h; }
inline bool& test_maps_readable() { static bool v = true; return v; }
inline void test_reset_state() {}
inline void set_line_sink(LineSink) {}
inline LineSink line_sink() { return nullptr; }
inline void reset_selection() {}
inline void note_phdr_entry(const char*) {}
inline void note_phdr_registered(const char*) {}
inline void note_reject(RejectStage, unsigned long) {}
inline void note_final_candidate(unsigned long, const MapIdent&, const char*, bool, const unsigned char[4], bool) {}
inline void note_selected_from_phdr(const char*, uintptr_t) {}
inline uintptr_t selected_base() { return 0; }
inline bool has_selection() { return false; }
inline void seal_selection() {}
inline void begin_lookup(const char*) {}
inline void note_view(uintptr_t, ViewCode, const MapIdent*) {}

#endif  // PF_DIAG_BASE_SELECT

}  // namespace diag
}  // namespace pf
