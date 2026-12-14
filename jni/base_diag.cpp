// A2 运行时映射诊断 —— 实现（详见 base_diag.h 与 P1.9.2.8 设计报告）。
//
// 关闭态（PF_DIAG_BASE_SELECT=0）：本文件内容全部被 `#if` 剔除，成为空 TU。
// 打开态：只在既有读取路径上附带记录。下列代码**不参与任何判定**：
//   * 只读取已经取到的值（maps 行的 4 字节 magic、已通过范围检查的 ELF header）；
//   * 不新增 maps 扫描（使用时刻的身份来自 build_view() 既有那次扫描）；
//   * 不新增内存解引用（原始行来自 fgets 缓冲区的回读）。
#include "base_diag.h"

#if PF_DIAG_BASE_SELECT

#include "log.h"

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace pf {
namespace diag {
namespace {

// 日志预算：把一次进程生命周期的诊断输出钉死在上界内（P1.9.2.8 §8.1）。
constexpr unsigned kMaxCandidateDetail = 8;   // 候选明细行
constexpr unsigned kMaxViews = 16;            // 视图记录条数（每条 2 行）
constexpr unsigned kMaxAttemptsLogged = 3;    // open_il2cpp 重试时只详记前 3 轮

struct State {
    bool has_sel = false;
    bool sealed = false;
    MapIdent sel{};
    const char* source = "none";   // "maps" / "phdr"
    unsigned long long t0 = 0;     // steady_clock ms（选择时刻）
    unsigned attempts = 0;
    unsigned long ordinal = 0;     // 最近一次 maps_next 行号（1-based）
    unsigned long cand = 0;        // 通过 offset0+path 的候选数
    unsigned long rej_off = 0, rej_path = 0, rej_perms = 0, rej_size = 0;
    unsigned detail = 0;
    unsigned views = 0;
    unsigned phdr_entries = 0, phdr_il2cpp_hits = 0, phdr_registered = 0;
    bool sel_logged = false;        // P1.9.2.14：最终选择只记录一次（不受 attempts 预算影响）
    const char* symbol = "";
};

// 诊断行镜像写盘器（P1.9.2.12）。默认 nullptr = 只走 logcat。
LineSink g_sink = nullptr;
unsigned long g_mirrored = 0;   // 已镜像行数（host 测试用）

State g;

unsigned long long steady_ms() {
    using namespace std::chrono;
    return static_cast<unsigned long long>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

// 追加转义文本（保证日志单行、不可注入）。
void append_escaped(char* out, size_t cap, const char* s) {
    size_t o = strlen(out);
    for (size_t i = 0; s && s[i] && o + 6 < cap; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = static_cast<char>(c); }
        else if (c < 0x20 || c == 0x7f) {
            const int w = snprintf(out + o, cap - o, "\\x%02x", c);
            if (w > 0) o += static_cast<size_t>(w);
        } else {
            out[o++] = static_cast<char>(c);
        }
    }
    out[o < cap ? o : cap - 1] = 0;
}

__attribute__((format(printf, 1, 2))) void log_line(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    LOGW("%s", buf);
    // P1.9.2.12：同一条内容再交一份给模块的 pf.log 写入器。
    //   只用 buf 的字节，不解析、不追加字段，因此**诊断内容与判定完全不变**。
    if (g_sink) {
        g_sink(buf, strlen(buf));
        ++g_mirrored;
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// 状态查询
// ---------------------------------------------------------------------------
uintptr_t selected_base() { return g.has_sel ? g.sel.begin : 0; }
bool has_selection() { return g.has_sel; }
void seal_selection() { g.sealed = true; }
RangeIdentHook& range_ident_hook() {
    static RangeIdentHook h = nullptr;
    return h;
}
bool& test_maps_readable() {
    static bool v = true;
    return v;
}
void test_reset_state() { g = State{}; }
void set_line_sink(LineSink sink) {
    g_sink = sink;
    g_mirrored = 0;
}
LineSink line_sink() { return g_sink; }

// ---------------------------------------------------------------------------
// 纯函数（host 可测）
// ---------------------------------------------------------------------------
MapIdent make_ident(uintptr_t begin, uintptr_t end, uintptr_t offset, const char* perms,
                    unsigned dev_major, unsigned dev_minor, unsigned long long inode,
                    const char* path) {
    MapIdent id{};
    id.begin = begin;
    id.end = end;
    id.offset = offset;
    if (perms) {
        size_t n = strlen(perms);
        if (n > 4) n = 4;
        memcpy(id.perms, perms, n);
    }
    id.dev_major = dev_major;
    id.dev_minor = dev_minor;
    id.inode = inode;
    if (path) {
        strncpy(id.path, path, sizeof id.path - 1);
        id.path[sizeof id.path - 1] = 0;
    }
    id.valid = true;
    return id;
}

bool ident_equal(const MapIdent& a, const MapIdent& b) {
    if (!a.valid || !b.valid) return false;
    return a.begin == b.begin && a.end == b.end && a.offset == b.offset &&
           memcmp(a.perms, b.perms, 5) == 0 && a.dev_major == b.dev_major &&
           a.dev_minor == b.dev_minor && a.inode == b.inode && strcmp(a.path, b.path) == 0;
}

void format_ident(const MapIdent& id, char* out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!id.valid) {
        snprintf(out, cap, "<unknown>");
        return;
    }
    char head[256];
    snprintf(head, sizeof head, "b=%#llx e=%#llx p=%s off=%#llx dev=%x:%x ino=%llu path=\"",
             static_cast<unsigned long long>(id.begin), static_cast<unsigned long long>(id.end),
             id.perms, static_cast<unsigned long long>(id.offset), id.dev_major, id.dev_minor,
             id.inode);
    snprintf(out, cap, "%s", head);
    append_escaped(out, cap, id.path);
    const size_t n = strlen(out);
    if (n + 2 < cap) { out[n] = '"'; out[n + 1] = 0; }
}

void fill_from_line(MapIdent* id, const char* raw_line, bool* stale) {
    if (stale) *stale = false;
    if (!id || !raw_line) return;
    // "/proc/<pid>/maps": addr perms offset dev inode [path]
    //   注意：dev = 十六进制 xx:xx，inode = 十进制（内核 printf 语义）
    unsigned long long b = 0, e = 0, off = 0, ino = 0;
    unsigned dm = 0, dn = 0;
    char perms[5] = {0};
    char path[160] = {0};
    const int n = sscanf(raw_line, "%llx-%llx %4s %llx %x:%x %llu %159s",
                         &b, &e, perms, &off, &dm, &dn, &ino, path);
    if (n < 7) {
        if (stale) *stale = true;
        return;
    }
    if (stale) {
        *stale = (static_cast<uintptr_t>(b) != id->begin) ||
                 (static_cast<uintptr_t>(e) != id->end) ||
                 (static_cast<uintptr_t>(off) != id->offset) ||
                 strcmp(perms, id->perms) != 0;
    }
    id->dev_major = dm;
    id->dev_minor = dn;
    id->inode = ino;
    if (n >= 8) {
        strncpy(id->path, path, sizeof id->path - 1);
        id->path[sizeof id->path - 1] = 0;
    }
    id->valid = true;
}

bool read_line_at(FILE* f, unsigned long long off, char* out, size_t cap) {
    if (!f || !out || cap == 0) return false;
    const long cur = ftell(f);
    if (cur < 0) return false;
    if (fseek(f, static_cast<long>(off), SEEK_SET) != 0) return false;
    const bool ok = fgets(out, static_cast<int>(cap), f) != nullptr;
    if (fseek(f, cur, SEEK_SET) != 0) {   // 尽力恢复；失败也不影响判定
        out[0] = 0;
        return false;
    }
    if (!ok) { out[0] = 0; return false; }
    return true;
}

// ---------------------------------------------------------------------------
// 状态码
// ---------------------------------------------------------------------------
const char* view_code_name(ViewCode c) {
    switch (c) {
        case ViewCode::ok: return "ok";
        case ViewCode::base_null: return "base_null";
        case ViewCode::maps_unreadable: return "maps_unreadable";
        case ViewCode::range_unreadable: return "range_unreadable";
        case ViewCode::magic_mismatch: return "magic_mismatch";
        case ViewCode::class_mismatch: return "class_mismatch";
        case ViewCode::phentsize_mismatch: return "phentsize_mismatch";
        case ViewCode::phnum_out_of_range: return "phnum_out_of_range";
        case ViewCode::phoff_overflow: return "phoff_overflow";
        case ViewCode::phdr_unreadable: return "phdr_unreadable";
        case ViewCode::endian_mismatch: return "endian_mismatch";
        case ViewCode::machine_mismatch: return "machine_mismatch";
        case ViewCode::version_mismatch: return "version_mismatch";
        case ViewCode::ident_tail_mismatch: return "ident_tail_mismatch";
        case ViewCode::unknown: return "unknown";
    }
    return "unknown";
}

bool view_code_is_gating(ViewCode c) {
    switch (c) {
        case ViewCode::ok:
        case ViewCode::endian_mismatch:
        case ViewCode::machine_mismatch:
        case ViewCode::version_mismatch:
        case ViewCode::ident_tail_mismatch:
        case ViewCode::unknown:
            return false;   // unknown 也不改变判定：它只表示"诊断没看清"
        default:
            return true;
    }
}

bool view_code_passes(ViewCode c) { return !view_code_is_gating(c); }

// ---------------------------------------------------------------------------
// 选择阶段
// ---------------------------------------------------------------------------
void reset_selection() {
    if (g.has_sel) return;   // 已选中：open_il2cpp 不会再被调用，无需重置
    ++g.attempts;
    g.ordinal = 0;
    g.cand = 0;
    g.rej_off = g.rej_path = g.rej_perms = g.rej_size = 0;
    g.phdr_entries = g.phdr_il2cpp_hits = g.phdr_registered = 0;
    // 保留：detail / views 预算（跨重试累计，保证总行数有界）
}

void note_phdr_entry(const char* dlpi_name) {
    ++g.phdr_entries;
    // 只统计"名字里含 il2cpp"的条目，用于区分"库没注册"与"名字不匹配"
    if (dlpi_name && strstr(dlpi_name, "il2cpp")) ++g.phdr_il2cpp_hits;
}

void note_phdr_registered(const char* name) {
    ++g.phdr_registered;
    (void)name;
}

void note_reject(RejectStage stage, unsigned long ordinal) {
    switch (stage) {
        case RejectStage::offset: ++g.rej_off; break;
        case RejectStage::path: ++g.rej_path; break;
        case RejectStage::perms: ++g.rej_perms; break;
        case RejectStage::size: ++g.rej_size; break;
    }
    g.ordinal = ordinal;
    // 只对"已通过 offset0 + path"的候选打印明细（真实场景通常 0–3 条）
    const bool interesting = (stage == RejectStage::perms || stage == RejectStage::size);
    if (!interesting) return;
    ++g.cand;
    if (g.attempts > kMaxAttemptsLogged || g.detail >= kMaxCandidateDetail) return;
    ++g.detail;
    log_line("A2 CAND ord=%lu cand=%lu -> REJECT %s", ordinal, g.cand,
             stage == RejectStage::perms ? "perms_not_readable" : "size_lt4");
}

void note_final_candidate(unsigned long ordinal, const MapIdent& id, const char* raw_line,
                          bool raw_stale, const unsigned char magic4[4], bool accepted) {
    ++g.cand;
    g.ordinal = ordinal;
    const bool elf = magic4 && magic4[0] == 0x7f && magic4[1] == 'E' && magic4[2] == 'L' &&
                     magic4[3] == 'F';
    if (!accepted) {
        // 四个谓词已全过、但 magic 不是 ELF：只记录，绝不改变判定（继续找下一条）
        if (g.attempts <= kMaxAttemptsLogged && g.detail < kMaxCandidateDetail) {
            ++g.detail;
            char idbuf[512];
            format_ident(id, idbuf, sizeof idbuf);
            log_line("A2 CAND ord=%lu cand=%lu -> REJECT magic_not_elf magic=%02x %02x %02x %02x",
                     ordinal, g.cand, magic4 ? magic4[0] : 0, magic4 ? magic4[1] : 0,
                     magic4 ? magic4[2] : 0, magic4 ? magic4[3] : 0);
            log_line("A2 CANDID ident %s", idbuf);
        }
        return;
    }
    g.has_sel = true;
    g.sel = id;
    g.source = "maps";
    g.t0 = steady_ms();
    if (!g.sel_logged) {
        g.sel_logged = true;
        log_line("A2 SELECT source=maps try=%u ord=%lu cand=%lu pred={off0:1,path:1,r:1,size:1} "
                 "magic_ok=%d base=%#llx",
                 g.attempts, ordinal, g.cand, elf ? 1 : 0,
                 static_cast<unsigned long long>(id.begin));
    }
    if (g.attempts <= kMaxAttemptsLogged) {
        char esc[700];
        esc[0] = 0;
        append_escaped(esc, sizeof esc, raw_line ? raw_line : "");
        log_line("A2 LINE raw=\"%s\"%s", esc, (raw_stale || !raw_line) ? " stale=1" : "");
        char idbuf[512];
        format_ident(id, idbuf, sizeof idbuf);
        log_line("A2 IDENT %s", idbuf);
        log_line("A2 MAGIC %02x %02x %02x %02x (%s)", magic4 ? magic4[0] : 0,
                 magic4 ? magic4[1] : 0, magic4 ? magic4[2] : 0, magic4 ? magic4[3] : 0,
                 elf ? "ELF" : "not-ELF");
    }
    log_line("A2 PHDR entries=%u il2cpp_hits=%u libil2cpp_registered=%u", g.phdr_entries,
             g.phdr_il2cpp_hits, g.phdr_registered);
}

void note_selected_from_phdr(const char* path, uintptr_t addr) {
    g.has_sel = true;
    g.sel = make_ident(addr, addr, 0, "", 0, 0, 0, path ? path : "");
    g.sel.valid = false;   // phdr 只给基址，没有 maps 行 ⇒ 身份不可比
    g.source = "phdr";
    g.t0 = steady_ms();
    // [P1.9.2.14] 最终选择记录**不受** attempts 预算门控：冷启动通常 >3 次重试，
    //   旧的 `attempts <= kMaxAttemptsLogged` 会把这条唯一的记录吞掉。
    //   用 sel_logged 保证每进程只输出一次（要求 3）。
    if (!g.sel_logged) {
        g.sel_logged = true;
        char esc[300];
        esc[0] = 0;
        append_escaped(esc, sizeof esc, path ? path : "");
        log_line("A2 SELECT source=phdr try=%u base=%#llx path=\"%s\" "
                 "phdr={entries=%u,il2cpp_hits=%u,libil2cpp_registered=%u}",
                 g.attempts, static_cast<unsigned long long>(addr), esc, g.phdr_entries,
                 g.phdr_il2cpp_hits, g.phdr_registered);
    }
}

// ---------------------------------------------------------------------------
// 使用阶段
// ---------------------------------------------------------------------------
void begin_lookup(const char* symbol) { g.symbol = symbol ? symbol : ""; }

void note_view(uintptr_t base, ViewCode code, const MapIdent* matched_or_null) {
    if (g.views >= kMaxViews) return;
    ++g.views;

    const unsigned long long now = steady_ms();
    const unsigned long long delta = (g.has_sel && g.t0 && now >= g.t0) ? (now - g.t0) : 0;
    const bool match_sel = g.has_sel && base == g.sel.begin;

    log_line("A2 VIEW base=%#llx match_selected=%d code=%s gating=%d delta_ms=%llu sym=%s",
             static_cast<unsigned long long>(base), match_sel ? 1 : 0, view_code_name(code),
             view_code_is_gating(code) ? 1 : 0, delta, g.symbol[0] ? g.symbol : "-");

    // 身份是否变化（SAME / CHANGED / GONE / UNKNOWN）—— 7 项全比，绝不只比 path
    const char* verdict = "UNKNOWN";
    if (g.has_sel && g.sel.valid) {
        if (!matched_or_null || !matched_or_null->valid) verdict = "GONE";
        else if (ident_equal(g.sel, *matched_or_null)) verdict = "SAME";
        else verdict = "CHANGED";
    }
    char idbuf[512];
    if (matched_or_null && matched_or_null->valid) {
        format_ident(*matched_or_null, idbuf, sizeof idbuf);
    } else {
        snprintf(idbuf, sizeof idbuf, "<none>");
    }
    log_line("A2 VIEWID identity_vs_selected=%s now=%s", verdict, idbuf);

    if (strcmp(verdict, "CHANGED") == 0 && matched_or_null && matched_or_null->valid) {
        // 逐字段指出第一个差异
        if (g.sel.begin != matched_or_null->begin) {
            log_line("A2 DIFF field=begin selected=%#llx now=%#llx",
                     static_cast<unsigned long long>(g.sel.begin),
                     static_cast<unsigned long long>(matched_or_null->begin));
        } else if (g.sel.end != matched_or_null->end) {
            log_line("A2 DIFF field=end selected=%#llx now=%#llx",
                     static_cast<unsigned long long>(g.sel.end),
                     static_cast<unsigned long long>(matched_or_null->end));
        } else if (memcmp(g.sel.perms, matched_or_null->perms, 5) != 0) {
            log_line("A2 DIFF field=perms selected=%s now=%s", g.sel.perms,
                     matched_or_null->perms);
        } else if (g.sel.offset != matched_or_null->offset) {
            log_line("A2 DIFF field=offset selected=%#llx now=%#llx",
                     static_cast<unsigned long long>(g.sel.offset),
                     static_cast<unsigned long long>(matched_or_null->offset));
        } else if (g.sel.dev_major != matched_or_null->dev_major ||
                   g.sel.dev_minor != matched_or_null->dev_minor) {
            log_line("A2 DIFF field=dev selected=%x:%x now=%x:%x", g.sel.dev_major,
                     g.sel.dev_minor, matched_or_null->dev_major, matched_or_null->dev_minor);
        } else if (g.sel.inode != matched_or_null->inode) {
            log_line("A2 DIFF field=inode selected=%llu now=%llu", g.sel.inode,
                     matched_or_null->inode);
        } else if (strcmp(g.sel.path, matched_or_null->path) != 0) {
            char a[320], b[320];
            a[0] = b[0] = 0;
            append_escaped(a, sizeof a, g.sel.path);
            append_escaped(b, sizeof b, matched_or_null->path);
            log_line("A2 DIFF field=path selected=\"%s\" now=\"%s\"", a, b);
        }
    }

    if (g.views == kMaxViews) {
        log_line("A2 SUM views_capped=%u (further view records suppressed)", kMaxViews);
    }
}

}  // namespace diag
}  // namespace pf

#endif  // PF_DIAG_BASE_SELECT
