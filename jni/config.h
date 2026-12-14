#pragma once
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "array_check.h"   // kMaxPayloadBytes：maxBytes 的硬上限（8 MiB）

namespace pf {

// Q-03.1：logFirst 的默认值与硬上限（解析处与使用处都做钳制）。
//   默认 8；0 合法（关闭逐事件日志）；负数/解析失败回落到默认值；超过上限取上限。
constexpr int kLogFirstDefault = 8;
constexpr int kLogFirstMax = 64;

// ---------------------------------------------------------------------------
// B.1：配置解析边界（fail-closed）
//   * 配置文件 > kConfigBytesMax → 整份无效（禁止静默截断后继续解析）
//   * timeoutMs：非法/负值 → 默认；> kTimeoutMsMax → 钳制（不因此回退整份配置）；0 保留
//   * maxBytes：**缺失 → 默认 8388608；显式 0 → 保留 0（禁止转发）**；1..8 MiB → 原值；
//                > 8 MiB → 钳制 8 MiB；负数/非数字/超出 int64 → 整份无效（绝不回落默认）
//   * notifier：只允许可打印 ASCII（拒绝控制字符/空格 → 防请求头注入与日志行伪造）
// 详见 docs/audit/PHASE_B1_CONFIG_HARDENING.md、PHASE_B1_1_MAXBYTES_ZERO_FIX.md
// ---------------------------------------------------------------------------
constexpr size_t kConfigBytesMax = 128 * 1024;
constexpr uint32_t kTimeoutMsDefault = 5000;
constexpr uint32_t kTimeoutMsMax = 60000;
constexpr uint32_t kMaxBytesDefault = 8 * 1024 * 1024;   // == kMaxPayloadBytes

// 配置被拒的原因（供调用方记录日志；none 表示未被拒）
enum class ConfigError : uint8_t {
    none = 0,
    too_large = 1,       // 文件超过 kConfigBytesMax
    bad_notifier = 2,    // notifier 含不可打印字符或空格
    bad_max_bytes = 3,   // maxBytes 为负数/非数字/超出 int64（B.1.1）
};

constexpr const char* config_error_name(ConfigError e) {
    switch (e) {
        case ConfigError::none: return "none";
        case ConfigError::too_large: return "config-too-large";
        case ConfigError::bad_notifier: return "notifier-charset";
        case ConfigError::bad_max_bytes: return "max-bytes-invalid";
    }
    return "?";
}

struct Config {
    bool enable = false;
    char notifier[256] = {0};
    char protocol[8] = "ura";     // "ura"（裸 msgpack）| "v1"（带 X-Cap-* 头）
    bool requests = true;
    bool responses = true;
    uint32_t max_bytes = kMaxBytesDefault;
    uint32_t queue_depth = 32;    // 兼容字段：解析但从不使用（队列容量为编译期 kSlots）
    uint32_t timeout_ms = kTimeoutMsDefault;
    int log_first = kLogFirstDefault;  // 最多记录前 N 条事件元数据（0=关闭；每进程饱和预算、跨方向共享）；不输出 payload 内容
    bool verify = false;          // 只读自检：输入/输出哈希、返回值透传
    ConfigError error = ConfigError::none;  // B.1：配置被拒原因（none = 未被拒）
};

namespace detail {

inline const char* find_key(const char* js, const char* key) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char* p = strstr(js, pat);
    if (!p) return nullptr;
    p = strchr(p + strlen(pat), ':');
    if (!p) return nullptr;
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    return p;
}

inline void get_str(const char* js, const char* key, char* out, size_t cap) {
    const char* p = find_key(js, key);
    if (!p || *p != '"') return;
    ++p;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = 0;
}

inline bool get_bool(const char* js, const char* key, bool def) {
    const char* p = find_key(js, key);
    if (!p) return def;
    if (strncmp(p, "true", 4) == 0) return true;
    if (strncmp(p, "false", 5) == 0) return false;
    return def;
}

// B.1：严格十进制解析（不产生 UB，不把负数截断成巨大无符号数）
//   * 只接受 [+-]?[0-9]+，其后必须是 JSON 分隔符（"3000abc"/"1.5" 一律非法）
//   * ERANGE：正溢出 → too_large（供上层钳制）；负溢出 → invalid
enum class NumParse : uint8_t { invalid = 0, ok = 1, too_large = 2 };

inline bool is_num_delim(char c) {
    return c == 0 || c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' ||
           c == '\r' || c == '\n' || c == '/';
}

inline NumParse parse_int64(const char* p, int64_t* out) {
    if (!p || !*p || !out) return NumParse::invalid;
    errno = 0;
    char* end = nullptr;
    const long long v = strtoll(p, &end, 10);
    if (end == p) return NumParse::invalid;
    if (!is_num_delim(*end)) return NumParse::invalid;
    if (errno == ERANGE) return (*p == '-') ? NumParse::invalid : NumParse::too_large;
    *out = static_cast<int64_t>(v);
    return NumParse::ok;
}

// 兼容字段 queueDepth：解析但从不使用；非法/负/超 UINT32 → 默认值（不再做无符号截断）
inline uint32_t get_num(const char* js, const char* key, uint32_t def) {
    const char* p = find_key(js, key);
    if (!p) return def;
    int64_t v = 0;
    if (parse_int64(p, &v) != NumParse::ok) return def;
    if (v < 0 || v > static_cast<int64_t>(UINT32_MAX)) return def;
    return static_cast<uint32_t>(v);
}

// B.1.1：maxBytes 三态解析（缺失 / 显式值 / 非法）—— 不得把“缺失”与“显式 0”混谈
//   * 字段缺失        → missing（调用方使用默认 kMaxBytesDefault = 8388608）
//   * 显式 0          → ok，值 = 0（禁止转发；**不得**替换成默认值）
//   * 1..kMaxPayloadBytes → ok，原值
//   * > kMaxPayloadBytes（含 int64 内大数） → clamped = kMaxPayloadBytes
//   * 负数 / 非数字 / 尾随垃圾 / 超出 int64（ERANGE） → invalid（整份配置判无效）
enum class MaxBytesParse : uint8_t { missing = 0, ok = 1, clamped = 2, invalid = 3 };

inline MaxBytesParse get_max_bytes(const char* js, uint32_t* out) {
    if (!out) return MaxBytesParse::invalid;
    const char* p = find_key(js, "maxBytes");
    if (!p) return MaxBytesParse::missing;
    int64_t v = 0;
    const NumParse np = parse_int64(p, &v);
    if (np == NumParse::too_large) return MaxBytesParse::invalid;   // 超出 int64
    if (np != NumParse::ok || v < 0) return MaxBytesParse::invalid;
    if (v > static_cast<int64_t>(kMaxPayloadBytes)) {
        *out = kMaxPayloadBytes;
        return MaxBytesParse::clamped;
    }
    *out = static_cast<uint32_t>(v);                                // 含显式 0
    return MaxBytesParse::ok;
}

// B.1：timeoutMs（单次请求总预算）
//   * 缺失/非数字/负数 → 默认值（负数绝不再被转成 4,294,967,291）
//   * > kTimeoutMsMax（含正溢出）→ 钳制为 kTimeoutMsMax
//   * 0 保留：http 层维持既有契约（≤0 ⇒ 1 ms 预算）
inline uint32_t get_timeout_ms(const char* js, uint32_t def) {
    const char* p = find_key(js, "timeoutMs");
    if (!p) return def;
    int64_t v = 0;
    const NumParse np = parse_int64(p, &v);
    if (np == NumParse::too_large) return kTimeoutMsMax;
    if (np != NumParse::ok || v < 0) return def;
    if (v > static_cast<int64_t>(kTimeoutMsMax)) return kTimeoutMsMax;
    return static_cast<uint32_t>(v);
}

// B.1 / N-04（配置解析边界）：notifier 只允许可打印 ASCII 0x21..0x7E。
//   拒绝控制字符（\r \n \t 等）与空格 → 防 HTTP 请求行/头注入与 pf.log 行伪造。
//   责任边界：本处只校验“配置字符串的字符集”；URL 语义（host/port/base_path）与
//   请求构造属 B.4（http.cpp 的 parse_url），不在此重复修改同一问题。
inline bool notifier_charset_ok(const char* s) {
    if (!s || !*s) return false;
    for (const char* q = s; *q; ++q) {
        const unsigned char c = static_cast<unsigned char>(*q);
        if (c < 0x21 || c > 0x7e) return false;
    }
    return true;
}

// Q-03.1：logFirst 专用解析（不改变其它键的 get_num 行为）。
//   * 键缺失 / 非数字 / 负值 -> 返回 def（默认 kLogFirstDefault）
//   * 超过 kLogFirstMax -> 取 kLogFirstMax（含 strtol 溢出的 LONG_MAX）
//   * 0 合法：表示关闭逐事件 evt 日志
inline int get_log_first(const char* js, int def) {
    const char* p = find_key(js, "logFirst");
    if (!p) return def;
    char* end = nullptr;
    long v = strtol(p, &end, 10);
    if (end == p) return def;          // 空/非数字
    if (v < 0) return def;             // 负数按无效值处理
    if (v > kLogFirstMax) return kLogFirstMax;
    return static_cast<int>(v);
}
}  // namespace detail

// 配置查找顺序（越小越优先；命中即停，不合并、不回退）
//   0) /data/adb/modules/pf_ura_forward/notifier.txt  —— **生产环境读不到**（SELinux：system_file vs app 域）
//      它只是 service.sh 的输入；模块无法直接读，fopen 失败后静默跳过
//   1) /data/data/<pkg>/files/pf.json           —— **优先级最高且可读**（若存在会遮蔽下面几项）
//   2) /sdcard/Android/data/<pkg>/pf.json       —— 正常生效的镜像（service.sh 从 canonical 生成）
//   3) /data/local/tmp/pf.json                  —— app 域通常不可读（仅开发用）
//   4) /sdcard/Android/data/<pkg>/config.json   —— 旧 localify 兼容
// 注：canonical 配置在 /data/adb/pf_ura_forward/config.json，但它**不被本文件读取**，
//     只能由 service.sh（root）读出来写入上面的 ②。详见 README 与 PHASE6A 审计。
// 第 0 顺位配置文件的路径。生产构建使用默认值；cfgtest 通过 -DPF_NOTIFIER_PATH=... 覆盖，
// 以便在不触碰真实 /data/adb 配置的前提下测试加载逻辑。生产行为与硬编码常量完全一致。
#ifndef PF_NOTIFIER_PATH
#define PF_NOTIFIER_PATH "/data/adb/modules/pf_ura_forward/notifier.txt"
#endif

// 路径装配（仅供测试注入；paths == nullptr 时使用生产默认路径与顺序）
struct ConfigPaths {
    const char* notifier;              // 第 0 顺位：单行 http:// 地址
    const char* const* json_patterns;  // 其后依次尝试的 %s 模板（%s = pkg）
    size_t json_pattern_count;
};

// 是否具备“能真的发出去”的配置：enable 打开，且 notifier 形如 http://host[:port]
// 这里只做便宜的预检（避免对空值/占位串/非 http 值安装 Hook）；权威校验仍是 http.cpp 的 parse_url
inline bool notifier_is_usable(const Config& c) {
    if (!c.enable) return false;
    if (strncmp(c.notifier, "http://", 7) != 0) return false;
    const char* h = c.notifier + 7;
    return *h != 0 && *h != '/' && *h != ':';
}

inline Config load_config(const char* pkg, const ConfigPaths* paths = nullptr) {
    const char* notifier_path = paths ? paths->notifier : PF_NOTIFIER_PATH;
    // 1) 模块目录里的单行 notifier.txt（手机端首选，无需 JSON 语法）
    {
        FILE* nf = notifier_path ? fopen(notifier_path, "rb") : nullptr;
        if (nf) {
            char line[256] = {0};
            if (fgets(line, sizeof(line), nf)) {
                size_t n = strlen(line);
                while (n && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ')) line[--n] = 0;
                while (*line == ' ' || *line == '\t') memmove(line, line + 1, strlen(line));
                if (strncmp(line, "http://", 7) == 0 && detail::notifier_charset_ok(line)) {
                    Config c;
                    c.enable = true;
                    snprintf(c.notifier, sizeof(c.notifier), "%s", line);   // 总是 NUL 结尾
                    fclose(nf);
                    return c;
                }
            }
            fclose(nf);
        }
    }
    Config cfg;
    const char* pk = pkg ? pkg : "com.bilibili.umamusu";
    char path[256];
    FILE* f = nullptr;
    // 查找顺序：应用私有目录 -> 应用外部目录(手机可编辑) -> /data/local/tmp -> 旧 localify 配置
    static const char* const kDefaultPatterns[] = {
        "/data/data/%s/files/pf.json", "/sdcard/Android/data/%s/pf.json",
        "/data/local/tmp/pf.json", "/sdcard/Android/data/%s/config.json"};
    const char* const* pats = paths ? paths->json_patterns : kDefaultPatterns;
    const size_t pat_count = paths ? paths->json_pattern_count
                                   : sizeof(kDefaultPatterns) / sizeof(kDefaultPatterns[0]);
    for (size_t i = 0; i < pat_count; ++i) {
        snprintf(path, sizeof(path), pats[i], pk);
        f = fopen(path, "rb");
        if (f) break;
    }
    if (!f) return cfg;   // 没有配置 → 保持 enable=false（完全惰性）

    // B.1：大小门禁 —— 配置文件 > kConfigBytesMax 时整份无效（禁止静默截断后继续解析）
    static char js[kConfigBytesMax + 1];
    bool too_large = false;
    if (fseek(f, 0, SEEK_END) == 0) {
        const long fsz = ftell(f);
        too_large = (fsz < 0) || (static_cast<unsigned long>(fsz) > kConfigBytesMax);
        if (!too_large) fseek(f, 0, SEEK_SET);
    }
    if (!too_large) {
        const size_t n = fread(js, 1, kConfigBytesMax, f);
        // 非 seekable 的兜底：读满上限后仍有数据 ⇒ 超限（仍然 fail-closed）
        if (n == kConfigBytesMax && fgetc(f) != EOF) too_large = true;
        else js[n] = 0;
    }
    fclose(f);
    if (too_large) {
        cfg.error = ConfigError::too_large;   // enable 保持 false → 不装 Hook、不转发
        return cfg;
    }

    cfg.enable = detail::get_bool(js, "enable", false);
    detail::get_str(js, "packetNotifier", cfg.notifier, sizeof(cfg.notifier));
    detail::get_str(js, "protocol", cfg.protocol, sizeof(cfg.protocol));
    cfg.requests = detail::get_bool(js, "requests", true);
    cfg.responses = detail::get_bool(js, "responses", true);
    cfg.max_bytes = kMaxBytesDefault;   // 先装默认值（字段缺失时即此值）
    {
        const detail::MaxBytesParse mbp = detail::get_max_bytes(js, &cfg.max_bytes);
        if (mbp == detail::MaxBytesParse::invalid) {
            // B.1.1：非法 maxBytes（负数/非数字/超出 int64）→ 整份无效。
            // 绝不回落默认值（那会把未知上限放大到 8 MiB）。
            cfg.notifier[0] = 0;
            cfg.enable = false;
            cfg.max_bytes = 0;   // 防御性：被拒时不允许任何 payload（enable=false 已阻断一切）
            cfg.error = ConfigError::bad_max_bytes;
            return cfg;
        }
    }
    cfg.queue_depth = detail::get_num(js, "queueDepth", cfg.queue_depth);
    cfg.timeout_ms = detail::get_timeout_ms(js, cfg.timeout_ms);
    cfg.log_first = detail::get_log_first(js, cfg.log_first);
    cfg.verify = detail::get_bool(js, "verify", false);

    // B.1 / N-04：notifier 字符集（控制字符/空格 → 视为无效配置并清空）
    if (cfg.notifier[0] && !detail::notifier_charset_ok(cfg.notifier)) {
        cfg.notifier[0] = 0;
        cfg.error = ConfigError::bad_notifier;
    }
    return cfg;
}

}  // namespace pf
