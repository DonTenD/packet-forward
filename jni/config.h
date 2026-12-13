#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace pf {

// Q-03.1：logFirst 的默认值与硬上限（解析处与使用处都做钳制）。
//   默认 8；0 合法（关闭逐事件日志）；负数/解析失败回落到默认值；超过上限取上限。
constexpr int kLogFirstDefault = 8;
constexpr int kLogFirstMax = 64;

struct Config {
    bool enable = false;
    char notifier[256] = {0};
    char protocol[8] = "ura";     // "ura"（裸 msgpack）| "v1"（带 X-Cap-* 头）
    bool requests = true;
    bool responses = true;
    uint32_t max_bytes = 8 * 1024 * 1024;
    uint32_t queue_depth = 32;
    uint32_t timeout_ms = 5000;
    int log_first = kLogFirstDefault;  // 前 N 个事件把 88 字节帧头打进 logcat（0..kLogFirstMax）
    bool verify = false;          // 只读自检：输入/输出哈希、返回值透传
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

inline uint32_t get_num(const char* js, const char* key, uint32_t def) {
    const char* p = find_key(js, key);
    if (!p) return def;
    char* end = nullptr;
    long v = strtol(p, &end, 10);
    return (end && end != p) ? static_cast<uint32_t>(v) : def;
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
                if (strncmp(line, "http://", 7) == 0) {
                    Config c;
                    c.enable = true;
                    strncpy(c.notifier, line, sizeof(c.notifier) - 1);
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

    static char js[128 * 1024];
    size_t n = fread(js, 1, sizeof(js) - 1, f);
    fclose(f);
    js[n] = 0;

    cfg.enable = detail::get_bool(js, "enable", false);
    detail::get_str(js, "packetNotifier", cfg.notifier, sizeof(cfg.notifier));
    detail::get_str(js, "protocol", cfg.protocol, sizeof(cfg.protocol));
    cfg.requests = detail::get_bool(js, "requests", true);
    cfg.responses = detail::get_bool(js, "responses", true);
    cfg.max_bytes = detail::get_num(js, "maxBytes", cfg.max_bytes);
    cfg.queue_depth = detail::get_num(js, "queueDepth", cfg.queue_depth);
    cfg.timeout_ms = detail::get_num(js, "timeoutMs", cfg.timeout_ms);
    cfg.log_first = detail::get_log_first(js, cfg.log_first);
    cfg.verify = detail::get_bool(js, "verify", false);
    return cfg;
}

}  // namespace pf
