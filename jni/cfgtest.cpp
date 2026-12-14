// 配置加载自测（设备端，非模块的一部分）
//  [1] 默认未配置（无 notifier.txt / 无任何 pf.json）→ enable=false、notifier 空、不可用
//  [2] notifier.txt 只有注释/空行/空白 → 与 [1] 相同（不会被当成地址）
//  [3] notifier.txt 有效 → 命中第 0 顺位：其余字段为编译期默认值（timeout=5000，logFirst=8）
//  [4] 仅 pf.json → 走 JSON 分支，timeoutMs/logFirst/enable 等按 JSON 生效
//  [5] notifier.txt 有效 + pf.json 有不同 URL → notifier.txt 胜出，低优先级被忽略
//  [6] notifier.txt 有效 + pf.json enable=false → 仍然是 enable=true（pf.json 无法禁用）
//  [7] 多个 JSON 的回退顺序（应用私有目录 > 外部目录 > tmp > 旧 config.json）
//  [8] enable=true 但 notifier 非 http:// / 空 → notifier_is_usable()=false（模块维持 idle）
//  [9] 未配置状态下不产生任何连接：闸门为 false 时本测试拒绝调用 http_post，并断言无连接
//
// 所有路径都注入到 /data/local/tmp/pfcfgtest/ 下，绝不读写真实的
// /data/adb/modules/pf_ura_forward 与 /sdcard/Android/data/<pkg> 配置。
#include "config.h"
#include "forward/http.h"
#include "forward/delivery.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <unistd.h>

static int g_fail = 0;
#define CHECK(c, fmt, ...)                                                          \
    do {                                                                            \
        if (!(c)) { printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

static const char* kRoot = "/data/local/tmp/pfcfgtest";
static const std::string kNotifier = std::string(kRoot) + "/notifier.txt";

// 4 个 JSON 模板（顺序与生产一致，只是把根目录换到测试目录）
static const char* const kJsons[] = {
    "/data/local/tmp/pfcfgtest/%s/files/pf.json",
    "/data/local/tmp/pfcfgtest/%s/sdcard/pf.json",
    "/data/local/tmp/pfcfgtest/%s/tmp/pf.json",
    "/data/local/tmp/pfcfgtest/%s/legacy.json",
};
static const pf::ConfigPaths kPaths = {kNotifier.c_str(), kJsons, sizeof(kJsons) / sizeof(kJsons[0])};
static const char* kPkg = "t";

static void write_file(const std::string& p, const char* body) {
    std::string dir = p.substr(0, p.rfind('/'));
    std::string cmd = "mkdir -p '" + dir + "' 2>/dev/null";
    if (system(cmd.c_str()) != 0) { /* mkdir 失败由后续 fopen 暴露 */ }
    FILE* f = fopen(p.c_str(), "wb");
    if (!f) { printf("  FAIL: 无法写入 %s (%s)\n", p.c_str(), strerror(errno)); ++g_fail; return; }
    fwrite(body, 1, strlen(body), f);
    fclose(f);
}

// B.1：任意长度写入（用于 128 KiB 边界用例）
static void write_bytes(const std::string& p, const std::string& body) {
    std::string dir = p.substr(0, p.rfind('/'));
    std::string cmd = "mkdir -p '" + dir + "' 2>/dev/null";
    if (system(cmd.c_str()) != 0) { /* mkdir 失败由后续 fopen 暴露 */ }
    FILE* f = fopen(p.c_str(), "wb");
    if (!f) { printf("  FAIL: 无法写入 %s (%s)\n", p.c_str(), strerror(errno)); ++g_fail; return; }
    fwrite(body.data(), 1, body.size(), f);
    fclose(f);
}

static std::string json_path(int idx) {
    char buf[256];
    snprintf(buf, sizeof(buf), kJsons[idx], kPkg);
    return std::string(buf);
}

static void clean() {
    const char* files[] = {"/notifier.txt", "/t/files/pf.json", "/t/sdcard/pf.json", "/t/tmp/pf.json",
                           "/t/legacy.json"};
    for (const char* f : files) unlink((std::string(kRoot) + f).c_str());
}

static void show(const char* tag, const pf::Config& c) {
    printf("      %-28s enable=%d notifier=\"%s\" proto=%s timeout=%u logFirst=%d usable=%d\n", tag,
           c.enable ? 1 : 0, c.notifier, c.protocol, c.timeout_ms, c.log_first,
           pf::notifier_is_usable(c) ? 1 : 0);
}

// ---- 未配置时"不产生连接"的观测点：一个只计数的本地监听端口 ----
static int g_conns = 0;
static int listen_counting(int* out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) != 0) { close(fd); return -1; }
    if (listen(fd, 8) != 0) { close(fd); return -1; }
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr*>(&a), &len);
    *out_port = ntohs(a.sin_port);
    return fd;
}

int main() {
    printf("CFGTEST: 配置加载与默认未配置行为（路径注入，不触碰真实配置）\n");
    clean();

    // [1] 默认未配置
    printf("[1] 默认未配置（无 notifier.txt、无 pf.json）\n");
    {
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("default", c);
        CHECK(!c.enable, "默认应 enable=false，实际 %d", c.enable ? 1 : 0);
        CHECK(c.notifier[0] == 0, "默认 notifier 应为空，实际 \"%s\"", c.notifier);
        CHECK(!pf::notifier_is_usable(c), "未配置时 notifier_is_usable 必须为 false");
        // 与生产一致：默认值（这才是"没有配置文件"时的实际运行参数）
        CHECK(c.timeout_ms == 5000, "默认 timeout 应为 5000，实际 %u", c.timeout_ms);
        CHECK(c.log_first == 8, "默认 logFirst 应为 8，实际 %d", c.log_first);
        CHECK(c.max_bytes == 8u * 1024 * 1024, "默认 maxBytes 应为 8 MiB，实际 %u", c.max_bytes);
        CHECK(strcmp(c.protocol, "ura") == 0, "默认 protocol 应为 ura，实际 %s", c.protocol);
    }

    // [2] notifier.txt 只写注释 / 空行
    printf("[2] notifier.txt 只有注释 / 空行 / 空白\n");
    {
        const char* bodies[] = {"# 未配置：示例 http://<PC_IP>:4693\n", "\n", "   \n", "not-a-url\n"};
        for (const char* b : bodies) {
            write_file(kNotifier, b);
            pf::Config c = pf::load_config(kPkg, &kPaths);
            show("placeholder", c);
            CHECK(!c.enable, "占位内容不应被当成配置：\"%s\"", b);
            CHECK(c.notifier[0] == 0, "占位内容不应写入 notifier：\"%s\"", c.notifier);
        }
    }

    // [3] notifier.txt 有效 → 全部取编译期默认值（证明 Phase 4 的 timeout 实为 5000）
    printf("[3] notifier.txt 有效（历史配置）→ 第 0 顺位命中，其余为默认值\n");
    {
        write_file(kNotifier, "http://192.168.1.18:4693\n");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("notifier.txt", c);
        CHECK(c.enable, "有效 notifier.txt 应 enable=true");
        CHECK(strcmp(c.notifier, "http://192.168.1.18:4693") == 0, "URL 解析错误：%s", c.notifier);
        CHECK(c.timeout_ms == 5000, "notifier.txt 分支未读 timeoutMs，应为默认 5000，实际 %u", c.timeout_ms);
        CHECK(c.log_first == 8, "notifier.txt 分支未读 logFirst，应为默认 8，实际 %d", c.log_first);
        CHECK(pf::notifier_is_usable(c), "有效 http URL 应 usable=true");
    }

    // [4] 仅 pf.json → JSON 分支按字段生效
    printf("[4] 仅 pf.json（无 notifier.txt）→ JSON 分支生效\n");
    {
        unlink(kNotifier.c_str());
        write_file(json_path(0),
                   "{\"enable\": true, \"packetNotifier\": \"http://192.168.1.50:4693\", "
                   "\"protocol\": \"v1\", \"requests\": false, \"responses\": true, "
                   "\"maxBytes\": 1048576, \"queueDepth\": 8, \"timeoutMs\": 3000, "
                   "\"logFirst\": 4, \"verify\": true}");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("pf.json", c);
        CHECK(c.enable, "pf.json enable=true 应生效");
        CHECK(strcmp(c.notifier, "http://192.168.1.50:4693") == 0, "packetNotifier 解析错误：%s", c.notifier);
        CHECK(strcmp(c.protocol, "v1") == 0, "protocol 应来自 pf.json，实际 %s", c.protocol);
        CHECK(!c.requests && c.responses, "requests/responses 应来自 pf.json");
        CHECK(c.max_bytes == 1048576u, "maxBytes 应来自 pf.json，实际 %u", c.max_bytes);
        CHECK(c.queue_depth == 8u, "queueDepth 应来自 pf.json（不影响 kSlots=32 槽上限），实际 %u", c.queue_depth);
        CHECK(c.timeout_ms == 3000, "timeoutMs 应来自 pf.json（仅本分支），实际 %u", c.timeout_ms);
        CHECK(c.log_first == 4, "logFirst 应来自 pf.json，实际 %d", c.log_first);
        CHECK(c.verify, "verify 应来自 pf.json");
    }

    // [5] notifier.txt 有效 + pf.json 有不同 URL → 第 0 顺位胜出，JSON 被完全忽略
    printf("[5] notifier.txt 有效 + pf.json（不同 URL）→ 低优先级被忽略\n");
    {
        write_file(kNotifier, "http://127.0.0.1:4693\n");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("both", c);
        CHECK(strcmp(c.notifier, "http://127.0.0.1:4693") == 0, "notifier.txt 应胜出，实际 %s", c.notifier);
        CHECK(c.timeout_ms == 5000, "JSON 的 timeoutMs 应被忽略，实际 %u", c.timeout_ms);
        CHECK(strcmp(c.protocol, "ura") == 0, "JSON 的 protocol 应被忽略，实际 %s", c.protocol);
        CHECK(c.log_first == 8, "JSON 的 logFirst 应被忽略，实际 %d", c.log_first);
    }

    // [6] pf.json 里 enable=false 不能禁用（README 旧指引的代码证据）
    printf("[6] notifier.txt 有效 + pf.json enable=false → 仍然启用\n");
    {
        write_file(json_path(0), "{\"enable\": false}");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("pf.json disable", c);
        CHECK(c.enable, "pf.json 的 enable=false 在 notifier.txt 有效时无效（预期行为）");
        CHECK(pf::notifier_is_usable(c), "此时仍为 usable");
    }

    // [7] 多个 JSON 的回退顺序
    printf("[7] JSON 回退顺序（私有目录 > 外部目录 > tmp > 旧 config.json）\n");
    {
        unlink(kNotifier.c_str());
        write_file(json_path(0), "{\"enable\": true, \"packetNotifier\": \"http://a:1\"}");
        write_file(json_path(1), "{\"enable\": true, \"packetNotifier\": \"http://b:2\"}");
        write_file(json_path(2), "{\"enable\": true, \"packetNotifier\": \"http://c:3\"}");
        write_file(json_path(3), "{\"enable\": true, \"packetNotifier\": \"http://d:4\"}");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("first-json", c);
        CHECK(strcmp(c.notifier, "http://a:1") == 0, "应优先第一个模板，实际 %s", c.notifier);
        unlink(json_path(0).c_str());
        c = pf::load_config(kPkg, &kPaths);
        CHECK(strcmp(c.notifier, "http://b:2") == 0, "应回退到第二个模板，实际 %s", c.notifier);
        unlink(json_path(1).c_str());
        c = pf::load_config(kPkg, &kPaths);
        CHECK(strcmp(c.notifier, "http://c:3") == 0, "应回退到第三个模板，实际 %s", c.notifier);
        unlink(json_path(2).c_str());
        c = pf::load_config(kPkg, &kPaths);
        CHECK(strcmp(c.notifier, "http://d:4") == 0, "应回退到第四个模板，实际 %s", c.notifier);
        unlink(json_path(3).c_str());
    }

    // [8] enable=true 但 notifier 不可用 → 模块必须保持 idle
    //     注意分两层：加载层宽松（只要 http:// 前缀就采纳并 enable=true，既有行为不变），
    //     闸门层严格（必须有 host）——所以 "http://" 会被采纳但被闸门拒绝 → 不装 Hook。
    printf("[8] enable=true + notifier 空/非 http:// → notifier_is_usable()=false（Hook 不安装）\n");
    {
        write_file(kNotifier, "http://\n");
        pf::Config c = pf::load_config(kPkg, &kPaths);
        show("http:// only", c);
        CHECK(!pf::notifier_is_usable(c), "\"http://\" 后无主机应被闸门拒绝（即使加载层采纳）");

        write_file(kNotifier, "ftp://host/x\n");
        c = pf::load_config(kPkg, &kPaths);
        CHECK(!c.enable, "非 http:// 不应被 notifier.txt 采纳");

        pf::Config m;                       // 模拟 JSON 分支的结果
        m.enable = true;
        strncpy(m.notifier, "https://example.com", sizeof(m.notifier) - 1);
        CHECK(!pf::notifier_is_usable(m), "https:// 应判不可用（避免 bad_url 重试风暴）");
        strncpy(m.notifier, "", sizeof(m.notifier) - 1);
        CHECK(!pf::notifier_is_usable(m), "空串应判不可用");
        strncpy(m.notifier, "http://", sizeof(m.notifier) - 1);
        CHECK(!pf::notifier_is_usable(m), "\"http://\" 应判不可用");
        strncpy(m.notifier, "http:///x", sizeof(m.notifier) - 1);
        CHECK(!pf::notifier_is_usable(m), "\"http:///x\" 应判不可用");
        strncpy(m.notifier, "http://:4693", sizeof(m.notifier) - 1);
        CHECK(!pf::notifier_is_usable(m), "\"http://:4693\" 应判不可用");
        strncpy(m.notifier, "http://h:4693", sizeof(m.notifier) - 1);
        CHECK(pf::notifier_is_usable(m), "正常 http://h:4693 应判可用");
        m.enable = false;
        CHECK(!pf::notifier_is_usable(m), "enable=false 时一律不可用");
    }

    // [9] 未配置状态不产生连接/重试：闸门为 false 时不调用 http_post，监听端连接数保持 0
    printf("[9] 未配置状态不发起连接（loopback 计数监听 + 闸门断言）\n");
    {
        unlink(kNotifier.c_str());
        clean();
        pf::Config c = pf::load_config(kPkg, &kPaths);
        CHECK(!pf::notifier_is_usable(c), "未配置时闸门必须为 false");

        int port = 0;
        int lfd = listen_counting(&port);
        CHECK(lfd >= 0, "无法建立计数监听");
        if (lfd >= 0) {
            // 生产代码在 notifier_is_usable()==false 时直接 return，不会走到 http_post。
            // 这里按同一闸门模拟 sender 行为，证明未配置时调用次数为 0。
            int posts = 0;
            if (pf::notifier_is_usable(c)) {
                char url[64];
                snprintf(url, sizeof(url), "http://127.0.0.1:%d", port);
                pf::HttpResult r = pf::http_post(url, "/notify/request", nullptr, 0, nullptr, 300);
                ++posts;
                (void)r;
            }
            CHECK(posts == 0, "未配置时不应有 POST，实际 %d", posts);

            // 反向确认计数监听有效（否则"0 连接"没有说服力）
            int cfd = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a.sin_port = htons(static_cast<uint16_t>(port));
            if (cfd >= 0) {
                if (connect(cfd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) == 0) ++g_conns;
                close(cfd);
            }
            CHECK(g_conns == 1, "自检连接失败，计数监听不可信");
            close(lfd);
        }
        show("final", c);
    }

    // [10] B.1：配置解析边界（fail-closed）
    //   10a timeoutMs：0/负/非数字/超上限/溢出
    //   10b maxBytes：0/负/超上限/溢出
    //   10c 文件大小：恰好 128 KiB 有效；>128 KiB 整份无效（enable=false + error=too_large）
    //   10d notifier 字符集：控制字符/空格/非 ASCII → 清空 + error=bad_notifier（闸门关闭）
    //   10e 多字段同时非法 → 确定性结果；合法配置仍可启动
    printf("[10] B.1 配置解析边界（fail-closed）\n");
    {
        clean();
        unlink(kNotifier.c_str());

        struct NumCase { const char* raw; uint32_t want; const char* name; };
        const NumCase touts[] = {
            {"3000", 3000, "normal"},
            {"0", 0, "zero"},
            {"60000", 60000, "max"},
            {"60001", 60000, "over->clamp"},
            {"99999999999999999999", 60000, "overflow->clamp"},
            {"-5", 5000, "negative->default"},
            {"\"abc\"", 5000, "non-numeric->default"},
            {"\"3000abc\"", 5000, "junk->default"},
        };
        for (const NumCase& k : touts) {
            char body[384];
            snprintf(body, sizeof(body),
                     "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"timeoutMs\":%s}",
                     k.raw);
            write_file(json_path(0), body);
            pf::Config c = pf::load_config(kPkg, &kPaths);
            printf("      timeout %-22s -> %u\n", k.name, c.timeout_ms);
            CHECK(c.timeout_ms == k.want, "%s: timeout=%u 期望 %u", k.name, c.timeout_ms, k.want);
            CHECK(c.enable, "%s: 单项超限/非法不得回退整份配置", k.name);
        }

        // 10b：maxBytes（B.1.1：缺失 / 显式 0 / 合法正数 / 非法）
        struct MbCase { const char* raw; uint32_t want; bool valid; const char* name; };
        const MbCase mbs[] = {
            {"0", 0, true, "explicit-zero(kept)"},
            {"1", 1, true, "min-positive"},
            {"1048576", 1048576, true, "1MiB"},
            {"8388608", 8388608, true, "max"},
            {"8388609", 8388608, true, "over->clamp"},
            {"-1", 0, false, "negative->invalid"},
            {"\"abc\"", 0, false, "not-a-number->invalid"},
            {"99999999999999999999", 0, false, "overflow(int64)->invalid"},
        };
        for (const MbCase& k : mbs) {
            char body[384];
            snprintf(body, sizeof(body),
                     "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"maxBytes\":%s}",
                     k.raw);
            write_file(json_path(0), body);
            pf::Config c = pf::load_config(kPkg, &kPaths);
            printf("      maxBytes %-24s -> max=%u enable=%d err=%s\n", k.name, c.max_bytes,
                   c.enable ? 1 : 0, pf::config_error_name(c.error));
            CHECK(c.max_bytes == k.want, "%s: maxBytes=%u 期望 %u", k.name, c.max_bytes, k.want);
            if (k.valid) {
                CHECK(c.enable && c.error == pf::ConfigError::none,
                      "%s: 合法值不得使整份无效（err=%s）", k.name, pf::config_error_name(c.error));
            } else {
                CHECK(!c.enable, "%s: 非法值必须使整份无效", k.name);
                CHECK(c.error == pf::ConfigError::bad_max_bytes, "%s: error 应为 bad_max_bytes，实际 %s",
                      k.name, pf::config_error_name(c.error));
                CHECK(!pf::notifier_is_usable(c), "%s: 被拒时闸门必须关闭", k.name);
            }
        }
        // 字段缺失 → 默认 8388608（与显式 0 严格区分）
        write_file(json_path(0),
                   "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\"}");
        {
            pf::Config c = pf::load_config(kPkg, &kPaths);
            CHECK(c.max_bytes == pf::kMaxBytesDefault && c.enable,
                  "缺省 maxBytes 应为 %u，实际 %u", pf::kMaxBytesDefault, c.max_bytes);
        }
        // 显式 0 的持久性：重复加载两次仍为 0
        write_file(json_path(0),
                   "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"maxBytes\":0}");
        {
            pf::Config c1 = pf::load_config(kPkg, &kPaths);
            pf::Config c2 = pf::load_config(kPkg, &kPaths);
            CHECK(c1.max_bytes == 0u && c2.max_bytes == 0u,
                  "显式 0 必须重复加载仍为 0（实际 %u/%u）", c1.max_bytes, c2.max_bytes);
            CHECK(c1.enable && c1.error == pf::ConfigError::none, "显式 0 不是错误");
            CHECK(pf::notifier_is_usable(c1), "显式 0 不改变 notifier 闸门");
            // 生产判定式（main_zygisk.cpp:175）：if (n > g_cfg.max_bytes) return;
            const uint32_t sizes[] = {1, 88, 439, 65536, 1358248, 2097152, 8388608};
            for (uint32_t n : sizes) {
                CHECK(!(n > c1.max_bytes), "零上限下 n=%u 不得进入转发", n);
            }
        }

        // 10c：恰好 128 KiB 有效 / 超过 1 字节整份无效
        {
            std::string pad = "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\"}";
            if (pad.size() < pf::kConfigBytesMax) pad.append(pf::kConfigBytesMax - pad.size(), ' ');
            write_bytes(json_path(0), pad);
            pf::Config c = pf::load_config(kPkg, &kPaths);
            printf("      size %zu -> enable=%d error=%s\n", pad.size(), c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
            CHECK(c.error == pf::ConfigError::none, "恰好 128 KiB 不应判超限（error=%s）",
                  pf::config_error_name(c.error));
            CHECK(c.enable, "恰好 128 KiB 且内容有效 → enable 应为 true");

            pad.push_back(' ');   // 131073
            write_bytes(json_path(0), pad);
            c = pf::load_config(kPkg, &kPaths);
            printf("      size %zu -> enable=%d error=%s\n", pad.size(), c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
            CHECK(c.error == pf::ConfigError::too_large, ">128 KiB 应判 too_large");
            CHECK(!c.enable, ">128 KiB 必须 enable=false（不得静默截断后继续）");
            CHECK(c.notifier[0] == 0, ">128 KiB 不得保留 notifier");
        }

        // 10d：notifier 字符集（真实控制字节，不是 JSON 转义文本）
        {
            const char* bodies[] = {
                "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\nX: 1\"}",   // raw LF
                "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693 x\"}",     // space
                "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\t\"}",      // raw TAB
            };
            for (const char* b : bodies) {
                write_file(json_path(0), b);
                pf::Config c = pf::load_config(kPkg, &kPaths);
                CHECK(c.notifier[0] == 0, "非法字符必须清空 notifier");
                CHECK(c.error == pf::ConfigError::bad_notifier, "应记 bad_notifier，实际 %s",
                      pf::config_error_name(c.error));
                CHECK(!pf::notifier_is_usable(c), "闸门必须关闭");
            }
            write_file(json_path(0),
                       "{\"enable\":true,\"packetNotifier\":\"http://[::1]:4693\"}");
            pf::Config c = pf::load_config(kPkg, &kPaths);
            CHECK(c.notifier[0] != 0 && c.error == pf::ConfigError::none,
                  "合法 IPv6 方括号写法不得被字符集误杀");
        }

        // 10e：多字段同时非法（确定性）
        {
            // A：显式 maxBytes:0 是合法值，必须保留；notifier 非法 → 闸门关闭
            write_file(json_path(0),
                       "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1 x\", "
                       "\"timeoutMs\": -5, \"maxBytes\": 0, \"logFirst\": -3, \"queueDepth\": -2}");
            pf::Config c = pf::load_config(kPkg, &kPaths);
            printf("      multi-A: timeout=%u max=%u logFirst=%d err=%s usable=%d\n", c.timeout_ms,
                   c.max_bytes, c.log_first, pf::config_error_name(c.error),
                   pf::notifier_is_usable(c) ? 1 : 0);
            CHECK(c.timeout_ms == 5000 && c.max_bytes == 0u && c.log_first == 8,
                  "多错A：timeout/logFirst 回默认，显式 maxBytes:0 必须保留");
            CHECK(c.queue_depth == 32u, "多错A：queueDepth 应回默认（兼容字段）");
            CHECK(!pf::notifier_is_usable(c), "多错A：闸门必须关闭");

            // B：maxBytes 非法 → 整份无效（不得回落成 8 MiB）
            write_file(json_path(0),
                       "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1 x\", "
                       "\"maxBytes\": -1}");
            c = pf::load_config(kPkg, &kPaths);
            printf("      multi-B: enable=%d max=%u err=%s\n", c.enable ? 1 : 0, c.max_bytes,
                   pf::config_error_name(c.error));
            CHECK(!c.enable, "多错B：maxBytes 非法必须使整份无效");
            CHECK(c.error == pf::ConfigError::bad_max_bytes, "多错B：error 应为 bad_max_bytes，实际 %s",
                  pf::config_error_name(c.error));
            CHECK(c.max_bytes == 0u, "多错B：被拒时 max_bytes 必须为 0（不得是 8 MiB）");
        }
    }

    clean();

    if (g_fail == 0) { printf("\nCFGTEST PASS\n"); return 0; }
    printf("\nCFGTEST FAIL (%d)\n", g_fail);
    return 2;
}
