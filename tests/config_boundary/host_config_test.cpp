// Phase B.1 · 配置解析边界主机测试（只读生产 jni/config.h；不涉及 Android/设备）
//
// 为什么需要它：jni/cfgtest.cpp 只能在设备（arm64）上跑，而 B.1 的判定必须能在主机
// 复现。本文件只做“同一个 load_config() 的输入/输出矩阵”，不复制任何解析逻辑。
//
// 用法: g++ -std=c++17 -O2 -I jni -o host_config_test host_config_test.cpp
//       ./host_config_test [workdir]        # 默认 ./cfg_host_tmp
//
// 覆盖（对应 PHASE_B1_CONFIG_HARDENING.md §4 矩阵）：
//   A 合法配置回归（backend 生成格式逐字段）
//   B timeoutMs 正常/零/负/非数字/超上限/整数边界
//   C maxBytes 正常/0/负/超上限/溢出/非数字
//   D 文件大小：≤128 KiB / 恰好 128 KiB / 超 128 KiB（含“合法前缀 + 超长填充”）
//   E notifier 字符集（控制字符/空格/非 ASCII）
//   F notifier.txt 第 0 顺位分支
//   G 非法字段类型 / 缺失字段 / 未知字段 / 多字段同时非法
//   H 整份无效 ⇒ 闸门（enable / notifier / notifier_is_usable）全部关闭
#include "config.h"
#include "forward/queue.hpp"   // C3：用真实 Ring 验证“零上限 → 不入队”

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/stat.h>

#if defined(_WIN32)
#include <direct.h>
#endif

static int g_fail = 0;
static int g_cases = 0;

#define CHECK(cond, fmt, ...)                                                     \
    do {                                                                          \
        ++g_cases;                                                                \
        if (!(cond)) {                                                            \
            ++g_fail;                                                             \
            printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__);              \
        }                                                                         \
    } while (0)

static std::string g_dir;
static std::string g_notifier;
static std::string g_json;

static void ensure_dir(const std::string& d) {
#if defined(_WIN32)
    _mkdir(d.c_str());
#else
    mkdir(d.c_str(), 0755);
#endif
}

static void write_raw(const std::string& p, const void* data, size_t len) {
    FILE* f = fopen(p.c_str(), "wb");
    if (!f) {
        printf("  FAIL: 无法写入 %s\n", p.c_str());
        ++g_fail;
        return;
    }
    if (len) fwrite(data, 1, len, f);
    fclose(f);
}

static void write_str(const std::string& p, const std::string& s) {
    write_raw(p, s.data(), s.size());
}

static void reset() {
    remove(g_notifier.c_str());
    remove(g_json.c_str());
}

// 用同一个 notifier.txt 路径 + 单个 JSON 模板，避免命中真实设备路径
static pf::Config load() {
    std::string pat = g_json;   // 模板无 %s：直接使用
    const char* pats[1] = {pat.c_str()};
    const pf::ConfigPaths paths{g_notifier.c_str(), pats, 1};
    return pf::load_config("pkg", &paths);
}

// 生成一个“合法前缀 + 空格填充”的 JSON，长度精确为 size
static std::string padded(const std::string& prefix, size_t size) {
    std::string s = prefix;
    if (s.size() < size) s.append(size - s.size(), ' ');
    s.push_back('\n');
    if (s.size() > size) s.resize(size);
    return s;
}

static const char* kValidBody =
    "{\"enable\": true, \"packetNotifier\": \"http://192.168.1.10:4693\", "
    "\"protocol\": \"ura\", \"requests\": true, \"responses\": true, "
    "\"maxBytes\": 8388608, \"timeoutMs\": 3000, \"logFirst\": 4, \"verify\": false}";

int main(int argc, char** argv) {
    g_dir = (argc > 1) ? argv[1] : "cfg_host_tmp";
    ensure_dir(g_dir);
    g_notifier = g_dir + "/notifier.txt";
    g_json = g_dir + "/pf.json";

    printf("B1 CONFIG BOUNDARY (host) :: workdir=%s\n", g_dir.c_str());
    reset();

    // ---------------------------------------------------------------- A 合法回归
    printf("[A] 合法配置回归（backend 镜像格式）\n");
    {
        write_str(g_json, kValidBody);
        const pf::Config c = load();
        CHECK(c.enable, "enable 应为 true");
        CHECK(strcmp(c.notifier, "http://192.168.1.10:4693") == 0, "notifier=%s", c.notifier);
        CHECK(strcmp(c.protocol, "ura") == 0, "protocol=%s", c.protocol);
        CHECK(c.requests && c.responses, "requests/responses 应为 true");
        CHECK(c.max_bytes == 8388608u, "maxBytes=%u", c.max_bytes);
        CHECK(c.timeout_ms == 3000u, "timeoutMs=%u", c.timeout_ms);
        CHECK(c.log_first == 4, "logFirst=%d", c.log_first);
        CHECK(!c.verify, "verify 应为 false");
        CHECK(c.error == pf::ConfigError::none, "error 应为 none，实际 %s",
              pf::config_error_name(c.error));
        CHECK(pf::notifier_is_usable(c), "应 usable");
        printf("      notifier=%s timeout=%u max=%u logFirst=%d error=%s usable=%d\n", c.notifier,
               c.timeout_ms, c.max_bytes, c.log_first, pf::config_error_name(c.error),
               pf::notifier_is_usable(c) ? 1 : 0);
    }

    // A2: cfgtest [4] 的原始 JSON（保证设备测试的期望在主机上也成立）
    printf("[A2] cfgtest [4] 回归（字段齐全 + queueDepth 兼容字段）\n");
    {
        reset();
        write_str(g_json,
                  "{\"enable\": true, \"packetNotifier\": \"http://192.168.1.50:4693\", "
                  "\"protocol\": \"v1\", \"requests\": false, \"responses\": true, "
                  "\"maxBytes\": 1048576, \"queueDepth\": 8, \"timeoutMs\": 3000, "
                  "\"logFirst\": 4, \"verify\": true}");
        const pf::Config c = load();
        CHECK(c.enable, "cfgtest[4]: enable");
        CHECK(strcmp(c.notifier, "http://192.168.1.50:4693") == 0, "cfgtest[4]: notifier=%s", c.notifier);
        CHECK(strcmp(c.protocol, "v1") == 0, "cfgtest[4]: protocol=%s", c.protocol);
        CHECK(!c.requests && c.responses, "cfgtest[4]: requests/responses");
        CHECK(c.max_bytes == 1048576u, "cfgtest[4]: maxBytes=%u", c.max_bytes);
        CHECK(c.queue_depth == 8u, "cfgtest[4]: queueDepth=%u（兼容字段仍被解析）", c.queue_depth);
        CHECK(c.timeout_ms == 3000u, "cfgtest[4]: timeoutMs=%u", c.timeout_ms);
        CHECK(c.log_first == 4, "cfgtest[4]: logFirst=%d", c.log_first);
        CHECK(c.verify, "cfgtest[4]: verify");
        CHECK(c.error == pf::ConfigError::none, "cfgtest[4]: error 应为 none");
    }

    // ---------------------------------------------------------------- B timeoutMs
    printf("[B] timeoutMs 边界\n");
    {
        struct Case { const char* raw; uint32_t want; const char* name; };
        const Case cases[] = {
            {"3000", 3000, "normal"},
            {"0", 0, "zero(kept)"},
            {"1", 1, "min-positive"},
            {"60000", 60000, "max"},
            {"60001", 60000, "over-max->clamp"},
            {"99999999999999999999", 60000, "overflow->clamp"},
            {"9223372036854775807", 60000, "int64-max->clamp"},
            {"-5", 5000, "negative->default"},
            {"-9223372036854775808", 5000, "negative-overflow->default"},
            {"\"abc\"", 5000, "not-a-number->default"},
            {"\"3000abc\"", 5000, "trailing-junk->default"},
            {"1.5", 5000, "float->default"},
        };
        for (const Case& k : cases) {
            std::string body = std::string("{\"enable\":true,\"packetNotifier\":") +
                               "\"http://1.2.3.4:4693\",\"timeoutMs\":" + k.raw + "}";
            write_str(g_json, body);
            const pf::Config c = load();
            CHECK(c.timeout_ms == k.want, "%s: timeoutMs=%u 期望 %u", k.name, c.timeout_ms, k.want);
            CHECK(c.enable, "%s: 单项非法不得回退整份配置（enable 应仍为 true）", k.name);
            printf("      %-28s raw=%-22s -> %u\n", k.name, k.raw, c.timeout_ms);
        }
        // 缺失
        write_str(g_json, "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\"}");
        CHECK(load().timeout_ms == 5000u, "缺省应为 5000");
    }

    // ---------------------------------------------------------------- C maxBytes
    printf("[C] maxBytes 边界（B.1.1：缺失 vs 显式 0 vs 非法）\n");
    {
        // valid=true：配置有效，max_bytes 应为 want
        // valid=false：非法值 → 整份配置被拒（enable=false, error=bad_max_bytes, max_bytes=0）
        struct Case { const char* raw; uint32_t want; bool valid; const char* name; };
        const Case cases[] = {
            {"0", 0, true, "explicit-zero(kept)"},
            {"1", 1, true, "min-positive"},
            {"1048576", 1048576, true, "normal(1MiB)"},
            {"8388608", 8388608, true, "max(8MiB)"},
            {"8388609", 8388608, true, "over-max->clamp"},
            {"9223372036854775807", 8388608, true, "int64-max->clamp"},
            {"-1", 0, false, "negative->invalid"},
            {"-9223372036854775808", 0, false, "int64-min->invalid"},
            {"\"abc\"", 0, false, "not-a-number->invalid"},
            {"\"8388608abc\"", 0, false, "trailing-junk->invalid"},
            {"1.5", 0, false, "float->invalid"},
            {"99999999999999999999", 0, false, "overflow(int64)->invalid"},
        };
        for (const Case& k : cases) {
            std::string body = std::string("{\"enable\":true,\"packetNotifier\":") +
                               "\"http://1.2.3.4:4693\",\"maxBytes\":" + k.raw + "}";
            write_str(g_json, body);
            const pf::Config c = load();
            CHECK(c.max_bytes == k.want, "%s: maxBytes=%u 期望 %u", k.name, c.max_bytes, k.want);
            if (k.valid) {
                CHECK(c.enable, "%s: 合法值不得使整份配置无效", k.name);
                CHECK(c.error == pf::ConfigError::none, "%s: error 应为 none，实际 %s", k.name,
                      pf::config_error_name(c.error));
            } else {
                CHECK(!c.enable, "%s: 非法值必须使整份配置无效（enable=false）", k.name);
                CHECK(c.error == pf::ConfigError::bad_max_bytes, "%s: error 应为 bad_max_bytes，实际 %s",
                      k.name, pf::config_error_name(c.error));
                CHECK(c.notifier[0] == 0, "%s: 被拒时不得保留 notifier", k.name);
                CHECK(!pf::notifier_is_usable(c), "%s: 被拒时闸门必须关闭", k.name);
            }
            printf("      %-24s raw=%-22s -> max=%-8u enable=%d err=%s\n", k.name, k.raw, c.max_bytes,
                   c.enable ? 1 : 0, pf::config_error_name(c.error));
        }
        // 字段缺失 → 默认 8388608（与显式 0 严格区分）
        write_str(g_json, "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\"}");
        {
            const pf::Config c = load();
            CHECK(c.max_bytes == pf::kMaxBytesDefault, "缺省应为 kMaxBytesDefault=%u，实际 %u",
                  pf::kMaxBytesDefault, c.max_bytes);
            CHECK(c.max_bytes == 8388608u, "缺省应为 8388608");
            CHECK(c.error == pf::ConfigError::none && c.enable, "缺省不得被当成非法");
        }
        // 结构体自身默认值也是 8388608（未经过 load_config 时）
        {
            const pf::Config fresh;
            CHECK(fresh.max_bytes == pf::kMaxBytesDefault, "Config{} 默认应为 8388608");
            CHECK(fresh.error == pf::ConfigError::none, "Config{} error 应为 none");
        }
    }

    // ---------------------------------------------- C2 显式零值的持久性与不被覆盖
    printf("[C2] 显式零值：多次加载 / 不被默认值或其他分支覆盖\n");
    {
        const std::string zero_body =
            "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"maxBytes\":0}";
        write_str(g_json, zero_body);
        const pf::Config c1 = load();
        const pf::Config c2 = load();
        CHECK(c1.max_bytes == 0u && c2.max_bytes == 0u, "重复加载必须两次都是 0（实际 %u/%u）",
              c1.max_bytes, c2.max_bytes);
        CHECK(c1.error == pf::ConfigError::none, "显式 0 不是错误（error=%s）",
              pf::config_error_name(c1.error));
        CHECK(c1.enable, "显式 0 不改变 enable");
        CHECK(pf::notifier_is_usable(c1), "显式 0 不改变 notifier 闸门（仅限制 payload）");

        // 再次逐字段解析：零值不得被“其它键的默认值逻辑”改写
        const std::string zero_with_all =
            "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"protocol\":\"ura\","
            "\"requests\":true,\"responses\":true,\"maxBytes\":0,\"queueDepth\":8,"
            "\"timeoutMs\":3000,\"logFirst\":4,\"verify\":false}";
        write_str(g_json, zero_with_all);
        {
            const pf::Config c = load();
            CHECK(c.max_bytes == 0u, "全字段配置下的 0 必须保留（实际 %u）", c.max_bytes);
            CHECK(c.timeout_ms == 3000u && c.log_first == 4, "其它字段不受影响");
        }

        // notifier.txt 分支（第 0 顺位）命中时其余字段取默认（既有契约）→ maxBytes 为默认值
        // 生产环境该文件不可读（SELinux），故此路径不构成“零值被覆盖”的实际风险路径
        write_str(g_notifier, "http://192.168.1.18:4693\n");
        {
            const pf::Config c = load();
            CHECK(c.max_bytes == 8388608u, "notifier.txt 分支应为默认 maxBytes（既有契约）");
            printf("      notifier.txt 分支 -> maxBytes=%u（命中即停，不读 JSON）\n", c.max_bytes);
        }
        reset();
    }

    // ------------------------------------------- C3 零值 → 实际发送限制（路径级）
    printf("[C3] 零上限 → 发送路径不产生 payload（生产判定式 + 真实 Ring）\n");
    {
        // 生产代码（jni/main_zygisk.cpp:175，本阶段不可修改）的判定式：
        //     if (n > g_cfg.max_bytes) { return; }
        auto forward_gate = [](uint32_t n, uint32_t max_bytes) { return !(n > max_bytes); };

        write_str(g_json,
                  "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\",\"maxBytes\":0}");
        const pf::Config z = load();
        const uint32_t sizes[] = {1, 88, 439, 65536, 1358248, 2097152, 4194304, 8388608};
        for (uint32_t n : sizes) {
            CHECK(!forward_gate(n, z.max_bytes), "零上限下 n=%u 不得进入转发", n);
        }

        // 用真实 pf::Ring 复现 record() 的“先判闸门、再入队”顺序，证明零上限下队列始终为空
        pf::Ring* ring = new pf::Ring();
        static uint8_t buf[4096];
        uint32_t pushed = 0;
        for (uint32_t n : sizes) {
            if (n > sizeof(buf)) continue;
            if (!forward_gate(n, z.max_bytes)) continue;   // record() 的早退（同一判定式）
            memset(buf, 0xAB, n);
            if (ring->push_ex(pf::DIR_REQ, 1, nullptr, 0, 0, n, buf, n) == pf::PushResult::ok) ++pushed;
        }
        pf::Item meta{};
        uint32_t out_len = 0;
        static uint8_t out[pf::kSlotBytes];
        const bool any = ring->pop(meta, out, sizeof(out), &out_len);
        CHECK(pushed == 0, "零上限下入队次数应为 0，实际 %u", pushed);
        CHECK(!any, "零上限下队列必须为空");
        CHECK(ring->dropped() == 0, "零上限是主动拦截，不是丢弃（drop 应为 0）");
        delete ring;

        // 反向对照：默认上限下同样的 payload 必须放行（避免“一律不放行”的假修复）
        write_str(g_json, "{\"enable\":true,\"packetNotifier\":\"http://1.2.3.4:4693\"}");
        const pf::Config d = load();
        CHECK(forward_gate(439, d.max_bytes), "默认上限下 439 B 应放行");
        CHECK(forward_gate(1358248, d.max_bytes), "默认上限下 1,358,248 B 应放行");
        printf("      zero: gate(439)=0 gate(2MiB)=0 ; default: gate(1358248)=1\n");
    }

    // ---------------------------------------------------------------- D 文件大小
    printf("[D] 配置文件大小（kConfigBytesMax=131072）\n");
    {
        const size_t kMax = pf::kConfigBytesMax;
        const std::string prefix = "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:4693\"}";

        // 1 KiB
        write_str(g_json, padded(prefix, 1024));
        {
            const pf::Config c = load();
            CHECK(c.enable && c.error == pf::ConfigError::none, "1 KiB 应有效");
            printf("      %-10s -> enable=%d error=%s\n", "1024", c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
        }
        // 恰好 kMax-1
        write_str(g_json, padded(prefix, kMax - 1));
        {
            const pf::Config c = load();
            CHECK(c.enable && c.error == pf::ConfigError::none, "kMax-1 应有效");
            printf("      %-10zu -> enable=%d error=%s\n", kMax - 1, c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
        }
        // 恰好 128 KiB
        write_str(g_json, padded(prefix, kMax));
        {
            const pf::Config c = load();
            CHECK(c.error == pf::ConfigError::none, "恰好 128 KiB 应未超限（error=%s）",
                  pf::config_error_name(c.error));
            CHECK(c.enable, "恰好 128 KiB 且内容有效 → enable 应为 true");
            printf("      %-10zu -> enable=%d error=%s\n", kMax, c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
        }
        // 超过 1 字节（合法前缀 + 超长填充）
        write_str(g_json, padded(prefix, kMax + 1));
        {
            const pf::Config c = load();
            CHECK(c.error == pf::ConfigError::too_large, "kMax+1 应判 too_large，实际 %s",
                  pf::config_error_name(c.error));
            CHECK(!c.enable, "超限配置必须 enable=false（即使前缀写了 enable:true）");
            CHECK(c.notifier[0] == 0, "超限配置不得保留 notifier");
            CHECK(!pf::notifier_is_usable(c), "超限配置闸门必须关闭");
            printf("      %-10zu -> enable=%d notifier=\"%s\" error=%s\n", kMax + 1,
                   c.enable ? 1 : 0, c.notifier, pf::config_error_name(c.error));
        }
        // 256 KiB
        write_str(g_json, padded(prefix, 256 * 1024));
        {
            const pf::Config c = load();
            CHECK(c.error == pf::ConfigError::too_large && !c.enable, "256 KiB 应判无效");
            printf("      %-10d -> enable=%d error=%s\n", 256 * 1024, c.enable ? 1 : 0,
                   pf::config_error_name(c.error));
        }
    }

    // ---------------------------------------------------------------- E notifier 字符集
    printf("[E] notifier 字符集（0x21..0x7E）\n");
    {
        struct Case { const char* raw_json_value; bool want_kept; const char* name; };
        const Case cases[] = {
            {"\"http://1.2.3.4:4693\"", true, "ipv4"},
            {"\"http://[::1]:4693\"", true, "ipv6-bracket"},
            {"\"http://1.2.3.4:4693/path?x=1\"", true, "path-query"},
            {"\"http://1.2.3.4:4693\r\nX: 1\"", false, "crlf-injection"},
            {"\"http://1.2.3.4:4693 x\"", false, "space"},
            {"\"http://1.2.3.4:4693\t\"", false, "tab"},
            {"\"http://1.2.3.4:4693\xC3\xA9\"", false, "non-ascii"},
            {"\"http://1.2.3.4:4693\\r\\nX-Injected-1\"", true, "literal-backslash-escape"},
        };
        for (const Case& k : cases) {
            std::string body = std::string("{\"enable\":true,\"packetNotifier\":") + k.raw_json_value + "}";
            write_str(g_json, body);
            const pf::Config c = load();
            const bool kept = c.notifier[0] != 0;
            CHECK(kept == k.want_kept, "%s: kept=%d 期望 %d", k.name, kept ? 1 : 0,
                  k.want_kept ? 1 : 0);
            if (!k.want_kept) {
                CHECK(c.error == pf::ConfigError::bad_notifier, "%s: error 应为 bad_notifier", k.name);
                CHECK(!pf::notifier_is_usable(c), "%s: 闸门必须关闭", k.name);
            } else {
                CHECK(c.error == pf::ConfigError::none, "%s: error 应为 none", k.name);
                CHECK(pf::notifier_is_usable(c), "%s: 应 usable", k.name);
            }
            printf("      %-16s kept=%d error=%-18s\n", k.name, kept ? 1 : 0,
                   pf::config_error_name(c.error));
        }
        // 空 notifier（enable=true）：不是 charset 错误，但闸门关闭
        write_str(g_json, "{\"enable\":true,\"packetNotifier\":\"\"}");
        {
            const pf::Config c = load();
            CHECK(c.error == pf::ConfigError::none, "空 notifier 不应记为 charset 错误");
            CHECK(!pf::notifier_is_usable(c), "空 notifier 闸门必须关闭");
        }
    }

    // ---------------------------------------------------------------- F notifier.txt
    printf("[F] notifier.txt（第 0 顺位）\n");
    {
        reset();
        write_str(g_notifier, "http://192.168.1.18:4693\n");
        {
            const pf::Config c = load();
            CHECK(c.enable && c.error == pf::ConfigError::none, "有效 notifier.txt 应采纳");
            CHECK(strcmp(c.notifier, "http://192.168.1.18:4693") == 0, "notifier=%s", c.notifier);
            CHECK(c.timeout_ms == 5000u, "notifier.txt 分支应为默认 timeout");
        }
        // 行尾空格仍被现有 trim 逻辑去掉 → 采纳
        write_str(g_notifier, "http://1.2.3.4:1   \n");
        CHECK(strcmp(load().notifier, "http://1.2.3.4:1") == 0, "行尾空格应被 trim 后采纳");
        // 行尾 TAB 不会被 trim → 字符集校验拒绝 → 不采纳（回落到无 JSON ⇒ idle）
        write_str(g_notifier, "http://1.2.3.4:1\t\n");
        {
            const pf::Config c = load();
            CHECK(!c.enable, "含 TAB 的 notifier.txt 不得采纳");
            CHECK(c.notifier[0] == 0, "含 TAB 时 notifier 应为空");
        }
        // 注入尝试（CR 后接伪头）
        write_str(g_notifier, "http://1.2.3.4:1\rX: 1\n");
        CHECK(!load().enable, "含 CR 的 notifier.txt 不得采纳");
        reset();
    }

    // ---------------------------------------------------------------- G 类型/缺失/未知/多错
    printf("[G] 非法类型 / 缺失 / 未知 / 多字段同时非法\n");
    {
        // 数字代替布尔 → 取默认 false
        write_str(g_json, "{\"enable\": 1, \"packetNotifier\": \"http://1.2.3.4:1\"}");
        CHECK(!load().enable, "enable 为数字时应取默认 false");
        // 字符串代替布尔 → 默认
        write_str(g_json, "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1\", \"requests\": \"yes\"}");
        CHECK(load().requests, "requests 非法类型应回落默认 true");
        // 缺失全部字段 → 默认且不启用
        write_str(g_json, "{}");
        {
            const pf::Config c = load();
            CHECK(!c.enable && c.timeout_ms == 5000u && c.max_bytes == 8388608u &&
                      c.log_first == 8 && c.error == pf::ConfigError::none,
                  "空对象应全取默认");
        }
        // 未知字段：忽略，已知字段照常
        write_str(g_json,
                  "{\"unknown\": 123, \"enable\": true, "
                  "\"packetNotifier\": \"http://1.2.3.4:1\", \"future\": {\"a\": 1}}");
        {
            const pf::Config c = load();
            CHECK(c.enable && strcmp(c.notifier, "http://1.2.3.4:1") == 0, "未知字段不应影响已知字段");
        }
        // 多字段同时非法（A）：数值类各自回默认/钳制，notifier 非法导致闸门关闭；
        // maxBytes 显式 0 是**合法**值，必须保留为 0（不得回默认）
        write_str(g_json,
                  "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1 x\", "
                  "\"timeoutMs\": -5, \"maxBytes\": 0, \"logFirst\": -3, \"queueDepth\": -2}");
        {
            const pf::Config c = load();
            CHECK(c.timeout_ms == 5000u, "多错A: timeout 应回默认");
            CHECK(c.max_bytes == 0u, "多错A: 显式 maxBytes:0 必须保留为 0（实际 %u）", c.max_bytes);
            CHECK(c.log_first == 8, "多错A: logFirst 应回默认");
            CHECK(c.queue_depth == 32u, "多错A: queueDepth 应回默认（兼容字段）");
            CHECK(c.notifier[0] == 0 && c.error == pf::ConfigError::bad_notifier,
                  "多错A: notifier 应被清空并记 bad_notifier");
            CHECK(c.enable, "多错A: enable 仍为 true（单项非法不回退整份），但闸门关闭");
            CHECK(!pf::notifier_is_usable(c), "多错A: 闸门必须关闭");
            printf("      multi-A -> enable=%d timeout=%u max=%u logFirst=%d err=%s usable=%d\n",
                   c.enable ? 1 : 0, c.timeout_ms, c.max_bytes, c.log_first,
                   pf::config_error_name(c.error), pf::notifier_is_usable(c) ? 1 : 0);
        }

        // 多字段同时非法（B）：maxBytes 非法优先 → 整份无效（enable=false），
        // 且不得因其它字段而回落成 8 MiB
        write_str(g_json,
                  "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1 x\", "
                  "\"timeoutMs\": -5, \"maxBytes\": -1, \"logFirst\": -3}");
        {
            const pf::Config c = load();
            CHECK(!c.enable, "多错B: maxBytes 非法必须使整份配置无效");
            CHECK(c.error == pf::ConfigError::bad_max_bytes, "多错B: error 应为 bad_max_bytes，实际 %s",
                  pf::config_error_name(c.error));
            CHECK(c.max_bytes == 0u, "多错B: 被拒时 max_bytes 应为 0（不得是 8 MiB），实际 %u",
                  c.max_bytes);
            CHECK(c.notifier[0] == 0, "多错B: 被拒时不得保留 notifier");
            printf("      multi-B -> enable=%d timeout=%u max=%u err=%s\n", c.enable ? 1 : 0,
                   c.timeout_ms, c.max_bytes, pf::config_error_name(c.error));
        }
    }

    // ---------------------------------------------------------------- H 闸门 == 不装 Hook
    printf("[H] 整份无效 ⇒ 生产闸门全部关闭（main_zygisk 的启动条件）\n");
    {
        // main 的三道门：!enable → idle；!notifier[0] → idle；!notifier_is_usable → idle
        write_str(g_json, padded("{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1\"}",
                                 pf::kConfigBytesMax + 1));
        {
            const pf::Config c = load();
            const bool would_start = c.enable && c.notifier[0] && pf::notifier_is_usable(c);
            CHECK(!would_start, "超限配置不得通过启动闸门");
            printf("      too-large   enable=%d notifier-empty=%d usable=%d -> start=%d\n",
                   c.enable ? 1 : 0, c.notifier[0] ? 0 : 1, pf::notifier_is_usable(c) ? 1 : 0,
                   would_start ? 1 : 0);
        }
        write_str(g_json, "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1\\nX: 1\"}");
        {
            const pf::Config c = load();
            const bool would_start = c.enable && c.notifier[0] && pf::notifier_is_usable(c);
            CHECK(!would_start, "notifier 非法不得通过启动闸门");
            printf("      bad-notifier enable=%d notifier-empty=%d usable=%d -> start=%d\n",
                   c.enable ? 1 : 0, c.notifier[0] ? 0 : 1, pf::notifier_is_usable(c) ? 1 : 0,
                   would_start ? 1 : 0);
        }
        // B.1.1：maxBytes 非法 → 整份无效 → 不启动
        write_str(g_json, "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1\", \"maxBytes\": -1}");
        {
            const pf::Config c = load();
            const bool would_start = c.enable && c.notifier[0] && pf::notifier_is_usable(c);
            CHECK(!would_start && !c.enable, "maxBytes 非法不得通过启动闸门");
            CHECK(c.error == pf::ConfigError::bad_max_bytes, "maxBytes 非法应记 bad_max_bytes");
            printf("      bad-maxBytes enable=%d usable=%d -> start=%d\n", c.enable ? 1 : 0,
                   pf::notifier_is_usable(c) ? 1 : 0, would_start ? 1 : 0);
        }
        // B.1.1：maxBytes 显式 0 → 配置有效（会装 Hook），但 payload 全被拦（见 C3）
        write_str(g_json, "{\"enable\": true, \"packetNotifier\": \"http://1.2.3.4:1\", \"maxBytes\": 0}");
        {
            const pf::Config c = load();
            const bool would_start = c.enable && c.notifier[0] && pf::notifier_is_usable(c);
            CHECK(would_start, "显式 0 仍属有效配置（Hook 会安装，数据不转发）");
            CHECK(c.max_bytes == 0u, "显式 0 必须保留");
            printf("      zero-limit enable=%d max=%u -> start=%d (payload blocked by C3)\n",
                   c.enable ? 1 : 0, c.max_bytes, would_start ? 1 : 0);
        }
        // 合法配置必须能通过闸门（避免“一律不启动”的假修复）
        write_str(g_json, kValidBody);
        {
            const pf::Config c = load();
            const bool would_start = c.enable && c.notifier[0] && pf::notifier_is_usable(c);
            CHECK(would_start, "合法配置必须通过启动闸门");
        }
    }

    reset();
    printf("\nB1 CONFIG BOUNDARY: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B1 CONFIG HOST TEST PASS\n");
        return 0;
    }
    printf("B1 CONFIG HOST TEST FAIL\n");
    return 1;
}
