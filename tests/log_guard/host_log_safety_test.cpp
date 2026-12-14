// Phase B.5 · 日志安全与死代码的源码不变量测试（主机）
//
// 为什么是“源码不变量”而不是运行时测试：
//   `record()` / `sender_thread()` 是 `main_zygisk.cpp` 内的 static 函数，依赖 Zygisk/JNI/
//   libil2cpp，无法在主机链接运行；因此本测试对**生产源码**做结构化断言（去注释后匹配），
//   任何“把 payload 写回日志 / 恢复常量字段 / 让死代码复活”的改动都会让它失败。
//   动态端到端证据（设备 logcat 计数）列为 Phase E，未在此声称。
//
// 用法: host_log_safety_test [path/to/main_zygisk.cpp]
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_fail = 0;
static int g_cases = 0;

#define CHECK(cond, fmt, ...)                                            \
    do {                                                                 \
        ++g_cases;                                                       \
        if (!(cond)) {                                                   \
            ++g_fail;                                                    \
            printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__);     \
        }                                                                \
    } while (0)

// 去掉 // 与 /* */ 注释（保留字符串字面量），避免注释里提到旧字段名造成误报。
static std::string strip_comments(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    bool in_str = false;
    char quote = 0;
    for (size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        if (in_str) {
            out.push_back(c);
            if (c == '\\' && i + 1 < src.size()) {
                out.push_back(src[++i]);
            } else if (c == quote) {
                in_str = false;
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            in_str = true;
            quote = c;
            out.push_back(c);
            continue;
        }
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
            if (i < src.size()) out.push_back('\n');
            continue;
        }
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            ++i;
            out.push_back(' ');
            continue;
        }
        out.push_back(c);
    }
    return out;
}

static bool has(const std::string& hay, const char* needle) {
    return hay.find(needle) != std::string::npos;
}

static bool read_file(const char* path, std::string* out) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    char buf[8192];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) out->append(buf, n);
    fclose(f);
    return true;
}

int main(int argc, char** argv) {
    const char* path = (argc > 1) ? argv[1] : "jni/main_zygisk.cpp";
    std::string raw;
    if (!read_file(path, &raw)) {
        printf("  FAIL: 无法读取 %s\n", path);
        return 2;
    }
    const std::string src = strip_comments(raw);
    printf("B5 LOG SAFETY (source invariants) :: %s (%zu bytes raw, %zu stripped)\n", path,
           raw.size(), src.size());

    // ---------------------------------------------------------------- F-09
    printf("[1] F-09：日志不含 payload\n");
    CHECK(!has(src, "head="), "日志格式里仍有 head= 字段");
    CHECK(!has(src, "memcpy(head"), "仍把 payload 拷进日志缓冲");
    CHECK(!has(src, "char head["), "仍有 payload 日志缓冲");
    CHECK(has(src, "\"evt%s seq=%u tid=%u len=%u push=%d id=%s\""),
          "evt 日志格式应为元数据（方向/seq/tid/len/push/id）");
    // 两条路径都经过同一个 record()（单点日志 → 覆盖请求与响应）
    CHECK(has(src, "record(pf::DIR_REQ, request_data,"), "缺少请求方向 record() 调用");
    CHECK(has(src, "record(pf::DIR_RESP, out,"), "缺少响应方向 record() 调用");
    // record() 的日志实参不应再出现 payload 指针 `p`
    const size_t rec = src.find("void record(");
    CHECK(rec != std::string::npos, "未找到 record()");
    if (rec != std::string::npos) {
        const size_t logi = src.find("LOGI(\"evt%s", rec);
        CHECK(logi != std::string::npos, "record() 内未找到 evt 日志");
        if (logi != std::string::npos) {
            const size_t end = src.find(')', logi);
            const std::string call = src.substr(logi, end - logi);
            CHECK(!has(call, ", p)") && !has(call, "p,"), "evt 日志实参仍包含 payload 指针 p");
            printf("      evt 日志调用: %s\n", call.c_str());
        }
    }

    // ---------------------------------------------------------------- F-08
    printf("[2] F-08：VERIFY 行不再有常量字段\n");
    CHECK(!has(src, "returned_is_orig"), "仍存在 returned_is_orig");
    CHECK(has(src, "VERIFY req  in_len=%u in_same=%d in_hash=%016llx"),
          "VERIFY req 格式不符");
    CHECK(has(src, "VERIFY resp frame_len=%u frame_same=%d frame_hash=%016llx"),
          "VERIFY resp 格式不符");
    CHECK(has(src, "in_hash == in_hash2"), "req 的 in_same 必须是真实比较");
    CHECK(has(src, "frame_hash == frame_hash2"), "resp 的 frame_same 必须是真实比较");

    // ---------------------------------------------------------------- F-20 / B-N1
    printf("[3] F-20 / B-N1：死代码已删除\n");
    CHECK(!has(src, "pf_trace"), "pf_trace 仍存在");
    CHECK(!has(src, "pf_start"), "pf_start 仍存在");
    CHECK(!has(src, "g_protection_degraded"), "g_protection_degraded 仍存在");
    // 构造函数自启动路径必须保留（x86 payload 的真实入口）
    CHECK(has(src, "pf_payload_ctor"), "pf_payload_ctor 不得被删除");

    // ---------------------------------------------------------------- F-27
    printf("[4] F-27：maps 读 magic 前校验可读\n");
    CHECK(has(src, "m.perms[0] != 'r'"), "缺少 perms 可读性检查");
    CHECK(has(src, "(m.end - m.begin) < 4"), "缺少最小长度检查");

    // ---------------------------------------------------------------- N-03
    printf("[5] N-03：v1 头 snprintf 返回值检查\n");
    CHECK(has(src, "hn <= 0 || static_cast<size_t>(hn) >= sizeof(hdrs)"), "缺少截断检查");
    CHECK(has(src, "event skipped without sending") || has(src, "header truncated"),
          "缺少截断告警");

    // ---------------------------------------------------------------- N-03 边界算术
    printf("[6] N-03：最坏长度与 snprintf 边界语义\n");
    {
        // 与生产完全相同的格式串与“最坏合法取值”
        char hdrs[320] = {0};
        const int hn = snprintf(
            hdrs, sizeof(hdrs),
            "X-Cap-Version: 1\r\nX-Cap-Direction: %s\r\nX-Cap-Event-Id: %08x-%llu-%u-%s\r\n"
            "X-Cap-Seq: %llu\r\nX-Cap-Time-Ms: %llu\r\nX-Cap-Frame-Len: %u\r\n"
            "X-Cap-Abi: arm64-v8a\r\n%s%s",
            "response", 0xffffffffu,
            static_cast<unsigned long long>(UINT64_MAX), static_cast<uint32_t>(UINT32_MAX), "rsp",
            static_cast<unsigned long long>(UINT64_MAX),
            static_cast<unsigned long long>(UINT64_MAX), static_cast<uint32_t>(UINT32_MAX),
            "X-Cap-Pair-Id: ", "0123456789abcdef");
        CHECK(hn > 0 && static_cast<size_t>(hn) < sizeof(hdrs),
              "最坏合法长度 %d 必须 < 320（否则正常事件会被拒发）", hn);
        printf("      worst-case header len = %d / buffer 320 (headroom %zu)\n", hn,
               sizeof(hdrs) - static_cast<size_t>(hn));
        // snprintf 语义：返回“本应写入的长度”（不含 NUL）
        char small[8];
        const int need = snprintf(small, sizeof(small), "%s", "0123456789");
        CHECK(need == 10, "snprintf 返回值应为 10，实际 %d", need);
        CHECK(static_cast<size_t>(need) >= sizeof(small), "8 字节缓冲必须判为截断");
        char exact[11];
        const int fit = snprintf(exact, sizeof(exact), "%s", "0123456789");
        CHECK(fit == 10 && static_cast<size_t>(fit) < sizeof(exact), "11 字节缓冲应刚好容纳");
        char tight[10];
        const int tight_n = snprintf(tight, sizeof(tight), "%s", "0123456789");
        CHECK(tight_n == 10 && static_cast<size_t>(tight_n) >= sizeof(tight),
              "恰好等于缓冲大小时必须判为截断（>= size）");
    }

    printf("\nB5 LOG SAFETY: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B5 LOG SAFETY TEST PASS\n");
        return 0;
    }
    printf("B5 LOG SAFETY TEST FAIL\n");
    return 1;
}
