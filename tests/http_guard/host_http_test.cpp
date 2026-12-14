// Phase B.4 · HTTP 边界主机测试（链接**生产** jni/forward/http.cpp）
//
// 做法：
//   * tests/http_guard/stub/ 提供 <arpa/inet.h>/<sys/socket.h>/<netinet/in.h>/<sys/time.h>/<android/log.h>
//     的替身（winsock2 提供类型与 inet_pton），并把 socket/connect/send/recv/setsockopt
//     重定向到本文件里的 mock —— 因此**不会产生任何真实网络连接**。
//   * 通过 `-DPF_TEST_HTTP_INTERNALS` 暴露 parse_status_line / parse_url（生产构建不编译）。
//
// 用法:
//   host_http_test                 # 全量用例
//   host_http_test status_guard    # 只跑 F-19 的“长度契约 + 保护页”用例（含修复前对照）
#include "forward/http.h"
#include "forward/delivery.h"

#include <sys/socket.h>   // stub → winsock2 + mock 宏
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>      // VirtualAlloc/VirtualProtect（保护页）

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// B.4：http.cpp 内 #ifdef PF_TEST_HTTP_INTERNALS 暴露的纯函数
namespace pf {
namespace test {
bool parse_status_line_for_test(const char* buf, size_t len, int* status);
bool parse_url_for_test(const char* url, char* host, size_t host_cap, int* port, char* base_path,
                        size_t base_cap, bool* ipv6);
}  // namespace test
}  // namespace pf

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

// ---------------------------------------------------------------------------
// mock socket 层
// ---------------------------------------------------------------------------
static int g_socket_calls = 0;
static int g_connect_calls = 0;
static std::string g_ep;      // 连接目标（"1.2.3.4:4693" / "[::1]:4693"）
static std::string g_sent;    // 实际写出的字节
static std::string g_resp;    // 预置响应
static size_t g_resp_off = 0;
static int g_recv_chunk = 0;  // >0：每次 recv 最多返回这么多字节（模拟 TCP 分段）
static int g_send_limit = -1; // >=0：发送到该字节数后失败
static int g_connect_ok = 0;  // 1 = 连接成功
static int g_fd = 100;

extern "C" {
int pf_mock_socket(int, int, int) {
    ++g_socket_calls;
    return ++g_fd;
}

int pf_mock_connect(int fd, const struct sockaddr* sa, int) {
    (void)fd;
    ++g_connect_calls;
    char ip[64] = {0};
    int port = 0;
    if (sa->sa_family == AF_INET) {
        auto* s4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip));
        port = ntohs(s4->sin_port);
        g_ep = std::string(ip) + ":" + std::to_string(port);
    } else if (sa->sa_family == AF_INET6) {
        auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip));
        port = ntohs(s6->sin6_port);
        g_ep = std::string("[") + ip + "]:" + std::to_string(port);
    } else {
        g_ep = "?";
    }
    return g_connect_ok ? 0 : -1;
}

long long pf_mock_send(int, const void* buf, size_t len, int) {
    if (g_send_limit >= 0) {
        if (g_sent.size() >= static_cast<size_t>(g_send_limit)) {
            errno = EIO;
            return -1;
        }
        const size_t room = static_cast<size_t>(g_send_limit) - g_sent.size();
        if (len > room) len = room;
    }
    g_sent.append(static_cast<const char*>(buf), len);
    return static_cast<long long>(len);
}

long long pf_mock_recv(int, void* buf, size_t len, int) {
    if (g_resp_off >= g_resp.size()) return 0;   // 对端关闭
    size_t avail = g_resp.size() - g_resp_off;
    size_t take = len < avail ? len : avail;
    if (g_recv_chunk > 0 && take > static_cast<size_t>(g_recv_chunk)) {
        take = static_cast<size_t>(g_recv_chunk);
    }
    memcpy(buf, g_resp.data() + g_resp_off, take);
    g_resp_off += take;
    return static_cast<long long>(take);
}

int pf_mock_setsockopt(int, int, int, const void*, int) { return 0; }
}  // extern "C"

static void reset_mock(int connect_ok, const char* resp) {
    g_socket_calls = 0;
    g_connect_calls = 0;
    g_ep.clear();
    g_sent.clear();
    g_resp = resp ? resp : "";
    g_resp_off = 0;
    g_recv_chunk = 0;
    g_send_limit = -1;
    g_connect_ok = connect_ok;
    g_fd = 100;
}

static pf::HttpResult post(const char* url, int64_t timeout_ms = 500) {
    static const uint8_t body[] = {'A', 'B', 'C'};
    return pf::http_post(url, "/notify/request", body, sizeof(body), nullptr, timeout_ms);
}

// 取请求头中的 Host 值（不含 "Host: " 与 CRLF）
static std::string host_header_of(const std::string& raw) {
    const std::string key = "Host: ";
    const size_t p = raw.find(key);
    if (p == std::string::npos) return "<missing>";
    const size_t e = raw.find("\r\n", p);
    if (e == std::string::npos) return "<unterminated>";
    return raw.substr(p + key.size(), e - (p + key.size()));
}

static std::string request_line_of(const std::string& raw) {
    const size_t e = raw.find("\r\n");
    return e == std::string::npos ? raw : raw.substr(0, e);
}

// ---------------------------------------------------------------------------
// F-19：保护页测试（缓冲区紧贴不可访问页，任何越界读都会立即崩溃）
// ---------------------------------------------------------------------------
#ifdef _WIN32
// 返回可写缓冲区，其**最后一个字节**紧邻 PAGE_NOACCESS；同时回传句柄用于释放
static char* alloc_guard(size_t len, void** region) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const size_t page = si.dwPageSize;
    const size_t total = page * 2;
    void* r = VirtualAlloc(nullptr, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!r) return nullptr;
    DWORD old = 0;
    if (!VirtualProtect(static_cast<char*>(r) + page, page, PAGE_NOACCESS, &old)) {
        VirtualFree(r, 0, MEM_RELEASE);
        return nullptr;
    }
    *region = r;
    // 让 [buf, buf+len) 正好落在第一页末尾
    return static_cast<char*>(r) + page - len;
}
#endif

// 直接调用 parse_status_line（长度契约 + 无越界读）
static void run_status_guard() {
    printf("[D] parse_status_line 长度契约（保护页）\n");
#ifdef _WIN32
    for (size_t len = 0; len <= 12; ++len) {
        void* region = nullptr;
        char* buf = alloc_guard(len, &region);
        if (!buf) {
            printf("  FAIL: VirtualAlloc\n");
            ++g_fail;
            return;
        }
        // 关键：用真实状态行前缀填充，使旧实现能通过前 12 字节的逐项检查，
        // 从而真正到达“读取 buf[12]”这一步（否则 strncmp 就先拒绝了）。
        static const char kPrefix[] = "HTTP/1.1 200";   // 恰好 12 字节
        if (len > 0) memcpy(buf, kPrefix, len < 12 ? len : 12);
        printf("      len=%2zu: ", len);
        int st = -1;
        // len <= 12：新实现必须返回 false，且**不得**读取 buf[12]（越界即崩溃）
        const bool hit = pf::test::parse_status_line_for_test(buf, len, &st);
        CHECK(!hit, "len=%zu 必须返回 false", len);
        CHECK(st == -1, "len=%zu 不得写出 status", len);
        printf("rejected (未触碰下一页)\n");
        VirtualFree(region, 0, MEM_RELEASE);
    }
    // len=13 的合法状态行（"HTTP/1.1 200\r"）必须成功
    {
        void* region = nullptr;
        char* buf = alloc_guard(13, &region);
        if (buf) {
            memcpy(buf, "HTTP/1.1 200\r", 13);
            int st = -1;
            CHECK(pf::test::parse_status_line_for_test(buf, 13, &st), "len=13 合法状态行应解析成功");
            CHECK(st == 200, "status 应为 200，实际 %d", st);
            VirtualFree(region, 0, MEM_RELEASE);
        }
    }
    printf("      len=0..12 全部安全拒绝（未触碰下一页），len=13 解析成功\n");
#else
    printf("      SKIP（非 Windows，无保护页）\n");
#endif
}

// ---------------------------------------------------------------------------
// 主测试
// ---------------------------------------------------------------------------
int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const bool only_guard = (argc > 1 && strcmp(argv[1], "status_guard") == 0);
    printf("B4 HTTP HARDENING (host) :: mode=%s\n", only_guard ? "status_guard" : "full");

    if (only_guard) {
        run_status_guard();
        printf("%s\n", g_fail == 0 ? "STATUS CONTRACT PASS" : "STATUS CONTRACT FAIL");
        return g_fail == 0 ? 0 : 1;
    }

    // ------------------------------------------------------------ A 端口（F-18）
    printf("[A] 端口严格解析（拒绝时必须没有 connect/socket）\n");
    {
        struct Case { const char* port; bool accept; const char* name; };
        const Case cases[] = {
            {"4693", true, "normal"},
            {"1", true, "min"},
            {"65535", true, "max"},
            {"80", true, "http-default"},
            {"0080", true, "leading-zeros(accepted as decimal)"},
            {"0", false, "zero"},
            {"65536", false, "over-max"},
            {"-1", false, "negative"},
            {"+4693", false, "plus-sign"},
            {"4693abc", false, "trailing-junk"},
            {"abc4693", false, "leading-junk"},
            {"", false, "empty"},
            {" 4693", false, "leading-space"},
            {"4693 ", false, "trailing-space"},
            {"99999999999999999999", false, "overflow"},
            {"4294967296", false, "over-int32"},
        };
        for (const Case& k : cases) {
            char url[128];
            snprintf(url, sizeof(url), "http://127.0.0.1:%s", k.port);
            reset_mock(0, nullptr);   // 连接失败即可，重点看是否尝试连接
            const pf::HttpResult r = post(url);
            if (k.accept) {
                CHECK(r.outcome == pf::HttpOutcome::connect_failed,
                      "port=%s(%s): 应通过解析并尝试连接，实际 outcome=%s", k.port, k.name,
                      pf::http_outcome_name(r.outcome));
                CHECK(g_connect_calls == 1, "port=%s(%s): connect 次数应为 1，实际 %d", k.port,
                      k.name, g_connect_calls);
            } else {
                CHECK(r.outcome == pf::HttpOutcome::bad_url, "port=%s(%s): 应为 bad_url，实际 %s",
                      k.port, k.name, pf::http_outcome_name(r.outcome));
                CHECK(g_socket_calls == 0, "port=%s(%s): 必须没有 socket()", k.port, k.name);
                CHECK(g_connect_calls == 0, "port=%s(%s): 必须没有 connect()", k.port, k.name);
            }
            printf("      %-32s %-28s -> %-16s connect=%d\n", k.port, k.name,
                   pf::http_outcome_name(r.outcome), g_connect_calls);
        }
        // 无端口 → 默认 80
        reset_mock(0, nullptr);
        const pf::HttpResult r = post("http://127.0.0.1");
        CHECK(r.outcome == pf::HttpOutcome::connect_failed && g_ep == "127.0.0.1:80",
              "无端口应默认 80，实际 ep=%s", g_ep.c_str());
        printf("      (no port)                        default-80                   -> ep=%s\n",
               g_ep.c_str());
    }

    // ------------------------------------------------------------ B Host（F-17）
    printf("[B] Host 头格式（IPv4 保持原样 / IPv6 加方括号）\n");
    {
        struct Case { const char* url; const char* want_host; const char* name; };
        const Case cases[] = {
            {"http://127.0.0.1:4693", "127.0.0.1:4693", "ipv4-normal"},
            {"http://192.168.1.10:4693", "192.168.1.10:4693", "ipv4-lan"},
            {"http://[::1]:4693", "[::1]:4693", "ipv6-loopback"},
            {"http://[::1]:8080", "[::1]:8080", "ipv6-nondefault-port"},
            {"http://[fe80::1]:1", "[fe80::1]:1", "ipv6-linklocal"},
            {"http://[2001:db8::1]:65535", "[2001:db8::1]:65535", "ipv6-global"},
            {"http://[::1]", "[::1]:80", "ipv6-default-port"},
        };
        for (const Case& k : cases) {
            reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
            const pf::HttpResult r = post(k.url);
            CHECK(r.outcome == pf::HttpOutcome::ok, "%s: 应成功，实际 %s", k.name,
                  pf::http_outcome_name(r.outcome));
            const std::string h = host_header_of(g_sent);
            CHECK(h == k.want_host, "%s: Host=[[%s]] 期望 [[%s]]", k.name, h.c_str(), k.want_host);
            // IPv6 字面量不得以“未括注”的形式出现
            const bool ipv6 = strchr(k.want_host, ':') != strchr(k.want_host, ':') + 0 &&
                              (k.want_host[0] == '[');
            (void)ipv6;
            if (k.want_host[0] == '[') {
                CHECK(h[0] == '[' && h.find("]:") != std::string::npos,
                      "%s: IPv6 必须括注，实际 %s", k.name, h.c_str());
            }
            printf("      %-30s Host: %s\n", k.name, h.c_str());
        }
        // 请求行仍然正确
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        post("http://127.0.0.1:4693");
        CHECK(request_line_of(g_sent) == "POST /notify/request HTTP/1.1", "request line=%s",
              request_line_of(g_sent).c_str());
    }

    // ------------------------------------------------------------ C 状态行（F-19）
    printf("[C] 状态行解析（经 http_post 真实路径）\n");
    {
        struct Case { const char* resp; bool ok; int status; const char* name; };
        const Case cases[] = {
            {"HTTP/1.1 200 OK\r\n\r\n", true, 200, "200-normal"},
            {"HTTP/1.0 404 Not Found\r\n\r\n", true, 404, "404-http10"},
            {"HTTP/1.1 200\r\n", true, 200, "200-minimal"},
            {"HTTP/1.1 500 Internal\r\n\r\n", true, 500, "500"},
            {"HTTP/1.1 999 X\r\n", true, 999, "999-3digit"},
            {"HTTP/1.1 200\n", false, 0, "lf-only-13B"},
            {"HTTP/1.1 200", false, 0, "no-terminator"},
            {"HTTP/1.1 2000 OK\r\n", false, 0, "4-digits"},
            {"HTTP/1.1  200 OK\r\n", false, 0, "double-space"},
            {"HTTP/2 200\r\n", false, 0, "http2"},
            {"", false, 0, "empty"},
            {"HTTP/1.", false, 0, "truncated-prefix"},
            {"HTTP/1.1 20\r\n", false, 0, "2-digits"},
            {"HTTP/1.1 abc\r\n", false, 0, "non-digit"},
            {"garbage\r\n", false, 0, "garbage"},
        };
        for (const Case& k : cases) {
            reset_mock(1, k.resp);
            const pf::HttpResult r = post("http://127.0.0.1:4693");
            if (k.ok) {
                CHECK(r.outcome == pf::HttpOutcome::ok, "%s: 应 ok，实际 %s", k.name,
                      pf::http_outcome_name(r.outcome));
                CHECK(r.status == k.status, "%s: status=%d 期望 %d", k.name, r.status, k.status);
            } else {
                CHECK(r.outcome == pf::HttpOutcome::bad_response, "%s: 应为 bad_response，实际 %s",
                      k.name, pf::http_outcome_name(r.outcome));
            }
            printf("      %-18s -> %-14s status=%d\n", k.name, pf::http_outcome_name(r.outcome),
                   r.status);
        }
        // 逐字节分段到达（既有行为必须保持）
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        g_recv_chunk = 1;
        const pf::HttpResult r = post("http://127.0.0.1:4693");
        CHECK(r.outcome == pf::HttpOutcome::ok && r.status == 200, "逐字节分段应仍解析成功");
        printf("      %-18s -> %-14s status=%d\n", "1-byte-chunks",
               pf::http_outcome_name(r.outcome), r.status);
    }

    // 长度契约 + 保护页
    run_status_guard();

    // ------------------------------------------------------ E bytes_sent（F-16）
    printf("[E] bytes_sent 语义（请求头 + 正文）与重试判定\n");
    {
        // 成功：bytes_sent == 实际写出的全部字节（含请求头）
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        const pf::HttpResult ok = post("http://127.0.0.1:4693");
        CHECK(ok.outcome == pf::HttpOutcome::ok, "应成功");
        CHECK(ok.bytes_sent == g_sent.size(), "bytes_sent=%zu 应等于写出字节数 %zu",
              ok.bytes_sent, g_sent.size());
        CHECK(ok.bytes_sent > 3, "bytes_sent 必须包含请求头（远大于 3 字节正文）");
        printf("      success: bytes_sent=%zu sent=%zu (body=3)\n", ok.bytes_sent, g_sent.size());

        // 发送到第 10 字节失败：bytes_sent=10（>0）→ uncertain（不重试）
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        g_send_limit = 10;
        const pf::HttpResult part = post("http://127.0.0.1:4693");
        CHECK(part.outcome == pf::HttpOutcome::send_failed, "部分发送应为 send_failed，实际 %s",
              pf::http_outcome_name(part.outcome));
        CHECK(part.bytes_sent == 10, "bytes_sent 应为 10，实际 %zu", part.bytes_sent);
        CHECK(pf::classify_delivery(part.outcome, part.bytes_sent) == pf::Delivery::uncertain,
              "bytes_sent>0 必须判 uncertain");
        CHECK(!pf::should_retry(pf::classify_delivery(part.outcome, part.bytes_sent)),
              "bytes_sent>0 不得重试");
        printf("      partial: bytes_sent=%zu -> uncertain, retry=0\n", part.bytes_sent);

        // 一个字节都没发出：bytes_sent=0 → provably_undelivered（会重试）
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        g_send_limit = 0;
        const pf::HttpResult none = post("http://127.0.0.1:4693");
        CHECK(none.outcome == pf::HttpOutcome::send_failed, "应为 send_failed");
        CHECK(none.bytes_sent == 0, "bytes_sent 应为 0，实际 %zu", none.bytes_sent);
        CHECK(pf::classify_delivery(none.outcome, none.bytes_sent) ==
                  pf::Delivery::provably_undelivered,
              "bytes_sent==0 必须判 provably_undelivered");
        CHECK(pf::should_retry(pf::classify_delivery(none.outcome, none.bytes_sent)),
              "bytes_sent==0 应允许重试一次");
        printf("      none:    bytes_sent=0 -> provably_undelivered, retry=1\n");
    }

    // ------------------------------------------------------------- F N-04（HTTP 层）
    printf("[F] URL 字符集（N-04：请求行/头注入，拒绝时不得连接）\n");
    {
        struct Case { const char* url; bool accept; const char* name; };
        const Case cases[] = {
            {"http://127.0.0.1:4693/base", true, "path-ok"},
            {"http://127.0.0.1:4693/", true, "root-path"},
            {"http://127.0.0.1:4693/a/b?c=1", true, "query-ok"},
            {"http://127.0.0.1:4693/a b", false, "space-in-path"},
            {"http://127.0.0.1:4693/x\r\nX-Injected: 1", false, "crlf-in-path"},
            {"http://127.0.0.1:4693/x\ty", false, "tab-in-path"},
            {"http://1.2.3.4\t:4693", false, "tab-in-host"},
        };
        for (const Case& k : cases) {
            reset_mock(0, nullptr);
            const pf::HttpResult r = post(k.url);
            if (k.accept) {
                CHECK(g_connect_calls == 1, "%s: 应尝试连接", k.name);
                printf("      %-22s -> connect=%d\n", k.name, g_connect_calls);
            } else {
                CHECK(r.outcome == pf::HttpOutcome::bad_url, "%s: 应为 bad_url，实际 %s", k.name,
                      pf::http_outcome_name(r.outcome));
                CHECK(g_connect_calls == 0, "%s: 不得连接", k.name);
                CHECK(g_socket_calls == 0, "%s: 不得创建 socket", k.name);
                printf("      %-22s -> bad_url, connect=0\n", k.name);
            }
        }
        // base_path 参与请求行构造（合法路径）
        reset_mock(1, "HTTP/1.1 200 OK\r\n\r\n");
        post("http://127.0.0.1:4693/base");
        CHECK(request_line_of(g_sent) == "POST /base/notify/request HTTP/1.1",
              "request line=%s", request_line_of(g_sent).c_str());
        printf("      base-path -> %s\n", request_line_of(g_sent).c_str());
    }

    // ------------------------------------------------------- G parse_url 直测（补充）
    printf("[G] parse_url 直测（host/port/base_path/ipv6）\n");
    {
        char host[64] = {0}, base[64] = {0};
        int port = -1;
        bool ipv6 = false;
        CHECK(pf::test::parse_url_for_test("http://1.2.3.4:4693/x", host, sizeof(host), &port, base,
                                           sizeof(base), &ipv6),
              "合法 URL 应解析成功");
        CHECK(strcmp(host, "1.2.3.4") == 0 && port == 4693 && strcmp(base, "/x") == 0 && !ipv6,
              "解析结果不符：host=%s port=%d base=%s ipv6=%d", host, port, base, (int)ipv6);
        CHECK(pf::test::parse_url_for_test("http://[::1]:8080", host, sizeof(host), &port, base,
                                           sizeof(base), &ipv6),
              "IPv6 应解析成功");
        CHECK(ipv6 && strcmp(host, "::1") == 0 && port == 8080, "IPv6 解析不符");
        CHECK(!pf::test::parse_url_for_test("http://[::1]x:80", host, sizeof(host), &port, base,
                                            sizeof(base), &ipv6),
              "括号后接垃圾必须拒绝");
        CHECK(!pf::test::parse_url_for_test("http://:4693", host, sizeof(host), &port, base,
                                            sizeof(base), &ipv6),
              "空 host 必须拒绝");
        CHECK(!pf::test::parse_url_for_test("ftp://1.2.3.4:1", host, sizeof(host), &port, base,
                                            sizeof(base), &ipv6),
              "非 http:// 必须拒绝");
        printf("      direct checks ok\n");
    }

    printf("\nB4 HTTP HARDENING: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B4 HTTP HARDENING HOST TEST PASS\n");
        return 0;
    }
    printf("B4 HTTP HARDENING HOST TEST FAIL\n");
    return 1;
}
