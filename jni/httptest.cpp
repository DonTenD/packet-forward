// HTTP 客户端自测（设备端）
//  [1] 正常 200   [2] 状态行分段   [3] 无CRLF/垃圾/空连接   [4] 超长状态行
//  [5] 超时       [6] 连接失败/非法 URL                      [7] 投递分类与重试策略
//  [8] F4：LF 终止符接受 / 单独 CR 拒绝
//  [9] F3：发送阶段各失败点的 bytes_sent（header/body 计数）
#include "forward/http.h"
#include "forward/delivery.h"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <strings.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int g_fail = 0;
#define CHECK(c, fmt, ...)                                                     \
    do {                                                                       \
        if (!(c)) { printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

// ---------- F3 测试注入：只在本测试程序里生效（http.cpp 用 -DPF_TEST_SEND 编译） ----------
static std::atomic<bool> g_send_inject{false};
static std::atomic<int> g_send_calls{0};
static int g_fail_call = -1;
static size_t g_partial = 0;

extern "C" ssize_t pf_test_send(int fd, const void* buf, size_t n) {
    if (!g_send_inject.load()) return ::send(fd, buf, n, 0);
    int call = g_send_calls.fetch_add(1);
    if (call == g_fail_call) {
        if (g_partial > 0) {                      // 短写：真实 send 只会返回已写字节数
            size_t k = std::min(n, g_partial);
            return ::send(fd, buf, k, 0);
        }
        errno = EPIPE;                            // 一个字节都没写
        return -1;
    }
    if (call > g_fail_call) { errno = EPIPE; return -1; }
    return ::send(fd, buf, n, 0);
}

static void send_inject_reset() {
    g_send_inject.store(true);
    g_send_calls.store(0);
    g_fail_call = -1;
    g_partial = 0;
}
static void send_inject_off() { g_send_inject.store(false); }

// ---------- 本地 server ----------
enum Mode { M_OK, M_SPLIT, M_NO_CRLF, M_GARBAGE, M_CLOSE, M_SILENT, M_HUGE, M_LF, M_CR };

static int g_listen_fd = -1;
static int g_port_global = 0;
// [B.4] 请求捕获：用于断言 Host 头构造（只存请求头，最多 2 KiB）
static char g_last_req[2048] = {0};
static std::atomic<int> g_mode{M_OK};
static std::atomic<int> g_served{0};
static std::atomic<bool> g_busy{false};
static std::atomic<bool> g_stop{false};

static void read_request(int c) {
    struct timeval tv{0, 150000};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char buf[4096];
    size_t have = 0;
    size_t hdr_end = 0;
    for (int i = 0; i < 10; ++i) {
        ssize_t r = recv(c, buf + have, sizeof(buf) - 1 - have, 0);
        if (r <= 0) break;
        have += static_cast<size_t>(r);
        buf[have] = 0;
        bool end = false;
        for (size_t k = 0; k + 3 < have; ++k)
            if (memcmp(buf + k, "\r\n\r\n", 4) == 0) { end = true; hdr_end = k + 4; break; }
        if (end) break;
    }
    // 读掉 Content-Length 指定的 body：否则服务端 close() 时接收缓冲仍有未读数据，
    // 内核会发 RST，客户端会得到 recv_failed 而不是"读到 FIN/bad_response"（平台相关）。
    long need = 0;
    for (size_t k = 0; k + 15 <= have; ++k) {
        if (strncasecmp(buf + k, "content-length:", 15) == 0) {
            need = strtol(buf + k + 15, nullptr, 10);
            break;
        }
    }
    if (need < 0 || need > (1 << 20)) need = 0;
    size_t got = have > hdr_end ? have - hdr_end : 0;
    while (hdr_end && got < static_cast<size_t>(need)) {
        ssize_t r = recv(c, buf, sizeof(buf), 0);
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    // [B.4] 捕获请求头（供 Host 断言）
    if (hdr_end > 0) {
        size_t n = hdr_end < sizeof(g_last_req) ? hdr_end : sizeof(g_last_req) - 1;
        memcpy(g_last_req, buf, n);
        g_last_req[n] = 0;
    }
}

static void* server(void*) {
    while (!g_stop.load()) {
        int c = accept(g_listen_fd, nullptr, nullptr);
        if (c < 0) continue;
        g_busy.store(true);
        read_request(c);
        switch (g_mode.load()) {
            case M_OK: {
                const char* s = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                send(c, s, strlen(s), 0);
                break;
            }
            case M_SPLIT:
                send(c, "HTTP/1.1 20", 11, 0);
                usleep(120 * 1000);
                send(c, "0 OK\r\n\r\n", 8, 0);
                break;
            case M_NO_CRLF:
                send(c, "HTTP/1.1 200 OK", 15, 0);
                break;
            case M_GARBAGE:
                send(c, "HELLO\r\n", 7, 0);
                break;
            case M_CLOSE:
                break;
            case M_SILENT:
                usleep(1500 * 1000);
                break;
            case M_HUGE: {
                static char big[3000];
                memset(big, 'A', sizeof(big));
                big[0] = 'H'; big[1] = 'T'; big[2] = 'T'; big[3] = 'P';
                send(c, big, sizeof(big), 0);
                break;
            }
            case M_LF:                                   // F4：单独 LF 终止
                send(c, "HTTP/1.1 200 OK\n", 16, 0);
                break;
            case M_CR:                                   // F4：单独 CR（不构成终止符）
                send(c, "HTTP/1.1 200 OK\r", 16, 0);
                break;
        }
        close(c);
        g_served.fetch_add(1);
        g_busy.store(false);
    }
    return nullptr;
}

static int make_server(int* port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) != 0) return -1;
    if (listen(fd, 8) != 0) return -1;
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr*>(&a), &len);
    *port_out = ntohs(a.sin_port);
    return fd;
}

static void url_of(char* buf, size_t cap) {
    snprintf(buf, cap, "http://127.0.0.1:%d", g_port_global);
}

static void wait_server_idle() {
    for (int i = 0; i < 300 && g_busy.load(); ++i) usleep(10 * 1000);
}

static void case_run(const char* name, Mode m, pf::HttpOutcome want, int want_status) {
    wait_server_idle();
    g_mode.store(m);
    char url[64];
    url_of(url, sizeof(url));
    const uint8_t body[] = "abcdefgh";
    pf::HttpResult r = pf::http_post(url, "/notify/request", body, sizeof(body) - 1, nullptr, 500);
    CHECK(r.outcome == want, "%s: 期望 %s 实际 %s", name, pf::http_outcome_name(want),
          pf::http_outcome_name(r.outcome));
    if (want == pf::HttpOutcome::ok) CHECK(r.status == want_status, "%s: status 期望 %d 实际 %d", name,
                                          want_status, r.status);
    if (r.outcome == pf::HttpOutcome::ok || r.outcome == pf::HttpOutcome::bad_response)
        CHECK(r.bytes_sent >= sizeof(body) - 1, "%s: bytes_sent(%zu) 应 >= body(%zu)", name,
              r.bytes_sent, sizeof(body) - 1);
    printf("      %-22s -> %-14s status=%d sent=%zu\n", name, pf::http_outcome_name(r.outcome),
           r.status, r.bytes_sent);
}

// ---------------- [7] 投递分类 ----------------
static void test_delivery_policy() {
    printf("[7] 投递分类与重试策略\n");
    struct Case { pf::HttpOutcome o; size_t sent; pf::Delivery want; bool retry; const char* name; };
    const Case cases[] = {
        {pf::HttpOutcome::ok, 200, pf::Delivery::answered, false, "收到响应（含4xx/5xx）"},
        {pf::HttpOutcome::connect_failed, 0, pf::Delivery::provably_undelivered, true, "连接失败"},
        {pf::HttpOutcome::bad_url, 0, pf::Delivery::provably_undelivered, true, "URL 非法"},
        {pf::HttpOutcome::send_failed, 0, pf::Delivery::provably_undelivered, true, "未发出任何请求字节"},
        {pf::HttpOutcome::send_failed, 5, pf::Delivery::uncertain, false, "头部部分已发出"},
        {pf::HttpOutcome::send_failed, 200, pf::Delivery::uncertain, false, "仅头部发出、body 失败"},
        {pf::HttpOutcome::send_failed, 203, pf::Delivery::uncertain, false, "body 部分已发出"},
        {pf::HttpOutcome::recv_timeout, 208, pf::Delivery::uncertain, false, "完整发送后响应超时"},
        {pf::HttpOutcome::recv_failed, 208, pf::Delivery::uncertain, false, "连接被重置"},
        {pf::HttpOutcome::bad_response, 208, pf::Delivery::uncertain, false, "响应非法"},
    };
    for (const auto& c : cases) {
        pf::Delivery got = pf::classify_delivery(c.o, c.sent);
        CHECK(got == c.want, "%s: 期望 %s 实际 %s", c.name, pf::delivery_name(c.want),
              pf::delivery_name(got));
        CHECK(pf::should_retry(got) == c.retry, "%s: 重试策略应为 %d", c.name, c.retry ? 1 : 0);
    }
    printf("      10 条分类符合预期（只有 bytes_sent==0 才重试）\n");
}

// ---------------- [9] F3 发送阶段失败点 ----------------
static void test_send_failures() {
    printf("[9] 发送阶段失败与 bytes_sent（F3）\n");
    char url[64];
    url_of(url, sizeof(url));
    const uint8_t body[] = "abcdefgh";
    const size_t body_len = sizeof(body) - 1;

    // C: 头部全部发完、body 第一字节就失败 -> bytes_sent 应等于头部长度
    send_inject_reset();
    g_fail_call = 1;
    g_partial = 0;
    pf::HttpResult rc = pf::http_post(url, "/notify/request", body, body_len, nullptr, 400);
    CHECK(rc.outcome == pf::HttpOutcome::send_failed, "C: 期望 send_failed，实际 %s",
          pf::http_outcome_name(rc.outcome));
    CHECK(rc.bytes_sent > 0, "C: 头部已发，bytes_sent 应 > 0，实际 %zu", rc.bytes_sent);
    CHECK(pf::classify_delivery(rc.outcome, rc.bytes_sent) == pf::Delivery::uncertain,
          "C: 头部已发出 -> uncertain");
    const size_t head_len = rc.bytes_sent;

    // A: 头部一个字节都没发出
    send_inject_reset();
    g_fail_call = 0;
    g_partial = 0;
    pf::HttpResult ra = pf::http_post(url, "/notify/request", body, body_len, nullptr, 400);
    CHECK(ra.outcome == pf::HttpOutcome::send_failed, "A: 期望 send_failed");
    CHECK(ra.bytes_sent == 0, "A: bytes_sent 应为 0，实际 %zu", ra.bytes_sent);
    CHECK(pf::classify_delivery(ra.outcome, ra.bytes_sent) == pf::Delivery::provably_undelivered,
          "A: 未发出任何字节 -> provably_undelivered");

    // B: 头部短写 5 字节后失败
    send_inject_reset();
    g_fail_call = 0;
    g_partial = 5;
    pf::HttpResult rb = pf::http_post(url, "/notify/request", body, body_len, nullptr, 400);
    CHECK(rb.outcome == pf::HttpOutcome::send_failed, "B: 期望 send_failed");
    CHECK(rb.bytes_sent == std::min<size_t>(head_len, 5) || rb.bytes_sent == 5,
          "B: 应计入已发的 5 字节，实际 %zu", rb.bytes_sent);
    CHECK(pf::classify_delivery(rb.outcome, rb.bytes_sent) == pf::Delivery::uncertain,
          "B: 已发出部分字节 -> uncertain（不得重试）");

    // D: 头部发完 + body 短写 3 字节后失败
    send_inject_reset();
    g_fail_call = 1;
    g_partial = 3;
    pf::HttpResult rd = pf::http_post(url, "/notify/request", body, body_len, nullptr, 400);
    CHECK(rd.outcome == pf::HttpOutcome::send_failed, "D: 期望 send_failed");
    CHECK(rd.bytes_sent == head_len + 3, "D: 应为 head(%zu)+3，实际 %zu", head_len, rd.bytes_sent);
    CHECK(pf::classify_delivery(rd.outcome, rd.bytes_sent) == pf::Delivery::uncertain,
          "D: body 部分发出 -> uncertain");

    send_inject_off();

    // E: 完整发送（head+body）后正常应答
    g_mode.store(M_OK);
    pf::HttpResult re = pf::http_post(url, "/notify/request", body, body_len, nullptr, 500);
    CHECK(re.outcome == pf::HttpOutcome::ok, "E: 期望 ok，实际 %s", pf::http_outcome_name(re.outcome));
    CHECK(re.bytes_sent == head_len + body_len, "E: 完整请求字节数应为 head(%zu)+body(%zu)，实际 %zu",
          head_len, body_len, re.bytes_sent);
    CHECK(pf::classify_delivery(re.outcome, re.bytes_sent) == pf::Delivery::answered, "E: answered");

    printf("      A(hdr 未发)=0  B(hdr 短写)=%zu  C(仅 hdr)=%zu  D(hdr+3)=%zu  E(完整)=%zu\n",
           rb.bytes_sent, head_len, rd.bytes_sent, re.bytes_sent);
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int port = 0;
    g_listen_fd = make_server(&port);
    CHECK(g_listen_fd >= 0, "无法创建本地 server");
    if (g_listen_fd < 0) { printf("HTTPTEST FAIL\n"); return 2; }
    g_port_global = port;
    pthread_t th;
    pthread_create(&th, nullptr, server, nullptr);

    printf("[1] 正常 200\n");
    case_run("ok-200", M_OK, pf::HttpOutcome::ok, 200);
    printf("[2] 状态行被 TCP 分段\n");
    case_run("split-status-line", M_SPLIT, pf::HttpOutcome::ok, 200);
    printf("[3] 无 CRLF 即关闭 / 垃圾响应 / 空连接\n");
    case_run("no-crlf", M_NO_CRLF, pf::HttpOutcome::bad_response, 0);
    case_run("garbage", M_GARBAGE, pf::HttpOutcome::bad_response, 0);
    case_run("close-immediately", M_CLOSE, pf::HttpOutcome::bad_response, 0);
    printf("[4] 超长状态行（缓冲区上限）\n");
    case_run("huge-status-line", M_HUGE, pf::HttpOutcome::bad_response, 0);
    printf("[5] 服务端不响应 -> 超时\n");
    case_run("silent-timeout", M_SILENT, pf::HttpOutcome::recv_timeout, 0);
    printf("[6] 连接失败 / 非法 URL\n");
    {
        pf::HttpResult r = pf::http_post("http://127.0.0.1:1", "/x", nullptr, 0, nullptr, 300);
        CHECK(r.outcome == pf::HttpOutcome::connect_failed, "connect 1 号端口应失败，实际 %s",
              pf::http_outcome_name(r.outcome));
        printf("      %-22s -> %s\n", "connect-refused", pf::http_outcome_name(r.outcome));
        r = pf::http_post("https://example.com", "/x", nullptr, 0, nullptr, 300);
        CHECK(r.outcome == pf::HttpOutcome::bad_url, "https 应判 bad_url，实际 %s",
              pf::http_outcome_name(r.outcome));
        printf("      %-22s -> %s\n", "https-bad-url", pf::http_outcome_name(r.outcome));
    }

    test_delivery_policy();

    printf("[8] LF 终止符 / 单独 CR（F4）\n");
    case_run("lf-terminated", M_LF, pf::HttpOutcome::ok, 200);
    case_run("cr-only", M_CR, pf::HttpOutcome::bad_response, 0);

    test_send_failures();

    // ---------------------------------------------------------------- [10] B.4
    printf("[10] B.4：端口严格解析（非法端口必须 bad_url，且不得尝试连接）\n");
    {
        struct PC { const char* p; bool ok; };
        const PC pcs[] = {
            {"4693", true},   {"1", true},       {"65535", true}, {"80", true},
            {"0", false},     {"65536", false},  {"-1", false},   {"+4693", false},
            {"4693abc", false}, {"abc4693", false}, {"", false},  {"99999999999999999999", false},
        };
        int n = 0;
        for (const PC& c : pcs) {
            char url[96];
            snprintf(url, sizeof(url), "http://127.0.0.1:%s", c.p);
            pf::HttpResult r = pf::http_post(url, "/x", nullptr, 0, nullptr, 300);
            if (c.ok) {
                CHECK(r.outcome != pf::HttpOutcome::bad_url, "port \"%s\" 应通过解析，实际 %s",
                      c.p, pf::http_outcome_name(r.outcome));
            } else {
                CHECK(r.outcome == pf::HttpOutcome::bad_url, "port \"%s\" 应为 bad_url，实际 %s",
                      c.p, pf::http_outcome_name(r.outcome));
            }
            ++n;
        }
        printf("      %d 个端口用例检查完毕\n", n);
    }

    printf("[11] B.4：Host 头构造（IPv4 逐字节）\n");
    {
        wait_server_idle();
        g_mode.store(M_OK);
        g_last_req[0] = 0;
        char url[64];
        url_of(url, sizeof(url));
        pf::HttpResult r = pf::http_post(url, "/notify/request", nullptr, 0, nullptr, 500);
        CHECK(r.outcome == pf::HttpOutcome::ok, "应成功，实际 %s", pf::http_outcome_name(r.outcome));
        char want[96];
        snprintf(want, sizeof(want), "Host: 127.0.0.1:%d\r\n", g_port_global);
        CHECK(g_last_req[0] != 0, "未捕获到请求");
        CHECK(strstr(g_last_req, want) != nullptr, "Host 头不符（期望 %s），实际请求头：%s", want,
              g_last_req);
        CHECK(strstr(g_last_req, "Host: [") == nullptr, "IPv4 不得出现方括号");
        printf("      Host 头已按 IPv4 原样发送（127.0.0.1:%d）\n", g_port_global);
    }

    // 关闭 server：先置停止标志，再用一次自连接唤醒阻塞在 accept() 的线程
    g_stop.store(true);
    {
        int wake = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(static_cast<uint16_t>(g_port_global));
        if (wake >= 0) {
            connect(wake, reinterpret_cast<struct sockaddr*>(&a), sizeof(a));
            close(wake);
        }
    }
    pthread_join(th, nullptr);
    close(g_listen_fd);

    if (g_fail == 0) { printf("\nHTTPTEST PASS\n"); return 0; }
    printf("\nHTTPTEST FAIL (%d)\n", g_fail);
    return 2;
}
