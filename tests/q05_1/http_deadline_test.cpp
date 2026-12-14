// Q-05.1 独立验证：数字 IP 地址契约 + 单次 HTTP 请求的绝对 deadline + dns_failed 分类
//
//  A IPv4 字面量（拒绝连接 / 静默读取超时）
//  B IPv6 字面量 [::1]（若设备支持）
//  C 非法地址（非数字 IP / 括号错误）→ dns_failed / bad_url，且无 DNS 等待
//  D 黑洞地址 connect 总耗时上界（IP-only 契约下只有 1 个地址；deadline 不得被重置）
//  E 逐字节慢发（读取侧整体超时）
//  F 慢读 + 8 MiB 请求体（发送侧整体超时）
//  G timeout_ms <= 0 的明确行为
//  H 连续失败后的 fd / 堆稳定性 + 后续调用可继续
//  I 投递分类与重试：dns_failed 不重试；connect_failed 仍重试；recv_timeout 不重试
//
// 运行：设备端（shell）。每个请求 5 s 看门狗；不修改配置/系统 DNS。

#include "forward/delivery.h"
#include "forward/http.h"

#include <arpa/inet.h>
#include <csignal>
#include <dirent.h>
#include <malloc.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace {

int g_fail = 0;
#define CHECK(cond, fmt, ...)                                                     \
    do {                                                                          \
        if (!(cond)) { printf("  FAIL(line %d): " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

uint64_t now_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

int count_fds() {
    DIR* d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (readdir(d)) ++n;
    closedir(d);
    return n;
}

// 调度/系统调用的合理误差：deadline=300ms 时允许总耗时 ≤ 300+SLACK
constexpr uint64_t kSlackMs = 400;

uint8_t g_body[8 * 1024 * 1024];

struct Post {
    const char* url;
    int64_t timeout_ms;
    const uint8_t* body;
    size_t len;
    std::atomic<bool> done{false};
    pf::HttpResult res;
};

void* run_post(void* p) {
    Post* a = static_cast<Post*>(p);
    a->res = pf::http_post(a->url, "/notify/request", a->body, a->len, nullptr, a->timeout_ms);
    a->done.store(true);
    return nullptr;
}

bool do_post(const char* name, const char* url, int64_t timeout_ms, const uint8_t* body, size_t len,
             uint64_t* elapsed, pf::HttpResult* out) {
    Post pr{};
    pr.url = url;
    pr.timeout_ms = timeout_ms;
    pr.body = body;
    pr.len = len;
    pthread_t th;
    pthread_create(&th, nullptr, run_post, &pr);
    uint64_t t0 = now_ms();
    bool finished = false;
    for (int i = 0; i < 500; ++i) {   // 5s
        if (pr.done.load()) { finished = true; break; }
        usleep(10 * 1000);
    }
    uint64_t dt = now_ms() - t0;
    if (elapsed) *elapsed = dt;
    if (!finished) {
        printf("  %-16s url=%-34s -> 5s 仍未返回（FAIL）\n", name, url);
        pthread_detach(th);
        ++g_fail;
        return false;
    }
    pthread_join(th, nullptr);
    if (out) *out = pr.res;
    printf("  %-16s url=%-34s timeout=%-5lld -> %-14s status=%d sent=%zu 耗时=%llu ms\n", name,
           url, (long long)timeout_ms, pf::http_outcome_name(pr.res.outcome), pr.res.status,
           pr.res.bytes_sent, (unsigned long long)dt);
    return true;
}

// ---------- 测试服务端 ----------
struct Server {
    int fd = -1;
    int family = AF_INET;
    int mode = 0;   // 1=silent, 2=trickle(150ms/字节), 3=slow-read(16KiB/50ms)
    std::atomic<bool> stop{false};
    pthread_t th{};
    int conns[4] = {0};
    std::atomic<int> nconn{0};
    char url[80] = {0};
};

void* server_main(void* p) {
    Server* s = static_cast<Server*>(p);
    while (!s->stop.load()) {
        int c = accept(s->fd, nullptr, nullptr);
        if (c < 0) { if (s->stop.load()) break; usleep(10 * 1000); continue; }
        if (s->mode == 5) {   // 正常 200（用于"失败后仍能继续发送"）
            static uint8_t tmp[4096];
            (void)!read(c, tmp, sizeof(tmp));
            const char* ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            (void)!write(c, ok, strlen(ok));
            close(c);
            continue;
        }
        if (s->mode == 4) {   // read-until-EOF，然后关闭对端（用于资源稳定性测试）
            static uint8_t tmp[4096];
            for (;;) {
                ssize_t r = read(c, tmp, sizeof(tmp));
                if (r <= 0) { if (r < 0 && errno == EINTR) continue; break; }
            }
            close(c);
            continue;
        }
        int n = s->nconn.fetch_add(1);
        if (n < 4) s->conns[n] = c;
        if (s->mode == 2) {
            const char* prefix = "HTTP/1.1 200";
            (void)!write(c, prefix, strlen(prefix));
            const char* bytes = " OK\r\n";
            for (const char* q = bytes; *q && !s->stop.load(); ++q) {
                usleep(150 * 1000);
                (void)!write(c, q, 1);
            }
        } else if (s->mode == 3) {
            static uint8_t tmp[16384];
            while (!s->stop.load()) {
                ssize_t r = read(c, tmp, sizeof(tmp));
                if (r <= 0) { if (r < 0 && errno == EINTR) continue; break; }
                usleep(50 * 1000);
            }
        }
    }
    return nullptr;
}

bool server_start(Server* s, int family, int mode) {
    s->family = family;
    s->mode = mode;
    s->fd = socket(family, SOCK_STREAM, 0);
    if (s->fd < 0) return false;
    int one = 1;
    setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET) {
        struct sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        socklen_t sl = sizeof(sa);
        if (bind(s->fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
            listen(s->fd, 4) != 0 ||
            getsockname(s->fd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) {
            close(s->fd); return false;
        }
        snprintf(s->url, sizeof(s->url), "http://127.0.0.1:%d", ntohs(sa.sin_port));
    } else {
        struct sockaddr_in6 sa{};
        sa.sin6_family = AF_INET6;
        sa.sin6_addr = in6addr_loopback;
        sa.sin6_port = 0;
        socklen_t sl = sizeof(sa);
        if (bind(s->fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
            listen(s->fd, 4) != 0 ||
            getsockname(s->fd, reinterpret_cast<sockaddr*>(&sa), &sl) != 0) {
            close(s->fd); return false;
        }
        snprintf(s->url, sizeof(s->url), "http://[::1]:%d", ntohs(sa.sin6_port));
    }
    pthread_create(&s->th, nullptr, server_main, s);
    return true;
}

void server_stop(Server* s) {
    if (s->fd < 0) return;
    s->stop.store(true);
    shutdown(s->fd, SHUT_RDWR);
    close(s->fd);
    pthread_join(s->th, nullptr);
    for (int i = 0; i < s->nconn.load() && i < 4; ++i) if (s->conns[i]) close(s->conns[i]);
    s->fd = -1;
}

bool ipv6_loopback_ok() {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in6 sa{};
    sa.sin6_family = AF_INET6;
    sa.sin6_addr = in6addr_loopback;
    sa.sin6_port = 0;
    bool ok = bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0;
    close(fd);
    return ok;
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);   // 测试服务端在客户端关闭后仍可能 write，忽略 SIGPIPE
    printf("Q05.1 HTTP deadline / DNS 契约验证（生产 http.cpp）\n");
    for (size_t i = 0; i < sizeof(g_body); ++i) g_body[i] = static_cast<uint8_t>(i * 7u);
    pf::HttpResult r{};
    uint64_t dt = 0;

    printf("--- A IPv4 字面量 ---\n");
    do_post("A1-refused", "http://127.0.0.1:1", 500, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::connect_failed, "A1 应 connect_failed");
    CHECK(dt <= 500 + kSlackMs, "A1 耗时异常: %llu ms", (unsigned long long)dt);
    Server s4{};
    if (server_start(&s4, AF_INET, 1)) {
        do_post("A2-silent", s4.url, 300, g_body, 64, &dt, &r);
        CHECK(r.outcome == pf::HttpOutcome::recv_timeout, "A2 应 recv_timeout");
        CHECK(dt >= 200 && dt <= 300 + kSlackMs, "A2 应受 deadline 约束: %llu ms",
              (unsigned long long)dt);
        server_stop(&s4);
    }

    printf("--- B IPv6 字面量 ---\n");
    if (ipv6_loopback_ok()) {
        do_post("B1-refused", "http://[::1]:1", 500, g_body, 64, &dt, &r);
        CHECK(r.outcome == pf::HttpOutcome::connect_failed, "B1 应 connect_failed（IPv6 字面量应被识别）");
        Server s6{};
        if (server_start(&s6, AF_INET6, 1)) {
            do_post("B2-silent", s6.url, 300, g_body, 64, &dt, &r);
            CHECK(r.outcome == pf::HttpOutcome::recv_timeout, "B2 应 recv_timeout");
            CHECK(dt <= 300 + kSlackMs, "B2 耗时异常: %llu ms", (unsigned long long)dt);
            server_stop(&s6);
        }
    } else {
        printf("  设备不支持 ::1 绑定，跳过 IPv6 用例\n");
    }

    printf("--- C 非法地址（不触发 DNS）---\n");
    do_post("C1-host", "http://not-a-numeric-ip:1234", 500, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::dns_failed, "C1 应 dns_failed");
    CHECK(dt <= 100, "C1 不应有 DNS 等待: %llu ms", (unsigned long long)dt);
    CHECK(pf::classify_delivery(r.outcome, 0) == pf::Delivery::dns_failed, "C1 分类应为 dns_failed");
    CHECK(!pf::should_retry(pf::Delivery::dns_failed), "dns_failed 不得重试");
    do_post("C2-domain", "http://example.com:80", 500, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::dns_failed, "C2 应 dns_failed");
    CHECK(dt <= 100, "C2 不应有 DNS 等待: %llu ms", (unsigned long long)dt);
    do_post("C3-unclosed", "http://[::1", 500, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::bad_url, "C3 未闭合括号应 bad_url");
    do_post("C4-junk", "http://[::1]x:80", 500, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::bad_url, "C4 括号后垃圾应 bad_url");

    printf("--- D 黑洞 connect 的 deadline 上界 ---\n");
    do_post("D-blackhole", "http://192.0.2.1:9", 300, g_body, 64, &dt, &r);
    CHECK(r.outcome == pf::HttpOutcome::connect_failed, "D 应 connect_failed");
    CHECK(dt <= 300 + kSlackMs, "D connect 应受 deadline 约束: %llu ms",
          (unsigned long long)dt);

    printf("--- E 逐字节慢发（读取侧）---\n");
    Server trickle{};
    if (server_start(&trickle, AF_INET, 2)) {
        do_post("E-trickle", trickle.url, 300, g_body, 64, &dt, &r);
        CHECK(r.outcome == pf::HttpOutcome::recv_timeout, "E 应 recv_timeout（不得等到完整状态行）");
        CHECK(dt <= 300 + kSlackMs, "E 应受 deadline 约束: %llu ms", (unsigned long long)dt);
        server_stop(&trickle);
    }

    printf("--- F 慢读 + 8 MiB 请求体（发送侧）---\n");
    Server slow{};
    if (server_start(&slow, AF_INET, 3)) {
        do_post("F-slowread", slow.url, 300, g_body, sizeof(g_body), &dt, &r);
        CHECK(dt <= 300 + kSlackMs + 300, "F 应受 deadline 约束（允许 send 额外余量）: %llu ms",
              (unsigned long long)dt);
        CHECK(r.outcome == pf::HttpOutcome::send_failed || r.outcome == pf::HttpOutcome::recv_timeout,
              "F 不应成功，实际 %s", pf::http_outcome_name(r.outcome));
        server_stop(&slow);
    }

    printf("--- G timeout_ms <= 0 ---\n");
    Server zero{};
    if (server_start(&zero, AF_INET, 1)) {
        do_post("G1-zero", zero.url, 0, g_body, 64, &dt, &r);
        CHECK(dt <= kSlackMs + 100, "G1 应及时失败: %llu ms", (unsigned long long)dt);
        CHECK(r.outcome == pf::HttpOutcome::recv_timeout ||
                  r.outcome == pf::HttpOutcome::connect_failed ||
                  r.outcome == pf::HttpOutcome::send_failed,
              "G1 应失败，实际 %s", pf::http_outcome_name(r.outcome));
        do_post("G2-negative", zero.url, -5, g_body, 64, &dt, &r);
        CHECK(dt <= kSlackMs + 100, "G2 应及时失败: %llu ms", (unsigned long long)dt);
        server_stop(&zero);
    }

    printf("--- I 投递分类 / 重试 ---\n");
    CHECK(pf::classify_delivery(pf::HttpOutcome::dns_failed, 0) == pf::Delivery::dns_failed,
          "dns_failed 分类");
    CHECK(!pf::should_retry(pf::Delivery::dns_failed), "dns_failed 不重试");
    CHECK(pf::classify_delivery(pf::HttpOutcome::connect_failed, 0) ==
              pf::Delivery::provably_undelivered &&
              pf::should_retry(pf::Delivery::provably_undelivered),
          "connect_failed 仍应重试");
    CHECK(pf::classify_delivery(pf::HttpOutcome::recv_timeout, 128) == pf::Delivery::uncertain &&
              !pf::should_retry(pf::Delivery::uncertain),
          "recv_timeout 不得重试");
    CHECK(pf::classify_delivery(pf::HttpOutcome::bad_url, 0) == pf::Delivery::provably_undelivered,
          "bad_url 行为不变");

    printf("--- H 连续失败后的资源稳定性 ---\n");
    int fd0 = count_fds();
    struct mallinfo2 m0 = mallinfo2();
    const int rounds = 100;
    int dns_n = 0, conn_n = 0, to_n = 0;
    Server leak_srv{};
    if (server_start(&leak_srv, AF_INET, 4)) {
        for (int i = 0; i < rounds; ++i) {
            pf::HttpResult a = pf::http_post("http://not-a-numeric-ip:1", "/r", g_body, 32,
                                             nullptr, 100);
            if (a.outcome == pf::HttpOutcome::dns_failed) ++dns_n;
            pf::HttpResult b = pf::http_post("http://127.0.0.1:1", "/r", g_body, 32, nullptr, 100);
            if (b.outcome == pf::HttpOutcome::connect_failed) ++conn_n;
            pf::HttpResult c = pf::http_post(leak_srv.url, "/r", g_body, 32, nullptr, 60);
            if (c.outcome == pf::HttpOutcome::recv_timeout) ++to_n;
        }
        server_stop(&leak_srv);
    }
    int fd1 = count_fds();
    struct mallinfo2 m1 = mallinfo2();
    printf("  rounds=%d dns=%d conn=%d timeout=%d；fd %d -> %d；heap uordblks %zu -> %zu (delta %lld) hblkhd %zu -> %zu\n",
           rounds, dns_n, conn_n, to_n, fd0, fd1, m0.uordblks, m1.uordblks,
           (long long)m1.uordblks - (long long)m0.uordblks, m0.hblkhd, m1.hblkhd);
    CHECK(fd0 == fd1, "连续失败后 fd 数应不变（%d -> %d）", fd0, fd1);
    CHECK(dns_n == rounds && conn_n == rounds && to_n == rounds, "失败分类计数不符");
    CHECK(m1.uordblks <= m0.uordblks + 256 * 1024, "堆增长过大: %lld",
          (long long)m1.uordblks - (long long)m0.uordblks);
    pf::HttpResult after = pf::http_post("http://127.0.0.1:1", "/r", nullptr, 0, nullptr, 100);
    CHECK(after.outcome == pf::HttpOutcome::connect_failed, "失败后仍应可继续调用");

    printf("--- J 失败/超时后仍能继续工作 ---\n");
    Server good{};
    if (server_start(&good, AF_INET, 5)) {
        pf::HttpResult okr = pf::http_post(good.url, "/notify/request", g_body, 64, nullptr, 500);
        printf("  J-after-failures  url=%-34s -> %-14s status=%d\n", good.url,
               pf::http_outcome_name(okr.outcome), okr.status);
        CHECK(okr.outcome == pf::HttpOutcome::ok && okr.status == 200, "J 应成功，实际 %s",
              pf::http_outcome_name(okr.outcome));
        server_stop(&good);
    }

    if (g_fail == 0) { printf("Q051TEST PASS\n"); return 0; }
    printf("Q051TEST FAIL (%d)\n", g_fail);
    return 2;
}
