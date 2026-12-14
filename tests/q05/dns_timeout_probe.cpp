// Q-05 只读探针：DNS/连接/读取/整体超时的实际行为（链接生产 forward/http.cpp + delivery.h）
//
//  A  数字 IP 拒绝（基线）
//  B  NXDOMAIN（.invalid）耗时与分类
//  B2 每次新子域（绕过负缓存）：逐事件 DNS 成本
//  B3 localhost（AF_UNSPEC 多地址）连接尝试
//  C  静默服务端：读取超时 ≈ timeout_ms
//  D  逐字节慢速响应：验证"没有整体请求超时"（读取侧）
//  E  重复 NXDOMAIN：fd 泄漏与 sender 可继续性
//  F  投递分类：DNS/连接失败 -> provably_undelivered -> 会重试一次
//  G  慢读服务端 + 2 MiB 请求体：验证发送侧也会超过 timeout_ms
//
// 运行：设备端（shell）。每用例 30 s 硬上限；不修改配置/系统状态。

#include "forward/delivery.h"
#include "forward/http.h"

#include <arpa/inet.h>
#include <dirent.h>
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

uint8_t g_small[1024];
uint8_t g_big[64 * 1024 * 1024];  // 故意远大于 loopback socket 缓冲，以复现发送侧慢速

struct Post {
    const char* url;
    int timeout_ms;
    const uint8_t* body;
    size_t body_len;
    std::atomic<bool> done{false};
    pf::HttpOutcome outcome = pf::HttpOutcome::connect_failed;
    int status = 0;
    size_t bytes = 0;
};

void* run_post(void* p) {
    Post* a = static_cast<Post*>(p);
    pf::HttpResult r = pf::http_post(a->url, "/notify/request", a->body, a->body_len, nullptr,
                                     a->timeout_ms);
    a->outcome = r.outcome;
    a->status = r.status;
    a->bytes = r.bytes_sent;
    a->done.store(true);
    return nullptr;
}

bool do_post(const char* name, const char* url, int timeout_ms, const uint8_t* body, size_t len,
             uint64_t* elapsed_out = nullptr) {
    Post pr{};
    pr.url = url;
    pr.timeout_ms = timeout_ms;
    pr.body = body;
    pr.body_len = len;
    pthread_t th;
    pthread_create(&th, nullptr, run_post, &pr);
    uint64_t t0 = now_ms();
    bool finished = false;
    for (int i = 0; i < 3000; ++i) {   // 30s
        if (pr.done.load()) { finished = true; break; }
        usleep(10 * 1000);
    }
    uint64_t dt = now_ms() - t0;
    if (elapsed_out) *elapsed_out = dt;
    if (!finished) {
        printf("  %-18s url=%-44s -> 30s 仍未返回（仍在阻塞；分离线程）\n", name, url);
        pthread_detach(th);
        return false;
    }
    pthread_join(th, nullptr);
    printf("  %-18s url=%-44s timeout=%dms -> outcome=%-14s status=%d sent=%zu 实际耗时=%llu ms\n",
           name, url, timeout_ms, pf::http_outcome_name(pr.outcome), pr.status, pr.bytes,
           (unsigned long long)dt);
    return true;
}

// ---------- 测试服务端（每实例独立） ----------
struct Server {
    int fd = -1;
    int mode = 0;   // 1=silent, 2=trickle（150ms/字节）, 3=slow-read（64KiB/50ms）
    std::atomic<bool> stop{false};
    pthread_t th{};
    int conns[8] = {0};
    std::atomic<int> nconn{0};
    char url[64] = {0};
};

void* server_main(void* p) {
    Server* s = static_cast<Server*>(p);
    while (!s->stop.load()) {
        int c = accept(s->fd, nullptr, nullptr);
        if (c < 0) {
            if (s->stop.load()) break;
            usleep(10 * 1000);
            continue;
        }
        int n = s->nconn.fetch_add(1);
        if (n < 8) s->conns[n] = c;
        if (s->mode == 2) {
            const char* prefix = "HTTP/1.1 200";
            (void)!write(c, prefix, strlen(prefix));
            const char* bytes = " OK\r\n";
            for (const char* q = bytes; *q && !s->stop.load(); ++q) {
                usleep(150 * 1000);
                (void)!write(c, q, 1);
            }
        } else if (s->mode == 3) {
            static uint8_t tmp[262144];
            while (!s->stop.load()) {
                ssize_t r = read(c, tmp, sizeof(tmp));
                if (r <= 0) {
                    if (r < 0 && errno == EINTR) continue;
                    break;
                }
                usleep(50 * 1000);
            }
        }
    }
    return nullptr;
}

bool server_start(Server* s, int mode) {
    s->fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    socklen_t slen = sizeof(sa);
    if (s->fd < 0 || bind(s->fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
        listen(s->fd, 8) != 0 || getsockname(s->fd, reinterpret_cast<sockaddr*>(&sa), &slen) != 0) {
        if (s->fd >= 0) close(s->fd);
        return false;
    }
    s->mode = mode;
    snprintf(s->url, sizeof(s->url), "http://127.0.0.1:%d", ntohs(sa.sin_port));
    pthread_create(&s->th, nullptr, server_main, s);
    return true;
}

void server_stop(Server* s) {
    s->stop.store(true);
    if (s->fd >= 0) { shutdown(s->fd, SHUT_RDWR); close(s->fd); }
    pthread_join(s->th, nullptr);
    for (int i = 0; i < s->nconn.load() && i < 8; ++i) if (s->conns[i]) close(s->conns[i]);
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("Q05 DNS/超时只读探针（生产 http.cpp；无配置/系统改动）\n");
    for (size_t i = 0; i < sizeof(g_small); ++i) g_small[i] = static_cast<uint8_t>(i);
    for (size_t i = 0; i < sizeof(g_big); ++i) g_big[i] = static_cast<uint8_t>(i * 7u);

    printf("--- A 数字 IP 拒绝（基线）---\n");
    do_post("A-refused", "http://127.0.0.1:1", 500, g_small, 64);

    printf("--- B NXDOMAIN（.invalid）---\n");
    do_post("B-nxdomain", "http://q05-does-not-exist.invalid:80", 500, g_small, 64);

    printf("--- B2 每次新子域（绕过负缓存）---\n");
    {
        uint64_t sum = 0, mx = 0;
        int bad = 0;
        const int n = 10;
        for (int i = 0; i < n; ++i) {
            char url[96];
            snprintf(url, sizeof(url), "http://x%d.y%d.q05.invalid:80", i, getpid() & 0xffff);
            uint64_t t = now_ms();
            pf::HttpResult r = pf::http_post(url, "/notify/request", g_small, 64, nullptr, 500);
            uint64_t d = now_ms() - t;
            if (r.outcome != pf::HttpOutcome::connect_failed) ++bad;
            sum += d;
            if (d > mx) mx = d;
        }
        printf("  %d 个新子域（未命中缓存）: avg=%llu ms max=%llu ms 非预期 outcome=%d\n", n,
               (unsigned long long)(sum / n), (unsigned long long)mx, bad);
    }

    printf("--- B3 localhost（AF_UNSPEC 多地址）---\n");
    do_post("B3-localhost", "http://localhost:1", 500, g_small, 64);

    printf("--- C 静默服务端（读取超时）---\n");
    Server silent{};
    if (server_start(&silent, 1)) {
        do_post("C-silent", silent.url, 300, g_small, 64);
    } else {
        printf("  无法建立静默服务端，跳过\n");
    }

    printf("--- D 慢速逐字节响应（整体超时是否存在，读取侧）---\n");
    Server trickle{};
    if (server_start(&trickle, 2)) {
        do_post("D-trickle", trickle.url, 300, g_small, 64);   // 期望 ≈ 5×150ms > 300ms
    } else {
        printf("  无法建立 trickle 服务端，跳过\n");
    }

    printf("--- G 慢读 + 64 MiB 请求体（发送侧总时长；远超 loopback 缓冲）---\n");
    Server slowread{};
    if (server_start(&slowread, 3)) {
        do_post("G-slowread", slowread.url, 300, g_big, sizeof(g_big));
    } else {
        printf("  无法建立 slow-read 服务端，跳过\n");
    }

    printf("--- E 重复 NXDOMAIN（fd 泄漏 / 可继续性）---\n");
    int fd0 = count_fds();
    int rounds = 0;
    uint64_t sum = 0, mx = 0;
    uint64_t start = now_ms();
    for (int i = 0; i < 100; ++i) {
        if (now_ms() - start > 15000) break;
        uint64_t t = now_ms();
        pf::HttpResult r = pf::http_post("http://q05-does-not-exist.invalid:80", "/notify/request",
                                         nullptr, 0, nullptr, 500);
        uint64_t dt = now_ms() - t;
        if (r.outcome != pf::HttpOutcome::connect_failed) {
            printf("  非预期 outcome=%s\n", pf::http_outcome_name(r.outcome));
        }
        sum += dt;
        if (dt > mx) mx = dt;
        ++rounds;
    }
    int fd1 = count_fds();
    printf("  rounds=%d avg=%llu ms max=%llu ms；fd %d -> %d（delta %d）\n", rounds,
           (unsigned long long)(rounds ? sum / rounds : 0), (unsigned long long)mx, fd0, fd1,
           fd1 - fd0);
    server_stop(&silent);
    server_stop(&trickle);
    server_stop(&slowread);

    printf("--- F 投递分类（DNS/连接失败）---\n");
    pf::Delivery d1 = pf::classify_delivery(pf::HttpOutcome::connect_failed, 0);
    printf("  connect_failed -> %s, should_retry=%d（DNS 失败会触发 sender 重试一次）\n",
           pf::delivery_name(d1), pf::should_retry(d1) ? 1 : 0);
    pf::Delivery d2 = pf::classify_delivery(pf::HttpOutcome::recv_timeout, 128);
    printf("  recv_timeout    -> %s, should_retry=%d\n", pf::delivery_name(d2),
           pf::should_retry(d2) ? 1 : 0);

    printf("Q05 PROBE DONE\n");
    return 0;
}
