// 发送端阻塞时长探针（只读；链接生产 forward/http.cpp，不改生产代码）
//
// 目的：队列"满"丢弃的根因是 sender 单线程串行 HTTP。本程序测量三类对端在
// timeout_ms 内的实际阻塞时长，用于估算 8 槽队列在故障接收端下的填满时间。
//  A 端口拒绝（connect_failed）        —— 正常应 <1 ms
//  B 可连接但对端不回状态行（silent）  —— 应 ≈ timeout_ms（recv_timeout）
//  C 黑洞地址（无路由/丢 SYN）         —— 观察 connect 是否被 timeout_ms 约束
//
// 运行：设备端（shell）。每条用例有 10 s 硬上限（pthread_timedjoin_np）。

#include "forward/http.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace {

uint64_t now_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

struct Probe {
    const char* url;
    int timeout_ms;
    uint8_t body[1024];
    std::atomic<bool> done{false};
    pf::HttpOutcome outcome = pf::HttpOutcome::connect_failed;
    int status = 0;
    size_t bytes = 0;
};

void* run_probe(void* p) {
    Probe* pr = static_cast<Probe*>(p);
    pf::HttpResult r = pf::http_post(pr->url, "/notify/request", pr->body, sizeof(pr->body),
                                     nullptr, pr->timeout_ms);
    pr->outcome = r.outcome;
    pr->status = r.status;
    pr->bytes = r.bytes_sent;
    pr->done.store(true);
    return nullptr;
}

void do_probe(const char* name, const char* url, int timeout_ms) {
    Probe pr{};
    pr.url = url;
    pr.timeout_ms = timeout_ms;
    for (size_t i = 0; i < sizeof(pr.body); ++i) pr.body[i] = static_cast<uint8_t>(i * 7u);
    pthread_t th;
    pthread_create(&th, nullptr, run_probe, &pr);
    uint64_t t0 = now_ms();
    bool finished = false;
    for (int i = 0; i < 1000; ++i) {   // 硬上限 10s
        if (pr.done.load()) { finished = true; break; }
        usleep(10 * 1000);
    }
    uint64_t dt = now_ms() - t0;
    if (!finished) {
        printf("  %-14s url=%-28s -> JOIN-TIMEOUT(>10s) 仍在阻塞（不等待，进程退出回收）\n", name, url);
        pthread_detach(th);
        return;
    }
    pthread_join(th, nullptr);
    printf("  %-14s url=%-28s timeout=%dms -> outcome=%s status=%d bytes=%zu 实际耗时=%llu ms\n",
           name, url, timeout_ms, pf::http_outcome_name(pr.outcome), pr.status, pr.bytes,
           (unsigned long long)dt);
}

int g_listen_fd = -1;
std::atomic<bool> g_stop{false};
int g_conns[16] = {0};
std::atomic<int> g_nconn{0};

void* silent_server(void*) {
    while (!g_stop.load()) {
        int fd = accept(g_listen_fd, nullptr, nullptr);
        if (fd < 0) { usleep(10 * 1000); continue; }
        int n = g_nconn.fetch_add(1);
        if (n < 16) g_conns[n] = fd;   // 故意不回任何字节
    }
    return nullptr;
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("HTTP-STALL 发送端阻塞探针（生产 http.cpp）\n");

    // B 用的静默服务器（loopback）
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    socklen_t slen = sizeof(sa);
    if (lfd < 0 || bind(lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0 ||
        listen(lfd, 8) != 0 || getsockname(lfd, reinterpret_cast<sockaddr*>(&sa), &slen) != 0) {
        printf("  无法建立静默服务器，跳过 B\n");
        lfd = -1;
    }
    g_listen_fd = lfd;
    pthread_t srv;
    if (lfd >= 0) pthread_create(&srv, nullptr, silent_server, nullptr);

    char silent_url[64] = {0};
    if (lfd >= 0) snprintf(silent_url, sizeof(silent_url), "http://127.0.0.1:%d", ntohs(sa.sin_port));

    do_probe("A-refused", "http://127.0.0.1:1", 1000);
    if (lfd >= 0) do_probe("B-silent", silent_url, 1000);
    do_probe("C-blackhole", "http://192.0.2.1:9", 1000);
    do_probe("D-testnet2", "http://203.0.113.1:9", 1000);

    g_stop.store(true);
    if (lfd >= 0) {
        shutdown(lfd, SHUT_RDWR);
        close(lfd);
        pthread_join(srv, nullptr);
        for (int i = 0; i < g_nconn.load() && i < 16; ++i) if (g_conns[i]) close(g_conns[i]);
    }
    printf("HTTP-STALL DONE\n");
    return 0;
}
