// Hook 日志路径只读探针（Q-03 审计用；不修改生产代码）
//
//  1) 观察 liblog 为 logd 建立的 socket：类型 / O_NONBLOCK / 阻塞标志
//  2) 测量 pf::logf（生产日志封装）单线程与 4 线程并发的调用耗时分布
//  3) 用 mallinfo2 观察 5 万次日志调用前后的堆变化（判断是否有每调用分配）
//  4) 测量典型 hook 日志格式（evt=...）的格式化成本（vsnprintf）与文件日志（flog 同类）成本
//
// 运行：设备端（shell）。不写 pf.log，只写 /data/local/tmp/logprobe.file。

#include "log.h"

#include <dirent.h>
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

uint64_t now_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

bool read_file(const char* path, char* out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return false;
    out[n] = 0;
    return true;
}

void dump_logd_sockets() {
    printf("--- liblog/logd socket 状态（/proc/self/fd）---\n");
    DIR* d = opendir("/proc/self/fd");
    if (!d) { printf("  无法打开 /proc/self/fd\n"); return; }
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        int fd = atoi(e->d_name);
        char link[256] = {0};
        char p[64];
        snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(p, link, sizeof(link) - 1);
        if (n <= 0) continue;
        link[n] = 0;
        if (strncmp(link, "socket:[", 8) != 0) continue;
        int type = -1;
        socklen_t tl = sizeof(type);
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl);
        char info[256] = {0};
        snprintf(p, sizeof(p), "/proc/self/fdinfo/%d", fd);
        read_file(p, info, sizeof(info));
        unsigned flags = 0;
        const char* fp = strstr(info, "flags:");
        if (fp) flags = static_cast<unsigned>(strtoul(fp + 6, nullptr, 8));
        printf("  fd=%d %s type=%d(%s) O_NONBLOCK=%d flags=0%o\n", fd, link, type,
               type == SOCK_DGRAM ? "DGRAM" : type == SOCK_SEQPACKET ? "SEQPACKET" :
               type == SOCK_STREAM ? "STREAM" : "?",
               (flags & 04000) ? 1 : 0, flags);
    }
    closedir(d);
}

struct Lat {
    uint64_t n = 0, sum = 0;
    uint64_t min = ~0ull, max = 0;
    uint32_t over_1ms = 0, over_10ms = 0;
    void add(uint64_t dt) {
        ++n; sum += dt;
        if (dt < min) min = dt;
        if (dt > max) max = dt;
        if (dt > 1000000) ++over_1ms;
        if (dt > 10000000) ++over_10ms;
    }
    void print(const char* name) const {
        printf("  %-18s n=%llu avg=%llu us min=%llu us max=%llu us  >1ms=%u >10ms=%u\n", name,
               (unsigned long long)n, (unsigned long long)(n ? sum / n / 1000 : 0),
               (unsigned long long)(min == ~0ull ? 0 : min / 1000),
               (unsigned long long)(max / 1000), over_1ms, over_10ms);
    }
};

void log_one() {
    // 与 record() 的 evt 行同量级（约 150 字符）
    LOGI("evt=REQ seq=%u tid=%u len=%u push=%d id=%s head=%s", 12345u, 29195u, 54084u, 0,
         "ABQPblztjRylU7YL",
         "....viewer_id..device..device_id. 1e4a1b03d1b6cd8a174a826f76e009f4.device_name.");
}

constexpr int kSingle = 20000;

struct ThreadArg { int n; Lat lat; };

void* thread_log(void* p) {
    ThreadArg* a = static_cast<ThreadArg*>(p);
    for (int i = 0; i < a->n; ++i) {
        uint64_t t0 = now_ns();
        log_one();
        a->lat.add(now_ns() - t0);
    }
    return nullptr;
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("HOOK-LOGGING 只读探针\n");

    // 第一次调用会建立 logd socket（一次性成本）
    uint64_t t0 = now_ns();
    log_one();
    uint64_t dt_first = now_ns() - t0;
    printf("首次 logf（含 liblog 初始化/logd socket）: %llu us\n",
           (unsigned long long)(dt_first / 1000));
    dump_logd_sockets();

    // 单线程延迟
    Lat single;
    for (int i = 0; i < kSingle; ++i) {
        uint64_t t = now_ns();
        log_one();
        single.add(now_ns() - t);
    }
    printf("--- 单线程 %d 次 ---\n", kSingle);
    single.print("LOGI(evt)");

    // 4 线程并发（模拟多生产者同时打日志：evt 前 8 条 + array 拒绝日志）
    Lat all;
    ThreadArg args[4];
    pthread_t th[4];
    constexpr int kPer = 5000;
    for (int i = 0; i < 4; ++i) { args[i].n = kPer; pthread_create(&th[i], nullptr, thread_log, &args[i]); }
    for (int i = 0; i < 4; ++i) { pthread_join(th[i], nullptr); all.n += args[i].lat.n; all.sum += args[i].lat.sum;
        if (args[i].lat.max > all.max) all.max = args[i].lat.max;
        if (args[i].lat.min < all.min) all.min = args[i].lat.min;
        all.over_1ms += args[i].lat.over_1ms; all.over_10ms += args[i].lat.over_10ms; }
    printf("--- 4 线程 × %d 次并发 ---\n", kPer);
    all.print("LOGI 并发");

    // 堆变化：5 万次调用
    struct mallinfo2 m0 = mallinfo2();
    Lat heap;
    for (int i = 0; i < 50000; ++i) {
        uint64_t t = now_ns();
        log_one();
        heap.add(now_ns() - t);
    }
    struct mallinfo2 m1 = mallinfo2();
    heap.print("LOGI 50k");
    printf("heap: uordblks %zu -> %zu (delta %lld B)  hblkhd %zu -> %zu  ordblks %zu -> %zu\n",
           m0.uordblks, m1.uordblks, (long long)m1.uordblks - (long long)m0.uordblks,
           m0.hblkhd, m1.hblkhd, m0.ordblks, m1.ordblks);

    // 仅格式化成本（生产 logf 内部就是 vsnprintf）
    Lat fmt;
    for (int i = 0; i < 50000; ++i) {
        char buf[1024];
        uint64_t t = now_ns();
        snprintf(buf, sizeof(buf), "evt=REQ seq=%u tid=%u len=%u push=%d id=%s head=%s", 12345u,
                 29195u, 54084u, 0, "ABQPblztjRylU7YL",
                 "....viewer_id..device..device_id. 1e4a1b03d1b6cd8a174a826f76e009f4.device_name.");
        fmt.add(now_ns() - t);
        if (buf[0] == 0) return 1;
    }
    fmt.print("snprintf(同格式)");

    // 文件日志同类成本（flog: vfprintf + fflush，每行一次）
    FILE* f = fopen("/data/local/tmp/logprobe.file", "a");
    Lat fio;
    if (f) {
        for (int i = 0; i < 200; ++i) {
            uint64_t t = now_ns();
            fprintf(f, "post dir=%d ok status=%d len=%u notifier=%s\n", i & 1, 200, 54084u,
                    "http://192.168.1.18:4706");
            fflush(f);
            fio.add(now_ns() - t);
        }
        fclose(f);
        unlink("/data/local/tmp/logprobe.file");
        printf("--- 文件日志同类（每行 vfprintf+fflush）---\n");
        fio.print("flog-like");
    }
    printf("HOOK-LOGGING PROBE DONE\n");
    return 0;
}
