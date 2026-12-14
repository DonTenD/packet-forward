// 队列高负载丢包/可观测性独立审计程序（只读；链接生产 forward/queue.hpp，不改生产代码）
//
//  A 容量与 drop-new：8 槽满后拒绝新包（不覆盖最旧），已入队数据完整
//  B 单包上限边界：len == kSlotBytes 可入队；len == kSlotBytes+1 -> too_big
//  C 突发 + 无消费者：前 8 条入队、其余全部 full；seq 空缺数 == drop 数
//  D/E1/E2 双生产者并发（2 MiB / 50 KiB / 400 B）：统计 ok/full/contended，
//      校验已入队负载无撕裂，并测量“成功入队”与“被丢弃”两种生产者路径的耗时
//  F pop 截断语义（消费者缓冲不足时）
//
// 运行：设备端（shell 即可）。

#include "forward/queue.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <time.h>

namespace {

int g_fail = 0;
#define CHECK(cond, fmt, ...)                                                     \
    do {                                                                          \
        if (!(cond)) { printf("  FAIL(line %d): " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

uint64_t now_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

pf::Ring R;   // 16.8 MB，放 BSS

void fill(uint32_t seq, uint8_t* p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>((seq * 131u + i * 17u) & 0xFFu);
}
bool verify(uint32_t seq, const uint8_t* p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i)
        if (p[i] != static_cast<uint8_t>((seq * 131u + i * 17u) & 0xFFu)) return false;
    return true;
}

// ---------------- A/B/C/F：单线程语义 ----------------
void test_capacity_dropnew() {
    printf("[A] 容量 8 + drop-new（满则拒绝新包，不覆盖最旧）\n");
    uint64_t full0 = R.dropped_full();
    uint8_t data[64];
    for (uint32_t i = 1; i <= pf::kSlots; ++i) {
        fill(i, data, sizeof(data));
        pf::PushResult r = R.push_ex(pf::DIR_REQ, i, "0123456789abcdef", 1000 + i, 1, 88,
                                     data, sizeof(data));
        CHECK(r == pf::PushResult::ok, "第 %u 条应入队，实际 %d", i, static_cast<int>(r));
    }
    fill(99, data, sizeof(data));
    pf::PushResult r9 = R.push_ex(pf::DIR_REQ, 99, nullptr, 0, 0, 0, data, sizeof(data));
    CHECK(r9 == pf::PushResult::full, "第 9 条应 full，实际 %d", static_cast<int>(r9));
    CHECK(R.dropped_full() - full0 == 1, "dropped_full 应 +1");
    pf::Item meta{};
    uint8_t out[64];
    uint32_t len = 0, popped = 0;
    while (R.pop(meta, out, sizeof(out), &len)) {
        ++popped;
        CHECK(meta.seq == popped, "顺序异常：期望 seq=%u 实际 %u", popped, meta.seq);
        CHECK(verify(meta.seq, out, len), "payload 损坏 seq=%u", meta.seq);
    }
    CHECK(popped == pf::kSlots, "应恰好弹出 8 条，实际 %u", popped);
    printf("      ok=%u full=1 popped=%u（=kSlots）payload 全部校验通过\n",
           (unsigned)pf::kSlots, popped);
}

void test_size_boundary() {
    printf("[B] 单包上限边界（kSlotBytes=%u）\n", (unsigned)pf::kSlotBytes);
    static uint8_t big[pf::kSlotBytes + 1];
    static uint8_t out[pf::kSlotBytes];
    memset(big, 0x5a, sizeof(big));
    uint64_t big0 = R.dropped_too_big();
    uint64_t t0 = now_ns();
    pf::PushResult ok = R.push_ex(pf::DIR_RESP, 1, nullptr, 0, 0, 0, big, pf::kSlotBytes);
    uint64_t dt_ok = now_ns() - t0;
    CHECK(ok == pf::PushResult::ok, "len==kSlotBytes 应入队，实际 %d", static_cast<int>(ok));
    pf::Item meta{};
    uint32_t len = 0;
    CHECK(R.pop(meta, out, sizeof(out), &len), "应可弹出");
    CHECK(len == pf::kSlotBytes, "len 应为 kSlotBytes，实际 %u", len);

    t0 = now_ns();
    pf::PushResult over = R.push_ex(pf::DIR_RESP, 2, nullptr, 0, 0, 0, big, sizeof(big));
    uint64_t dt_over = now_ns() - t0;
    CHECK(over == pf::PushResult::too_big, "len=kSlotBytes+1 应 too_big，实际 %d",
          static_cast<int>(over));
    CHECK(R.dropped_too_big() - big0 == 1, "dropped_too_big 应 +1");
    CHECK(!R.pop(meta, out, sizeof(out), &len), "too_big 不应入队");
    printf("      kSlotBytes 入队耗时=%llu us；+1 字节被拒耗时=%llu us\n",
           (unsigned long long)(dt_ok / 1000), (unsigned long long)(dt_over / 1000));
}

void test_burst_without_consumer() {
    printf("[C] 突发 1000 条 + 无消费者：drop-new 与 seq 空缺\n");
    uint64_t f0 = R.dropped_full();
    uint8_t data[64];
    uint32_t ok = 0, full = 0, other = 0;
    for (uint32_t seq = 1; seq <= 1000; ++seq) {
        fill(seq, data, sizeof(data));
        pf::PushResult r = R.push_ex(pf::DIR_REQ, seq, nullptr, 0, 0, 0, data, sizeof(data));
        if (r == pf::PushResult::ok) ++ok;
        else if (r == pf::PushResult::full) ++full;
        else ++other;
    }
    CHECK(ok == pf::kSlots, "应只接受 8 条，实际 %u", ok);
    CHECK(full == 1000 - pf::kSlots, "其余应全部 full，实际 %u", full);
    CHECK(other == 0, "不应出现其它结果: %u", other);
    CHECK(R.dropped_full() - f0 == full, "dropped_full 增量应等于 full");

    pf::Item meta{};
    uint8_t out[64];
    uint32_t len = 0, popped = 0, last = 0;
    bool ordered = true, intact = true;
    while (R.pop(meta, out, sizeof(out), &len)) {
        ++popped;
        if (meta.seq != popped) ordered = false;
        if (!verify(meta.seq, out, len)) intact = false;
        last = meta.seq;
    }
    CHECK(popped == ok, "弹出数应等于接受数");
    CHECK(ordered, "已接受事件顺序应严格递增");
    CHECK(intact, "已接受事件负载应完整");
    CHECK(last == ok, "接受的应是前 %u 个 seq，实际最后一条 seq=%u", ok, last);
    const uint32_t attempted = 1000;
    CHECK(attempted - popped == full, "seq 空缺(%u) 应等于丢弃数(%u)", attempted - popped, full);
    printf("      ok=%u full=%u popped=%u 最后seq=%u 空缺=%u（==丢弃数）\n",
           ok, full, popped, last, attempted - popped);
}

void test_pop_truncation() {
    printf("[F] pop 截断语义（消费者缓冲不足）\n");
    uint8_t data[100];
    fill(7, data, sizeof(data));
    CHECK(R.push_ex(pf::DIR_REQ, 7, nullptr, 0, 0, 0, data, sizeof(data)) == pf::PushResult::ok,
          "入队应成功");
    pf::Item meta{};
    uint8_t small[50];
    uint32_t len = 0;
    CHECK(R.pop(meta, small, sizeof(small), &len), "应能弹出");
    CHECK(len == sizeof(small), "out_len 应被截断为 50，实际 %u", len);
    CHECK(!R.pop(meta, small, sizeof(small), &len), "截断后该条仍被消费，队列应空");
    printf("      out_cap=50 < len=100 -> out_len=50，条目被消费（生产用 out_cap=kSlotBytes，不触发）\n");
}

// ---------------- D/E：双生产者并发（不同 payload 大小） ----------------
struct ProdArg {
    int id = 0;
    int n = 0;
    uint32_t len = 0;
    std::atomic<uint64_t> ok{0}, full{0}, contended{0}, too_big{0};
    std::atomic<uint64_t> ok_max_ns{0}, drop_max_ns{0}, ok_sum_ns{0};
};

static uint8_t g_buf[2][pf::kSlotBytes];
static uint8_t g_out[pf::kSlotBytes];
static std::atomic<bool> g_stop{false};
static std::atomic<uint64_t> g_popped{0}, g_bad{0};

void* producer2(void* p) {
    ProdArg* a = static_cast<ProdArg*>(p);
    memset(g_buf[a->id], 0xA0 + a->id, a->len);
    for (int i = 0; i < a->n; ++i) {
        uint32_t seq = static_cast<uint32_t>(a->id * 1000000 + i);
        uint64_t t0 = now_ns();
        pf::PushResult r = R.push_ex(pf::DIR_REQ, seq, nullptr, 0, static_cast<uint32_t>(a->id),
                                     0, g_buf[a->id], a->len);
        uint64_t dt = now_ns() - t0;
        if (r == pf::PushResult::ok) {
            a->ok.fetch_add(1);
            a->ok_sum_ns.fetch_add(dt);
            uint64_t m = a->ok_max_ns.load();
            while (dt > m && !a->ok_max_ns.compare_exchange_weak(m, dt)) {}
        } else {
            if (r == pf::PushResult::full) a->full.fetch_add(1);
            else if (r == pf::PushResult::contended) a->contended.fetch_add(1);
            else a->too_big.fetch_add(1);
            uint64_t m = a->drop_max_ns.load();
            while (dt > m && !a->drop_max_ns.compare_exchange_weak(m, dt)) {}
        }
    }
    return nullptr;
}

void* consumer2(void*) {
    pf::Item meta{};
    uint32_t len = 0;
    for (;;) {
        if (g_stop.load(std::memory_order_acquire)) {
            while (R.pop(meta, g_out, sizeof(g_out), &len)) {
                g_popped.fetch_add(1);
                const uint8_t want = static_cast<uint8_t>(0xA0 + (meta.tid & 1));
                if (len != meta.plain_len) { g_bad.fetch_add(1); continue; }
                for (uint32_t i = 0; i < len; ++i)
                    if (g_out[i] != want) { g_bad.fetch_add(1); break; }
            }
            break;
        }
        if (!R.pop(meta, g_out, sizeof(g_out), &len)) continue;
        g_popped.fetch_add(1);
        const uint8_t want = static_cast<uint8_t>(0xA0 + (meta.tid & 1));
        if (len != meta.plain_len) { g_bad.fetch_add(1); continue; }
        for (uint32_t i = 0; i < len; ++i)
            if (g_out[i] != want) { g_bad.fetch_add(1); break; }
    }
    return nullptr;
}

void run_twoproducer(const char* name, uint32_t len, int per) {
    printf("%s：2 生产者 × %u B × %d 次\n", name, len, per);
    uint64_t f0 = R.dropped_full(), c0 = R.dropped_contended();
    g_stop.store(false);
    g_popped.store(0);
    g_bad.store(0);
    pthread_t cons;
    pthread_create(&cons, nullptr, consumer2, nullptr);
    ProdArg args[2];
    pthread_t prod[2];
    for (int i = 0; i < 2; ++i) {
        args[i].id = i;
        args[i].n = per;
        args[i].len = len;
        pthread_create(&prod[i], nullptr, producer2, &args[i]);
    }
    for (int i = 0; i < 2; ++i) pthread_join(prod[i], nullptr);
    g_stop.store(true);
    pthread_join(cons, nullptr);

    const uint64_t attempts = static_cast<uint64_t>(2) * per;
    uint64_t ok = args[0].ok + args[1].ok;
    uint64_t full = args[0].full + args[1].full;
    uint64_t cont = args[0].contended + args[1].contended;
    uint64_t big = args[0].too_big + args[1].too_big;
    printf("      attempts=%llu ok=%llu full=%llu contended=%llu too_big=%llu popped=%llu\n",
           (unsigned long long)attempts, (unsigned long long)ok, (unsigned long long)full,
           (unsigned long long)cont, (unsigned long long)big,
           (unsigned long long)g_popped.load());
    printf("      成功入队延迟 avg=%llu us max=%llu us；被丢弃 max=%llu us\n",
           (unsigned long long)(ok ? (args[0].ok_sum_ns + args[1].ok_sum_ns) / ok / 1000 : 0),
           (unsigned long long)((args[0].ok_max_ns > args[1].ok_max_ns ? args[0].ok_max_ns
                                                                       : args[1].ok_max_ns) / 1000),
           (unsigned long long)((args[0].drop_max_ns > args[1].drop_max_ns ? args[0].drop_max_ns
                                                                           : args[1].drop_max_ns) / 1000));
    CHECK(ok + full + cont + big == attempts, "结果分类之和应等于尝试数");
    CHECK(g_popped.load() == ok, "弹出数应等于接受数（不得重复/丢失已接受项）");
    CHECK(g_bad.load() == 0, "已接受负载出现撕裂/错配 %llu 次",
          (unsigned long long)g_bad.load());
    CHECK(R.dropped_full() - f0 == full, "dropped_full 增量应等于 full");
    CHECK(R.dropped_contended() - c0 == cont, "dropped_contended 增量应等于 contended");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    printf("QUEUE-HIGHLOAD 独立审计（生产 queue.hpp，未改生产代码）\n");
    printf("kSlots=%u kSlotBytes=%u（%.1f MiB）\n", (unsigned)pf::kSlots,
           (unsigned)pf::kSlotBytes, pf::kSlots * pf::kSlotBytes / 1048576.0);
    test_capacity_dropnew();
    test_size_boundary();
    test_burst_without_consumer();
    test_pop_truncation();
    run_twoproducer("[D] 2 MiB", pf::kSlotBytes, 300);
    run_twoproducer("[E1] 50 KiB", 50 * 1024, 3000);
    run_twoproducer("[E2] 400 B", 400, 20000);
    printf("\n最终计数: full=%llu too_big=%llu contended=%llu total=%llu\n",
           (unsigned long long)R.dropped_full(), (unsigned long long)R.dropped_too_big(),
           (unsigned long long)R.dropped_contended(), (unsigned long long)R.dropped());
    if (g_fail == 0) { printf("QUEUE-HIGHLOAD PASS\n"); return 0; }
    printf("QUEUE-HIGHLOAD FAIL (%d)\n", g_fail);
    return 2;
}
