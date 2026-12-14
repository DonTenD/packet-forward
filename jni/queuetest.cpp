// 队列并发自测（设备端运行）：验证 P0-1/P0-2 修复后的语义
//   1 空队列  2 填满 32  3 第 33 条被拒  4 满后消费再压  5 单生产者并发
//   6 多生产者竞争（try-lock） 7 payload 完整性 8 元数据一致性 9 dropped 统计 10 压力
#include "forward/queue.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <unistd.h>

namespace {
std::atomic<int> g_fail{0};

#define CHECK(cond, fmt, ...)                                              \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("  FAIL %s:%d  " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            g_fail.fetch_add(1);                                           \
        }                                                                  \
    } while (0)

// 测试负载：整段由 seq 派生，任何撕裂/串包都会导致校验失败
void fill(uint32_t seq, uint8_t* p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>((seq * 131u + i * 17u) & 0xFFu);
}
bool verify(uint32_t seq, const uint8_t* p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i)
        if (p[i] != static_cast<uint8_t>((seq * 131u + i * 17u) & 0xFFu)) return false;
    return true;
}

pf::Ring* R = nullptr;

void t1_empty() {
    printf("[1] 空队列\n");
    pf::Item meta{};
    uint8_t buf[64];
    uint32_t len = 0;
    CHECK(R->pop(meta, buf, sizeof(buf), &len) == false, "空队列 pop 应为 false");
    CHECK(R->dropped() == 0, "空队列不应有 dropped");
}

void t2_fill_and_drain() {
    printf("[2] 填满 32 条\n");
    uint8_t data[64];
    for (uint32_t i = 1; i <= pf::kSlots; ++i) {
        fill(i, data, sizeof(data));
        pf::PushResult r = R->push_ex(pf::DIR_REQ, i, "0123456789abcdef", 1000 + i, 42, 88,
                                      data, sizeof(data));
        CHECK(r == pf::PushResult::ok, "第 %u 条应入队，实际 %d", i, static_cast<int>(r));
    }
    pf::Item meta{};
    uint8_t out[64];
    uint32_t len = 0;
    for (uint32_t i = 1; i <= pf::kSlots; ++i) {
        bool ok = R->pop(meta, out, sizeof(out), &len);
        CHECK(ok, "第 %u 条应能取出", i);
        CHECK(meta.seq == i, "seq 期望 %u 实际 %u", i, meta.seq);
        CHECK(meta.plain_len == sizeof(data), "plain_len 期望 %zu 实际 %u", sizeof(data), meta.plain_len);
        CHECK(meta.frame_len == 88, "frame_len 期望 88 实际 %u", meta.frame_len);
        CHECK(meta.dir == pf::DIR_REQ, "dir 期望 REQ");
        CHECK(strcmp(meta.id, "0123456789abcdef") == 0, "id 不一致: %s", meta.id);
        CHECK(verify(meta.seq, out, len), "payload 校验失败 seq=%u", meta.seq);
    }
    CHECK(R->pop(meta, out, sizeof(out), &len) == false, "取空后 pop 应为 false");
}

void t3_reject_33rd() {
    printf("[3] 第 33 条被拒绝\n");
    uint8_t data[64];
    for (uint32_t i = 1; i <= pf::kSlots; ++i) {
        fill(i, data, sizeof(data));
        R->push_ex(pf::DIR_REQ, i, nullptr, 0, 0, 0, data, sizeof(data));
    }
    uint64_t before = R->dropped_full();
    fill(999, data, sizeof(data));
    pf::PushResult r = R->push_ex(pf::DIR_REQ, 999, nullptr, 0, 0, 0, data, sizeof(data));
    CHECK(r == pf::PushResult::full, "第 33 条应返回 full，实际 %d", static_cast<int>(r));
    CHECK(R->dropped_full() == before + 1, "dropped_full 应 +1");
}

void t4_full_then_consume() {
    printf("[4] 满 -> 消费一条 -> 再压\n");
    pf::Item meta{};
    uint8_t out[64];
    uint32_t len = 0;
    CHECK(R->pop(meta, out, sizeof(out), &len), "应能消费一条");
    uint8_t data[64];
    fill(1001, data, sizeof(data));
    pf::PushResult r = R->push_ex(pf::DIR_RESP, 1001, nullptr, 0, 0, 0, data, sizeof(data));
    CHECK(r == pf::PushResult::ok, "消费后应能再压，实际 %d", static_cast<int>(r));
    // 清空
    while (R->pop(meta, out, sizeof(out), &len)) {
    }
}

// ---------------- 并发 ----------------
struct ProducerArg {
    int id;
    uint32_t count;
};
struct ConsumedStat {
    std::atomic<uint64_t> n{0};
    std::atomic<uint64_t> bad{0};
};

ConsumedStat g_cons;
std::atomic<bool> g_stop{false};
uint32_t g_last_seq[8] = {0};

void* consumer(void*) {
    // 2 MiB 不能放线程栈（Android 默认 pthread 栈 ~1 MiB）；单消费者，放静态区
    static uint8_t buf[pf::kSlotBytes];
    pf::Item meta{};
    uint32_t len = 0;
    while (!g_stop.load(std::memory_order_relaxed) || true) {
        if (!R->pop(meta, buf, sizeof(buf), &len)) {
            if (g_stop.load()) {
                // 退出前把剩余排干
                bool drained_any = false;
                while (R->pop(meta, buf, sizeof(buf), &len)) {
                    g_cons.n.fetch_add(1);
                    if (!verify(meta.seq, buf, len) || meta.plain_len != len) g_cons.bad.fetch_add(1);
                }
                (void)drained_any;
                break;
            }
            continue;
        }
        g_cons.n.fetch_add(1);
        // payload + 元数据一致性
        if (!verify(meta.seq, buf, len) || meta.plain_len != len) {
            g_cons.bad.fetch_add(1);
        }
        // 同方向 seq 必须严格递增（重复/乱序都会被抓到）
        if (meta.dir == pf::DIR_REQ) {
            int id = meta.tid & 7;
            if (meta.seq <= g_last_seq[id]) g_cons.bad.fetch_add(1);
            g_last_seq[id] = meta.seq;
        }
    }
    return nullptr;
}

void* producer(void* arg) {
    ProducerArg* a = static_cast<ProducerArg*>(arg);
    uint8_t data[1024];
    for (uint32_t seq = 1; seq <= a->count; ++seq) {
        fill(seq, data, sizeof(data));
        // 测试侧用重试保证"最终入队"，从而能验证投递路径完整性；
        // 队列本身不阻塞：full/contended 都是立即返回。
        for (;;) {
            pf::PushResult r = R->push_ex(pf::DIR_REQ, seq, nullptr, 0,
                                          static_cast<uint32_t>(a->id), 88 + sizeof(data), data,
                                          sizeof(data));
            if (r == pf::PushResult::ok) break;
            if (a->id < 0) break;   // 不会发生
        }
    }
    return nullptr;
}

void run_concurrent(int producers, uint32_t per_producer) {
    g_stop.store(false);
    g_cons.n.store(0);
    g_cons.bad.store(0);
    memset(g_last_seq, 0, sizeof(g_last_seq));

    pthread_t cons;
    pthread_create(&cons, nullptr, consumer, nullptr);
    ProducerArg args[4];
    pthread_t prod[4];
    for (int i = 0; i < producers; ++i) {
        args[i] = {i, per_producer};
        pthread_create(&prod[i], nullptr, producer, &args[i]);
    }
    for (int i = 0; i < producers; ++i) pthread_join(prod[i], nullptr);
    g_stop.store(true);
    pthread_join(cons, nullptr);
}

void t5_single_producer() {
    printf("[5] 单生产者/单消费者 并发 20 万条\n");
    run_concurrent(1, 200000);
    CHECK(g_cons.bad.load() == 0, "并发中出现损坏/乱序/重复：%llu",
          static_cast<unsigned long long>(g_cons.bad.load()));
    CHECK(g_cons.n.load() == 200000, "消费数应为 20 万，实际 %llu",
          static_cast<unsigned long long>(g_cons.n.load()));
}

void t6_multi_producer() {
    printf("[6] 3 生产者竞争（try-lock）各 5 万条\n");
    uint64_t contended_before = R->dropped_contended();
    run_concurrent(3, 50000);
    CHECK(g_cons.bad.load() == 0, "多生产者下出现损坏：%llu",
          static_cast<unsigned long long>(g_cons.bad.load()));
    CHECK(g_cons.n.load() == 150000, "消费数应为 15 万，实际 %llu",
          static_cast<unsigned long long>(g_cons.n.load()));
    printf("      contended=%llu\n",
           static_cast<unsigned long long>(R->dropped_contended() - contended_before));
}

void t7_oversize() {
    printf("[7] 超 64KB 单包被拒\n");
    static uint8_t big[pf::kSlotBytes + 1];
    uint64_t before = R->dropped_too_big();
    pf::PushResult r = R->push_ex(pf::DIR_RESP, 1, nullptr, 0, 0, 0, big, sizeof(big));
    CHECK(r == pf::PushResult::too_big, "应为 too_big，实际 %d", static_cast<int>(r));
    CHECK(R->dropped_too_big() == before + 1, "dropped_too_big 应 +1");
    CHECK(R->dropped() == R->dropped_full() + R->dropped_too_big() + R->dropped_contended(),
          "dropped 总数应等于分类之和");
}

void t8_metadata_roundtrip() {
    printf("[8] 元数据往返（id/seq/frame_len/tid）\n");
    uint8_t data[32];
    fill(7, data, sizeof(data));
    R->push_ex(pf::DIR_RESP, 7, "fedcba9876543210", 123456789, 999, 4242, data, sizeof(data));
    pf::Item meta{};
    uint8_t out[32];
    uint32_t len = 0;
    CHECK(R->pop(meta, out, sizeof(out), &len), "应能取出");
    CHECK(meta.dir == pf::DIR_RESP, "dir");
    CHECK(meta.seq == 7, "seq");
    CHECK(meta.tid == 999, "tid");
    CHECK(meta.ts_ms == 123456789, "ts");
    CHECK(meta.frame_len == 4242, "frame_len");
    CHECK(strcmp(meta.id, "fedcba9876543210") == 0, "id");
    CHECK(len == sizeof(data), "len");
}

void t9_stress() {
    printf("[9] 压力：3 生产者 × 30 万\n");
    run_concurrent(3, 300000);
    CHECK(g_cons.bad.load() == 0, "压力下出现损坏：%llu",
          static_cast<unsigned long long>(g_cons.bad.load()));
    CHECK(g_cons.n.load() == 900000, "消费数应为 90 万，实际 %llu",
          static_cast<unsigned long long>(g_cons.n.load()));
}
}  // namespace

int main() {
    // kSlotBytes=2 MiB × kSlots=8 ≈ 16.8 MB，不能放主线程栈（真机会 stack overflow）；放静态区
    static pf::Ring ring;
    R = &ring;

    t1_empty();
    t2_fill_and_drain();
    t3_reject_33rd();
    t4_full_then_consume();
    t5_single_producer();
    t6_multi_producer();
    t7_oversize();
    t8_metadata_roundtrip();
    t9_stress();

    printf("\n最终统计: full=%llu too_big=%llu contended=%llu total=%llu\n",
           static_cast<unsigned long long>(R->dropped_full()),
           static_cast<unsigned long long>(R->dropped_too_big()),
           static_cast<unsigned long long>(R->dropped_contended()),
           static_cast<unsigned long long>(R->dropped()));
    if (g_fail.load() == 0) {
        printf("QUEUETEST PASS\n");
        return 0;
    }
    printf("QUEUETEST FAIL (%d)\n", g_fail.load());
    return 2;
}
