#pragma once
#include <atomic>
#include <cstdint>
#include <cstring>

namespace pf {

enum Dir : uint8_t { DIR_REQ = 0, DIR_RESP = 1 };

constexpr size_t kSlotBytes = 2 * 1024 * 1024;  // 单包上限（超过直接丢，不阻塞游戏）；64KB 会丢掉 /api/user/home 这类大包
constexpr size_t kSlots     = 8;                // 8 × 2MB = 16 MB 固定占用（原 32 × 64KB = 2 MB）

struct Item {
    uint8_t  dir;
    uint8_t  has_id;
    uint64_t ts_ms;
    uint32_t tid;
    uint32_t seq;        // 生产者侧单调序号（同一方向内递增），便于验证顺序/重复
    uint32_t frame_len;
    uint32_t plain_len;
    char     id[17];
};

enum class PushResult : uint8_t {
    ok = 0,         // 入队成功
    too_big = 1,    // 单包 > kSlotBytes，未入队
    full = 2,       // 队列已满（32 条），按"拒绝新包"策略丢弃
    contended = 3,  // 与另一生产者竞争失败，丢弃新包（不阻塞）
};

// 环形缓冲：**消费者独占写 `tail_`**；生产者只写 `head_` 与对应 slot。
//
// 并发模型（明确定义，不夸大）：
//   · 单消费者（sender 线程）—— `pop()` 只被 sender 调用。
//   · 生产者可以是多个线程（`hook_compress` / `hook_decompress` 可能不在同一线程）。
//     生产者之间用 `std::atomic_flag` 做**非阻塞 try-lock** 串行化：
//       - 拿到锁：正常入队；
//       - 拿不到锁（另一生产者正在写）：**立即丢弃新包**并计入 contended，
//         绝不阻塞游戏线程，也绝不忙等。
//   · 队列满时**拒绝新包**（`PushResult::full`），生产者绝不推进 `tail_`，
//     因此不会覆盖消费者正在读取的 slot。
//   · 本实现**不是**任意并发的 MPSC 队列：它的正确性依赖"消费者单线程"这一条，
//     以及"生产者写 slot 必须在 head_.store(release) 之前完成"。
class Ring {
public:
    // 兼容旧调用点：返回是否入队成功（seq 记为 0）
    bool push(uint8_t dir, const char* id, uint64_t ts_ms, uint32_t tid, uint32_t frame_len,
              const uint8_t* data, size_t len) {
        return push_ex(dir, 0, id, ts_ms, tid, frame_len, data, len) == PushResult::ok;
    }

    PushResult push_ex(uint8_t dir, uint32_t seq, const char* id, uint64_t ts_ms, uint32_t tid,
                       uint32_t frame_len, const uint8_t* data, size_t len) {
        if (len > kSlotBytes) {
            drop_too_big_.fetch_add(1, std::memory_order_relaxed);
            return PushResult::too_big;
        }
        // 生产者之间串行化：拿不到就丢，绝不阻塞
        if (producer_busy_.test_and_set(std::memory_order_acquire)) {
            drop_contended_.fetch_add(1, std::memory_order_relaxed);
            return PushResult::contended;
        }

        PushResult result = PushResult::ok;
        uint32_t h = head_.load(std::memory_order_relaxed);
        uint32_t t = tail_.load(std::memory_order_acquire);
        if (h - t >= kSlots) {
            // 满：拒绝新包。生产者不碰 tail_。
            drop_full_.fetch_add(1, std::memory_order_relaxed);
            result = PushResult::full;
        } else {
            Slot& s = slots_[h % kSlots];
            s.meta.dir = dir;
            s.meta.has_id = id ? 1 : 0;
            s.meta.ts_ms = ts_ms;
            s.meta.tid = tid;
            s.meta.seq = seq;
            s.meta.frame_len = frame_len;
            s.meta.plain_len = static_cast<uint32_t>(len);
            if (id) {
                memcpy(s.meta.id, id, 16);
                s.meta.id[16] = 0;
            } else {
                memset(s.meta.id, 0, sizeof(s.meta.id));
            }
            memcpy(s.data, data, len);
            s.len = static_cast<uint32_t>(len);
            // 负载写完后再发布 head_
            head_.store(h + 1, std::memory_order_release);
        }

        producer_busy_.clear(std::memory_order_release);
        return result;
    }

    // 仅 sender 线程调用；`tail_` 只在这里更新。
    bool pop(Item& meta, uint8_t* out, size_t out_cap, uint32_t* out_len) {
        uint32_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) return false;
        Slot& s = slots_[t % kSlots];
        meta = s.meta;
        uint32_t n = s.len < out_cap ? s.len : static_cast<uint32_t>(out_cap);
        memcpy(out, s.data, n);
        *out_len = n;
        tail_.store(t + 1, std::memory_order_release);
        return true;
    }

    uint64_t dropped() const {
        return dropped_full() + dropped_too_big() + dropped_contended();
    }
    uint64_t dropped_full() const { return drop_full_.load(std::memory_order_relaxed); }
    uint64_t dropped_too_big() const { return drop_too_big_.load(std::memory_order_relaxed); }
    uint64_t dropped_contended() const { return drop_contended_.load(std::memory_order_relaxed); }

private:
    struct Slot {
        Item meta;
        uint32_t len;
        uint8_t data[kSlotBytes];
    };
    Slot slots_[kSlots];
    std::atomic<uint32_t> head_{0};
    std::atomic<uint32_t> tail_{0};
    std::atomic_flag producer_busy_ = ATOMIC_FLAG_INIT;
    std::atomic<uint64_t> drop_full_{0};
    std::atomic<uint64_t> drop_too_big_{0};
    std::atomic<uint64_t> drop_contended_{0};
};

}  // namespace pf
