// packet-forward: 只做「HttpHelper 明文 msgpack 旁路转发」的最小 Zygisk 模块
#include "zygisk.hpp"

#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
// [B.5] F-20：删除调试落盘 `pf_trace`（写 /data/local/tmp/pf-entry.log，0644、内容为 pid+进程名）；
//   生产路径已无任何调用者，且该类落盘属不必要的信息面。

#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <ctime>
#include <cstdarg>
#include <string>

#include "array_check.h"
#include "base_diag.h"   // A2 诊断（PF_DIAG_BASE_SELECT=0 时全为空实现）
#include "config.h"
#include "forward/frame.hpp"
#include "forward/delivery.h"
#include "forward/http.h"
#include "forward/queue.hpp"
#include "hook_engine.h"
#include "elf_sym.h"
#include "il2cpp_api.h"
#include "install_state.h"
#include "log.h"
#include "settle_wait.h"   // [P1.9 / FIX-2] 完整 settle 等待（可测试的最小内联逻辑）
#include "log_throttle.h"
#include "resolve.h"

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::ServerSpecializeArgs;

namespace {

const char* kPackages[] = {"com.bilibili.umamusu"};

pf::Il2CppApi g_api;
pf::Ring g_ring;
pf::Config g_cfg;
// H-05：转发开关。安装阶段一次性设定，运行期只读。
// 注意：Hook 可能已经生效；关闭转发不等于卸载 Hook，也不得清 orig / 释放 trampoline。
std::atomic<bool> g_forward_enabled{false};
// [B.5] B-N1：删除只写不读的 `g_protection_degraded`（死状态；降级信息已完整写入
//   `protection=degraded` 日志与 pf.log，无需额外的内存标志）。
// [B.5] N-03：v1 头截断告警的一次性预算（避免每事件刷屏）。
std::atomic<uint32_t> g_hdr_trunc{0};
char g_pkg[128] = {0};
// Q-03.1：Hook 日志限频状态改为原子（无锁），避免并发 Hook 的普通变量数据竞争。
//   g_logged              ：evt 日志的饱和预算（最多 kLogFirstMax 条/进程）
//   g_last_array_status   ：数组异常状态"变化即打一次"的原子状态
//   g_span_overflow_logged：span overflow 日志的饱和预算（最多 kSpanOverflowLogLimit 条/进程）
std::atomic<uint32_t> g_logged{0};
std::atomic<uint32_t> g_last_array_status{0xFFFFFFFFu};
std::atomic<uint32_t> g_array_status_logged{0};
std::atomic<uint32_t> g_span_overflow_logged{0};

// 使用处的防御性钳制：即使未来有路径绕过配置解析，也不会出现负值/超大预算。
inline uint32_t log_first_budget() {
    int n = g_cfg.log_first;
    if (n <= 0) return 0;
    if (n > pf::kLogFirstMax) n = pf::kLogFirstMax;
    return static_cast<uint32_t>(n);
}
uint64_t g_seq[4] = {0, 0, 0, 0};

// H-01：orig 用原子指针发布/读取（install 侧 release，hook 侧 acquire）
std::atomic<void*> orig_compress{nullptr};
std::atomic<void*> orig_decompress{nullptr};

inline const uint8_t* array_data(void* arr, uint32_t* len) {
    if (!arr || !g_api.array_length || !g_api.array_object_header_size) return nullptr;
    uint32_t n = g_api.array_length(arr);
    uint32_t hdr = g_api.array_header;   // 装载时已验证；0 表示不可用
    pf::ArrayStatus st = pf::check_array(hdr, n);
    if (st != pf::ArrayStatus::ok) {
        // Q-03.1：原子 exchange 判定"状态变化" + 饱和预算（每进程 ≤ kArrayStatusLogLimit 条），
        // 消除并发数据竞争，同时避免两个 call site 状态不同导致的每事件刷屏。
        if (pf::should_log_array_status(g_last_array_status, g_array_status_logged,
                                        static_cast<uint32_t>(st))) {
            LOGW("array rejected: %s (hdr=%u len=%u)", pf::array_status_name(st), hdr, n);
        }
        return nullptr;
    }
    uintptr_t data = 0;
    if (!pf::checked_array_span(reinterpret_cast<uintptr_t>(arr), hdr, n, &data)) {
        // Q-03.1：病态输入限频（每进程最多 kSpanOverflowLogLimit 条）；拒绝行为不变。
        if (pf::claim_log_budget(g_span_overflow_logged, pf::kSpanOverflowLogLimit)) {
            LOGW("array span overflow: base=%p hdr=%u len=%u", arr, hdr, n);
        }
        return nullptr;
    }
    if (len) *len = n;
    return reinterpret_cast<const uint8_t*>(data);
}

// FNV-1a 64（无依赖，用于只读自检）
inline uint64_t fnv1a(const uint8_t* p, uint32_t n) {
    if (!p) return 0;
    uint64_t h = 1469598103934665603ull;
    for (uint32_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

// 进程启动随机量（只初始化一次）：优先 /dev/urandom；失败则用 pid + 单调时钟（**不是**固定常量）
static uint32_t boot_nonce() {
    static std::atomic<uint32_t> cached{0};
    uint32_t v = cached.load(std::memory_order_relaxed);
    if (v != 0) return v;
    uint32_t n = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, &n, sizeof(n));
        (void)r;
        close(fd);
    }
    if (n == 0) {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        n = static_cast<uint32_t>(ts.tv_nsec) ^ (static_cast<uint32_t>(getpid()) << 16) ^
            static_cast<uint32_t>(ts.tv_sec);
    }
    if (n == 0) n = 1;   // 极端兵底：仅避免 0，不为“随机”担名
    uint32_t expected = 0;
    cached.compare_exchange_strong(expected, n);
    return cached.load(std::memory_order_relaxed);
}

inline uint64_t now_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull + ts.tv_nsec / 1000000ull;
}

// 手机端自调用的文件日志（写应用私有目录，不需要 PC 的 logcat）
static FILE* g_logf = nullptr;
static bool g_logf_tried = false;
static void flog(const char* fmt, ...) {
    if (!g_logf_tried) {
        g_logf_tried = true;
        char path[256];
        snprintf(path, sizeof(path), "/data/data/%s/files/pf.log", g_pkg[0] ? g_pkg : "com.bilibili.umamusu");
        g_logf = fopen(path, "a");
        if (g_logf) {
            fseek(g_logf, 0, SEEK_END);
            if (ftell(g_logf) > 512 * 1024) { fclose(g_logf); g_logf = fopen(path, "w"); }
        }
    }
    if (!g_logf) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_logf, fmt, ap);
    va_end(ap);
    fputc('\n', g_logf);
    fflush(g_logf);
}

#if PF_DIAG_BASE_SELECT
// P1.9.2.12：A2 诊断行镜像写盘（防 logd 按 UID 淘汰整段启动日志）。
//   仅做一次 fprintf+fflush 的追加写，不解析内容、不改变任何判定。
static void diag_line_to_pflog(const char* line, size_t /*len*/) {
    flog("%s", line ? line : "");
}
#endif

// 每个方向一个生产者序号（多生产者时用 fetch_add 保证唯一/单调）
static std::atomic<uint32_t> g_push_seq[2];

void record(pf::Dir dir, void* payload, const char* id, uint32_t frame_len) {
    uint32_t n = 0;
    const uint8_t* p = array_data(payload, &n);
    if (!p) return;
    if (n > g_cfg.max_bytes) { return; }
    bool has_id = id && id[0];
    uint32_t seq = g_push_seq[dir].fetch_add(1, std::memory_order_relaxed) + 1;
    uint32_t tid = static_cast<uint32_t>(gettid());
    pf::PushResult pr = g_ring.push_ex(dir, seq, has_id ? id : nullptr, now_ms(), tid, frame_len, p, n);
    // Q-03.1：原子饱和预算；并发下"至多 logFirst 条"，计数不会超过上限。
    if (pf::claim_log_budget(g_logged, log_first_budget())) {
        // [B.5] F-09：**只记元数据**（方向/序号/线程/长度/入队结果/事件 id），
        //   不再打印 payload 前缀（连十六进制也不输出）。`id` 来自帧头（base64 文本），
        //   属协议元数据，不是业务明文；解析失败时为 "-"。
        LOGI("evt%s seq=%u tid=%u len=%u push=%d id=%s", dir == pf::DIR_REQ ? "=REQ" : "=RSP",
             seq, tid, n, static_cast<int>(pr), has_id ? id : "-");
    }
}

void* hook_compress(void* request_data) {
    uint32_t in_len = 0;
    const uint8_t* in = g_cfg.verify ? array_data(request_data, &in_len) : nullptr;
    uint64_t in_hash = g_cfg.verify ? fnv1a(in, in_len) : 0;

    void* (*orig)(void*) = reinterpret_cast<void* (*)(void*)>(
        orig_compress.load(std::memory_order_acquire));
    void* out = orig(request_data);

    if (g_cfg.verify) {
        uint64_t in_hash2 = fnv1a(in, in_len);
        // [B.5] F-08：删除常量字段 `returned_is_orig=1`（原本无条件打印，无任何比较）。
        //   `in_same` 是**真实比较**（调用前后对同一输入做 FNV-1a）；返回值本身按设计
        //   就是 orig 的返回值（`return out;`），无法也不应“再比较”一次。
        LOGI("VERIFY req  in_len=%u in_same=%d in_hash=%016llx", in_len,
             in_hash == in_hash2 ? 1 : 0, static_cast<unsigned long long>(in_hash));
    }
    if (!g_forward_enabled.load(std::memory_order_acquire)) return out;
    char id[17] = {0};
    uint32_t flen = 0;
    const uint8_t* fp = array_data(out, &flen);
    pf::parse_frame_header(fp, flen, id);
    record(pf::DIR_REQ, request_data, id, flen);
    return out;   // 原样返回，绝不修改
}

void* hook_decompress(void* response_data) {
    char id[17] = {0};
    uint32_t flen = 0;
    const uint8_t* fp = array_data(response_data, &flen);
    uint64_t frame_hash = g_cfg.verify ? fnv1a(fp, flen) : 0;
    bool has = pf::parse_frame_header(fp, flen, id);
    void* (*orig)(void*) = reinterpret_cast<void* (*)(void*)>(
        orig_decompress.load(std::memory_order_acquire));
    void* out = orig(response_data);
    if (g_cfg.verify) {
        uint64_t frame_hash2 = fnv1a(fp, flen);
        // [B.5] F-08：同上，删除常量字段；`frame_same` 是真实比较（调用前后对输入帧做 FNV-1a）。
        LOGI("VERIFY resp frame_len=%u frame_same=%d frame_hash=%016llx", flen,
             frame_hash == frame_hash2 ? 1 : 0, static_cast<unsigned long long>(frame_hash));
    }
    if (!g_forward_enabled.load(std::memory_order_acquire)) return out;
    record(pf::DIR_RESP, out, has ? id : nullptr, flen);
    return out;
}

void* sender_thread(void*) {
    static uint8_t buf[pf::kSlotBytes];
    uint32_t sent[2] = {0, 0}, failed[2] = {0, 0}, retried[2] = {0, 0}, dup_risk[2] = {0, 0};
    while (true) {
        pf::Item meta{};
        uint32_t len = 0;
        if (!g_ring.pop(meta, buf, sizeof(buf), &len)) { usleep(50 * 1000); continue; }
        if (meta.dir == pf::DIR_REQ && !g_cfg.requests) continue;
        if (meta.dir == pf::DIR_RESP && !g_cfg.responses) continue;

        char hdrs[320] = {0};
        if (strcmp(g_cfg.protocol, "v1") == 0) {
            // [B.5] N-03：检查 snprintf 返回值。截断/失败时**不发送**该事件（按发送失败计数，
            //   不进入重试路径）。最坏情况（id 16 字符、seq/ts 取 uint64 上限）实测 259 B < 320 B，
            //   因此正常路径的字节完全不变。
            const int hn = snprintf(hdrs, sizeof(hdrs),
                     "X-Cap-Version: 1\r\nX-Cap-Direction: %s\r\nX-Cap-Event-Id: %08x-%llu-%u-%s\r\n"
                     "X-Cap-Seq: %llu\r\nX-Cap-Time-Ms: %llu\r\nX-Cap-Frame-Len: %u\r\n"
                     "X-Cap-Abi: arm64-v8a\r\n%s%s",
                     meta.dir == pf::DIR_REQ ? "request" : "response",
                     boot_nonce(),
                     static_cast<unsigned long long>(meta.ts_ms), meta.seq,
                     meta.dir == pf::DIR_REQ ? "req" : "rsp",
                     static_cast<unsigned long long>(++g_seq[2 + meta.dir]),
                     static_cast<unsigned long long>(meta.ts_ms), meta.frame_len,
                     meta.has_id ? "X-Cap-Pair-Id: " : "", meta.has_id ? meta.id : "");
            if (hn <= 0 || static_cast<size_t>(hn) >= sizeof(hdrs)) {
                ++failed[meta.dir];
                if (pf::claim_log_budget(g_hdr_trunc, 1)) {
                    LOGW("v1 header truncated (%d >= %zu), event skipped without sending", hn,
                         sizeof(hdrs));
                }
                continue;
            }
        }
        const char* path = meta.dir == pf::DIR_REQ ? "/notify/request" : "/notify/response";
        pf::HttpResult r = pf::http_post(g_cfg.notifier, path, buf, len, hdrs[0] ? hdrs : nullptr,
                                         g_cfg.timeout_ms);
        pf::Delivery d = pf::classify_delivery(r.outcome, r.bytes_sent);

        // 只有"能证明服务端没收到"才重试一次；其余一律不重试（可能已处理，重试=重复投递）
        if (pf::should_retry(d)) {
            usleep(100 * 1000);
            retried[meta.dir]++;
            r = pf::http_post(g_cfg.notifier, path, buf, len, hdrs[0] ? hdrs : nullptr,
                              g_cfg.timeout_ms);
            d = pf::classify_delivery(r.outcome, r.bytes_sent);
        }

        if (d == pf::Delivery::answered) {
            if (r.status >= 200 && r.status < 300) {
                sent[meta.dir]++;
                // 逐条成功记录（F2）：仅元数据，不含正文/头部；供 WebUI 判定 Forwarding verified
                flog("post dir=%d ok status=%d len=%u notifier=%s", meta.dir, r.status, len,
                     g_cfg.notifier);
            } else {
                failed[meta.dir]++;
                flog("post dir=%d delivered but status=%d notifier=%s", meta.dir, r.status,
                     g_cfg.notifier);
            }
        } else if (d == pf::Delivery::provably_undelivered || d == pf::Delivery::dns_failed) {
            failed[meta.dir]++;
            flog("post dir=%d NOT-delivered (%s, sent=%zu) notifier=%s", meta.dir,
                 pf::http_outcome_name(r.outcome), r.bytes_sent, g_cfg.notifier);
        } else {
            failed[meta.dir]++;
            dup_risk[meta.dir]++;
            flog("post dir=%d MAY-HAVE-BEEN-DELIVERED (%s, sent=%zu) not retried, notifier=%s",
                 meta.dir, pf::http_outcome_name(r.outcome), r.bytes_sent, g_cfg.notifier);
        }

        if (((sent[0] + sent[1] + failed[0] + failed[1]) % 20) == 0) {
            LOGI("stats sent=%u/%u failed=%u/%u retried=%u/%u dupRisk=%u/%u drop(full=%llu big=%llu busy=%llu)",
                 sent[0], sent[1], failed[0], failed[1], retried[0], retried[1],
                 dup_risk[0], dup_risk[1],
                 static_cast<unsigned long long>(g_ring.dropped_full()),
                 static_cast<unsigned long long>(g_ring.dropped_too_big()),
                 static_cast<unsigned long long>(g_ring.dropped_contended()));
            flog("stats sent=%u/%u failed=%u/%u retried=%u/%u dupRisk=%u/%u",
                 sent[0], sent[1], failed[0], failed[1], retried[0], retried[1],
                 dup_risk[0], dup_risk[1]);
        }
    }
    return nullptr;
}
// 游戏的 libil2cpp 按路径加载，且游戏常设 PR_SET_DUMPABLE=0（连自己都读不了 /proc/self/maps），
// 所以用 dl_iterate_phdr 走 linker 链表拿基址。
static void* g_il2cpp_base = nullptr;
static char g_il2cpp_path[512] = {0};

// /proc/self/maps 兜底（翻译层下 dl_iterate_phdr 可能看不到 ARM 镜像）
struct MapSpan {
    uintptr_t begin;
    uintptr_t end;
    uintptr_t offset;
    char perms[5];
    char path[160];
#if PF_DIAG_BASE_SELECT
    // A2 诊断：本行在 /proc/self/maps 里的起始字节偏移（仅用于回读**原始行**，
    //   不参与解析/筛选；0 表示不可用）。
    uint64_t line_start;
#endif
};

static bool maps_next(FILE* f, MapSpan* out) {
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long b = 0, e = 0, off = 0;
        char perms[5] = {0};
        char path[160] = {0};
        int n = sscanf(line, "%lx-%lx %4s %lx %*s %*s %159s", &b, &e, perms, &off, path);
        if (n < 4) continue;
        out->begin = static_cast<uintptr_t>(b);
        out->end = static_cast<uintptr_t>(e);
        out->offset = static_cast<uintptr_t>(off);
        memcpy(out->perms, perms, 5);
        out->path[0] = 0;
        if (n >= 5) { strncpy(out->path, path, sizeof(out->path) - 1); out->path[sizeof(out->path) - 1] = 0; }
#if PF_DIAG_BASE_SELECT
        // 只记录偏移（每行一次 ftell，不复制文本）；完整行由调用方在**验收候选**上回读。
        out->line_start = 0;
        {
            const size_t n_line = strlen(line);
            const long end = ftell(f);
            if (end >= 0 && n_line > 0 && line[n_line - 1] == '\n' &&
                static_cast<unsigned long>(end) >= n_line) {
                out->line_start = static_cast<uint64_t>(end) - static_cast<uint64_t>(n_line);
            }
        }
#endif
        return true;
    }
    return false;
}

static bool maps_containing(uintptr_t addr, MapSpan* out) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) { LOGW("maps: open failed"); return false; }
    MapSpan m;
    bool ok = false;
    while (maps_next(f, &m)) {
        if (addr >= m.begin && addr < m.end) { *out = m; ok = true; break; }
    }
    fclose(f);
    return ok;
}

// 目标必须落在 libil2cpp 的可执行段内。正常路径用 ELF 的 PF_X 段做 bounds；
// 翻译层下 arm64 段可能不是 PF_X（实测 /proc/self/maps 里是 r--p），此时先记告警，
// 退化为“目标所在映射”作为 bounds（仍会做 16 字节越界检查，且 hook_install 内部
// 还会再用 /proc/self/maps 逐页复核）。
static pf::Bounds exec_bounds_for(void* target, pf::Bounds elf_bounds, const char* name) {
    if (elf_bounds.valid()) return elf_bounds;
    MapSpan span{};
    if (maps_containing(reinterpret_cast<uintptr_t>(target), &span)) {
        elf_bounds.begin = span.begin;
        elf_bounds.end = span.end;
        LOGW("bounds fallback for %s: %p..%p (%s %s)", name,
             reinterpret_cast<void*>(elf_bounds.begin), reinterpret_cast<void*>(elf_bounds.end),
             span.perms, span.path);
    }
    return elf_bounds;
}

// 只接受 offset==0 的映射（其 begin 必然映射且可读，可直接验证 ELF magic）
static void* il2cpp_base_from_maps() {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return nullptr;
    MapSpan m;
    void* base = nullptr;
#if PF_DIAG_BASE_SELECT
    unsigned long diag_ord = 0;   // 当前 maps 行号（1-based），与主机重放编号一一对应
    #define DIAG_REJ(st) pf::diag::note_reject(pf::diag::RejectStage::st, diag_ord)
#else
    #define DIAG_REJ(st) do { } while (0)
#endif
    while (maps_next(f, &m)) {
#if PF_DIAG_BASE_SELECT
        ++diag_ord;
#endif
        if (m.offset != 0) { DIAG_REJ(offset); continue; }
        if (!strstr(m.path, "libil2cpp.so")) { DIAG_REJ(path); continue; }
        // [B.5] F-27：读 ELF magic 前先确认该映射**可读**且至少 4 字节，
        //   避免在不可读/极小映射上取指（SIGSEGV）。不可读则跳过，继续找下一个映射。
        if (m.perms[0] != 'r') { DIAG_REJ(perms); continue; }
        if (m.end <= m.begin || (m.end - m.begin) < 4) { DIAG_REJ(size); continue; }
        const unsigned char* p = reinterpret_cast<const unsigned char*>(m.begin);
        if (p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') {
#if PF_DIAG_BASE_SELECT
            // 诊断：复用**同一次**读的 4 字节；原始行从同一 FILE* 回读（≤8 次，预算有界）。
            {
                unsigned char b4[4] = {p[0], p[1], p[2], p[3]};
                char raw[512];
                bool stale = false;
                pf::diag::MapIdent id = pf::diag::make_ident(m.begin, m.end, m.offset, m.perms, 0, 0, 0, m.path);
                const bool have =
                    pf::diag::read_line_at(f, m.line_start, raw, sizeof(raw));
                if (have) pf::diag::fill_from_line(&id, raw, &stale);
                pf::diag::note_final_candidate(diag_ord, id, have ? raw : nullptr, stale, b4, true);
            }
#endif
            base = reinterpret_cast<void*>(m.begin);
            break;
        }
#if PF_DIAG_BASE_SELECT
        else {
            // 只记录：四个谓词全过、但 magic 不是 ELF（让 A2 能区分“无候选”与“有候选但 magic 不符”）
            unsigned char b4[4] = {p[0], p[1], p[2], p[3]};
            char raw[512];
            bool stale = false;
            pf::diag::MapIdent id = pf::diag::make_ident(m.begin, m.end, m.offset, m.perms, 0, 0, 0, m.path);
            const bool have = pf::diag::read_line_at(f, m.line_start, raw, sizeof(raw));
            if (have) pf::diag::fill_from_line(&id, raw, &stale);
            pf::diag::note_final_candidate(diag_ord, id, have ? raw : nullptr, stale, b4, false);
        }
#endif
    }
    fclose(f);
#undef DIAG_REJ
    return base;
}

static int phdr_cb(struct dl_phdr_info* info, size_t, void*) {
    pf::diag::note_phdr_entry(info->dlpi_name);   // A2 诊断：每条 entry 计数（空实现于关闭态）
    if (!info->dlpi_name || !strstr(info->dlpi_name, "libil2cpp.so")) return 0;
    pf::diag::note_phdr_registered(info->dlpi_name);
    g_il2cpp_base = reinterpret_cast<void*>(info->dlpi_addr);
    strncpy(g_il2cpp_path, info->dlpi_name, sizeof(g_il2cpp_path) - 1);
    return 1;
}

void* open_il2cpp() {
    pf::diag::reset_selection();   // A2 诊断：每轮重试重新开始（已选中则不改写）
    g_il2cpp_base = nullptr;
    g_il2cpp_path[0] = 0;
    dl_iterate_phdr(phdr_cb, nullptr);
    if (!g_il2cpp_base) {
        // 翻译层（MuMu 的 libnb / houdini）可能不把 arm64 镜像挂进 linker 的 phdr 链，
        // 此时用 /proc/self/maps 兜底：找 offset==0 的 libil2cpp.so 映射，取其 begin 作为 base。
        void* b = il2cpp_base_from_maps();
        if (b) {
            g_il2cpp_base = b;
            strncpy(g_il2cpp_path, "(from /proc/self/maps)", sizeof(g_il2cpp_path) - 1);
            LOGW("il2cpp base from /proc/self/maps=%p (dl_iterate_phdr miss)", b);
        }
    } else {
        pf::diag::note_selected_from_phdr(g_il2cpp_path, reinterpret_cast<uintptr_t>(g_il2cpp_base));
    }
    if (!g_il2cpp_base) return nullptr;
    pf::diag::seal_selection();   // A2 诊断：已确定基址，后续不再重置记录
    LOGI("il2cpp base=%p path=%s", g_il2cpp_base, g_il2cpp_path);
    return g_il2cpp_base;
}

void* capture_thread(void*) {
    g_cfg = pf::load_config(g_pkg);
    if (g_cfg.error != pf::ConfigError::none) {
        // B.1：配置被拒（过大 / notifier 字符集）→ 不装 Hook、不转发；原因可观测
        LOGW("config rejected (%s)", pf::config_error_name(g_cfg.error));
    }
    if (!g_cfg.enable) { LOGI("config enable=false, idle"); return nullptr; }
    if (!g_cfg.notifier[0]) {
        // 注意：不要只提示 notifier.txt（生产环境读不到它）；真正的配置源是 service.sh 生成的镜像
        LOGW("packetNotifier empty, idle (config: /sdcard/Android/data/%s/pf.json)", g_pkg);
        return nullptr;
    }
    if (!pf::notifier_is_usable(g_cfg)) {
        // 形如 https:// / 纯主机名 / 占位串：不安装 Hook，也就不产生任何连接与重试
        LOGW("packetNotifier \"%s\" is not an http:// address, idle (config: /sdcard/Android/data/%s/pf.json)",
             g_cfg.notifier, g_pkg);
        return nullptr;
    }
    LOGI("start pkg=%s notifier=%s protocol=%s", g_pkg, g_cfg.notifier, g_cfg.protocol);
    flog("start notifier=%s protocol=%s req=%d rsp=%d", g_cfg.notifier, g_cfg.protocol,
         g_cfg.requests ? 1 : 0, g_cfg.responses ? 1 : 0);
#if PF_DIAG_BASE_SELECT
    // 安装 A2 镜像写盘器（pf.log 与 logcat 同时留痕；此后 open_il2cpp 的诊断行落盘）
    pf::diag::set_line_sink(&diag_line_to_pflog);
#endif

    void* h = nullptr;
    for (int i = 0; i < 900 && !h; ++i) {           // 最多等 180s libil2cpp 加载
        h = open_il2cpp();
        if (!h) usleep(200 * 1000);
        if (!h && (i % 25) == 24) LOGW("still waiting il2cpp (%ds)", (i + 1) / 5);
    }
    if (!h) { LOGE("libil2cpp.so not loaded, give up"); return nullptr; }
    if (!g_api.load(h, h)) { LOGE("il2cpp api incomplete, give up"); return nullptr; }

    // libil2cpp 已加载 ≠ 已初始化：轮询 domain（初始化前 domain_get() 返回 null，调用安全）
    void* domain = nullptr;
    for (int i = 0; i < 900 && !domain; ++i) {
        usleep(200 * 1000);
        domain = g_api.domain_get ? g_api.domain_get() : nullptr;
        if (!domain && (i % 25) == 24) LOGW("waiting il2cpp domain (%ds)", (i + 1) / 5);
    }
    if (!domain) { LOGE("il2cpp domain never became ready"); return nullptr; }
    LOGI("il2cpp domain ready: %p; settle 2s before touching il2cpp", domain);
    // [P1.9 / FIX-2] settle 等待必须**完整 2 秒**：
    //   `sleep()` 被信号中断时返回**剩余秒数**（POSIX），旧实现直接丢弃返回值，
    //   导致 settle 实际可能远短于 2s（P1.8-F 实测 1.23–1.68s）。
    //   保证范围：**只保证至少 2s 的墙钟等待**，**不**声明 IL2CPP runtime 已完全就绪。
    pf::settle_wait(2);

    void* c = nullptr;
    for (int attempt = 0; attempt < 40 && !c; ++attempt) {
        c = pf::find_method_pointer(g_api, "umamusume.dll", "Gallop", "HttpHelper", "CompressRequest_BUMA", 1);
        if (!c) c = pf::find_method_pointer(g_api, nullptr, "Gallop", "HttpHelper", "CompressRequest", 1);
        if (!c) { LOGW("resolve attempt %d failed, retry in 500ms", attempt + 1); usleep(500 * 1000); }
    }
    void* d = pf::find_method_pointer(g_api, "umamusume.dll", "Gallop", "HttpHelper", "DecompressResponse_BUMA", 1);
    if (!d) d = pf::find_method_pointer(g_api, nullptr, "Gallop", "HttpHelper", "DecompressResponse", 1);
    if (!c) LOGE("CompressRequest not found");
    if (!d) LOGE("DecompressResponse not found");

    // 目标必须落在 libil2cpp 的可执行段内。正常路径用 ELF 的 PF_X 段做 bounds；
    // 翻译层下 arm64 段可能不是 PF_X（实测 /proc/self/maps 里是 r--p），此时先记告警，
    // 由 exec_bounds_for() 退化为“目标所在映射”作为 bounds（仍会做 16 字节越界检查）。
    pf::Bounds bounds{};
    {
        void* tb = nullptr;
        void* te = nullptr;
        if (pf::elf_get_exec_range(g_il2cpp_base, &tb, &te)) {
            bounds.begin = reinterpret_cast<uintptr_t>(tb);
            bounds.end = reinterpret_cast<uintptr_t>(te);
        }
    }
    if (!bounds.valid()) {
        LOGW("exec range unavailable (translated image?); per-target /proc/self/maps bounds will be used");
    } else {
        LOGI("exec range: %p .. %p", reinterpret_cast<void*>(bounds.begin),
             reinterpret_cast<void*>(bounds.end));
    }

    auto install = [&](void* target, void* fn, std::atomic<void*>* orig,
                       const char* name) -> pf::InstallOutcome {
        if (!target) return pf::InstallOutcome::failed;
        if (orig->load(std::memory_order_acquire)) {
            LOGW("hook %s: already installed, skip", name);
            return pf::InstallOutcome::installed;
        }
        pf::Bounds b = exec_bounds_for(target, bounds, name);
        pf::InstallResult r = pf::hook_install(target, fn, orig, &b);
        unsigned long rva = static_cast<unsigned long>(reinterpret_cast<uintptr_t>(target) -
                                                      reinterpret_cast<uintptr_t>(g_il2cpp_base));
        if (r == pf::InstallResult::ok) {
            LOGI("hooked %s at %p (rva=0x%lx)", name, target, rva);
            flog("hooked %s rva=0x%lx", name, rva);
            return pf::InstallOutcome::installed;
        }
        if (r == pf::InstallResult::installed_restore_failed) {
            // Hook 已活动，但页面权限没还原（可能留 RWX）—— 高优先级告警，不得当作完全成功
            LOGE("hook %s ACTIVE but page permission restore FAILED (page may be RWX): %s rva=0x%lx",
                 name, pf::hook_last_error(), rva);
            flog("hook %s ACTIVE-BUT-RESTORE-FAILED rva=0x%lx", name, rva);
            return pf::InstallOutcome::installed_degraded;
        }
        LOGE("hook %s refused: %s (%s) rva=0x%lx", name, pf::hook_result_name(r),
             pf::hook_last_error(), rva);
        flog("hook %s refused: %s rva=0x%lx", name, pf::hook_result_name(r), rva);
        return pf::InstallOutcome::failed;
    };
    const pf::InstallOutcome oc =
        install(c, reinterpret_cast<void*>(&hook_compress), &orig_compress, "compress");
    const pf::InstallOutcome od =
        install(d, reinterpret_cast<void*>(&hook_decompress), &orig_decompress, "decompress");
    const pf::InitPlan plan = pf::plan_init(oc, od);

    void* const orig_c = orig_compress.load(std::memory_order_acquire);
    void* const orig_d = orig_decompress.load(std::memory_order_acquire);
    if (!plan.any_installed) { LOGE("no hook installed, idle"); return nullptr; }
    flog("hooked compress=%p decompress=%p orig=%p/%p", c, d, orig_c, orig_d);

    // F-01：正常启动的**唯一**条件是「双 Hook 全部 installed」（plan.start_sender）。
    // 不再从 any_installed 推导正常状态：部分安装（一个 installed、一个 failed）曾经
    // 会以 protection=ok + ready 启动，只捕获一半流量。
    // 此分支**不卸载**已生效的 Hook：它仍会调 orig、原样返回，只是不再复制/投递。
    if (!plan.start_sender) {
        g_forward_enabled.store(false, std::memory_order_release);
        if (plan.degraded) {
            // 入口已生效但页权限未恢复：保留 Hook、关闭转发、不启动 sender、不输出 ready。
            LOGE("protection degraded: hooks active but forwarding disabled (restart game to retry)");
            flog("protection=degraded hooks=compress:%d,decompress:%d reason=page-perms",
                 static_cast<int>(oc), static_cast<int>(od));
        } else if (plan.partial) {
            // 部分安装：另一个 Hook 在补丁前被拒绝（目标未修改、orig 未发布）。
            LOGE("partial install: forwarding disabled (compress=%d decompress=%d)",
                 static_cast<int>(oc), static_cast<int>(od));
            flog("protection=partial hooks=compress:%d,decompress:%d reason=partial-install",
                 static_cast<int>(oc), static_cast<int>(od));
        } else {
            // 不可达：!any_installed 已在上面返回。防御性兜底：绝不开转发。
            LOGE("install plan indeterminate: forwarding disabled");
            flog("protection=unknown hooks=compress:%d,decompress:%d reason=indeterminate",
                 static_cast<int>(oc), static_cast<int>(od));
        }
        while (true) sleep(3600);
        return nullptr;
    }

    g_forward_enabled.store(true, std::memory_order_release);
    pthread_t t;
    if (pthread_create(&t, nullptr, sender_thread, nullptr) != 0) {
        LOGE("sender_thread create failed; forwarding disabled");
        g_forward_enabled.store(false, std::memory_order_release);
        return nullptr;
    }
    flog("protection=ok hooks=compress:%d,decompress:%d", static_cast<int>(oc),
         static_cast<int>(od));
    LOGI("ready (live=1)");
    while (true) sleep(3600);
    return nullptr;
}

// 统一入口：正常 Zygisk 路径（Module::postAppSpecialize）与 x86_64 payload 路径（pf_payload_ctor）共用
static std::atomic<bool> g_started{false};

static void start_capture(const char* pkg) {
    if (!pkg || !*pkg) return;
    bool expected = false;
    if (!g_started.compare_exchange_strong(expected, true)) {
        LOGW("capture already started, ignore duplicate start");
        return;
    }
    strncpy(g_pkg, pkg, sizeof(g_pkg) - 1);
    g_pkg[sizeof(g_pkg) - 1] = 0;
    pthread_t t;
    if (pthread_create(&t, nullptr, capture_thread, nullptr) != 0) {
        g_started.store(false);
        LOGE("pthread_create failed");
    }
}

// 模拟器路径的自启动兜底：x86_64 引导入口在 dlopen 之前 setenv(PF_PKG)。
// 若 native bridge 会执行 arm64 镜像的 init_array，这里就能直接起线程 ——
// 这样即使拿不到 NativeBridgeGetTrampoline 也不影响功能（ura-core 1.0.1 即此形态）。
// 正常 Zygisk 加载（真机）时 PF_PKG 为空，构造函数什么都不做。
__attribute__((constructor)) static void pf_payload_ctor(void) {
    const char* env = getenv("PF_PKG");
    if (!env || !*env) return;
    LOGI("payload ctor: PF_PKG=%s", env);
    for (const char* p : kPackages) {
        if (strcmp(env, p) == 0) {
            start_capture(p);
            return;
        }
    }
    LOGW("payload ctor: PF_PKG=%s not targeted, ignored", env);
}

class Module : public zygisk::ModuleBase {
public:
    void onLoad(Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
        LOGI("onLoad api=%p env=%p", api, env);
    }

    void preAppSpecialize(AppSpecializeArgs* args) override {
        if (!args) { LOGI("preApp: no args"); return; }
        if (!args->nice_name) { LOGI("preApp: nice_name=null"); return; }
        const char* name = env_->GetStringUTFChars(args->nice_name, nullptr);
        LOGI("preApp nice=%s", name ? name : "(null)");
        for (const char* p : kPackages) {
            if (name && strcmp(name, p) == 0) { strncpy(g_pkg, p, sizeof(g_pkg) - 1); g_matched = true; break; }
        }
        if (name) env_->ReleaseStringUTFChars(args->nice_name, name);
        if (g_matched) LOGI("detect package: %s", g_pkg);
    }

    void postAppSpecialize(const AppSpecializeArgs*) override {
        if (!g_matched) return;
        start_capture(g_pkg);
    }

private:
    Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool g_matched = false;
};

}  // namespace

// [B.5] F-20：删除无调用者的导出入口 `pf_start()`。
//   验证依据（全仓库检索）：
//     * boot_x86_64.cpp 只用 `Runtime.load0` → arm64 payload 的 **constructor**（`pf_payload_ctor`）自启动；
//     * 没有任何生产代码调用 `pf_start`；仅 dev 测试 `jni/bridgetest.cpp` 把它当作符号名字符串使用；
//     * `zygisk_module_entry` 才是 Zygisk 正式入口，与 `pf_start` 无关。
//   删除后不再导出该符号（导出表减一），加载时序与线程启动时机**零改动**。

REGISTER_ZYGISK_MODULE(Module)
