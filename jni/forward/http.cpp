#include "http.h"
#include "log.h"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <unistd.h>

// 测试专用发送注入：仅当以 -DPF_TEST_SEND 编译（httptest）时生效；生产构建走真实 send
#ifdef PF_TEST_SEND
extern "C" ssize_t pf_test_send(int fd, const void* buf, size_t n);
#define PF_SEND(fd, buf, n) pf_test_send((fd), (buf), (n))
#else
#define PF_SEND(fd, buf, n) send((fd), (buf), (n), 0)
#endif

namespace pf {
namespace {
struct Url {
    std::string host;
    int port = 80;
    std::string base_path;
    bool ipv6 = false;   // [B.4] 由括号写法识别，用于 Host 头加方括号
};

// [B.4] 严格端口解析（F-18）：十进制数字、完整消费、范围 1..65535。
//   拒绝：空串 / 任何非数字（含 '+'/'-'/空格）/ 尾随垃圾 / 溢出（strtol ERANGE）/ 零。
//   不使用 atoi：atoi 无错误检测、溢出为 UB，且会把 "4693abc" 当成 4693。
bool parse_port(const char* s, size_t len, int* out) {
    if (!s || !out || len == 0) return false;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;   // 不接收符号/空白/垃圾
    }
    errno = 0;
    char* end = nullptr;
    const long v = strtol(s, &end, 10);
    if (end != s + len) return false;                 // 必须把 len 个字符全部消费
    if (errno == ERANGE || v < 1 || v > 65535) return false;
    *out = static_cast<int>(v);
    return true;
}

// [B.4] N-04（HTTP 层）：URL 的 host/base_path 会直接拼进请求行与 Host 头。
//   配置层（B.1）已拒绝 `packetNotifier` 中的控制字符；这里是请求构造前的最后一道防线
//   （也覆盖“直接调用 http_post”的路径）。只允许 0x21..0x7E（无空格/控制字符）。
bool printable_ascii(const std::string& s) {
    for (char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x21 || u > 0x7e) return false;
    }
    return true;
}

// Q-05.1：地址契约 = 数字 IP 字面量（IPv4/IPv6），**不发起 DNS**。
//   支持 `[::1]:4693` 形式的 IPv6 括号写法；裸 IPv6 无括号时因端口歧义而拒绝。
bool parse_url(const char* url, Url* out) {
    if (!url || !out || strncmp(url, "http://", 7) != 0) return false;
    const char* p = url + 7;
    const char* slash = strchr(p, '/');
    std::string hostport = slash ? std::string(p, slash - p) : std::string(p);
    out->base_path = slash ? std::string(slash) : std::string();
    if (!hostport.empty() && hostport[0] == '[') {
        size_t close = hostport.find(']');
        if (close == std::string::npos) return false;
        out->host = hostport.substr(1, close - 1);
        out->ipv6 = true;
        if (close + 1 == hostport.size()) {
            out->port = 80;
        } else if (hostport[close + 1] == ':') {
            if (!parse_port(hostport.c_str() + close + 2, hostport.size() - (close + 2),
                            &out->port))
                return false;
        } else {
            return false;
        }
    } else {
        size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            out->host = hostport.substr(0, colon);
            if (!parse_port(hostport.c_str() + colon + 1, hostport.size() - (colon + 1),
                            &out->port))
                return false;
        } else {
            out->host = hostport;
            out->port = 80;
        }
    }
    if (out->base_path == "/") out->base_path.clear();
    if (out->host.empty() || !printable_ascii(out->host)) return false;
    if (!printable_ascii(out->base_path)) return false;   // N-04：防请求行注入
    return out->port > 0 && out->port < 65536;
}

// ---- Q-05.1：单调时钟 + 单次请求的绝对 deadline ----
uint64_t mono_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

// 请求开始即固定 end_ms；后续所有阶段都只能消费剩余时间，绝不重新获得完整 timeout。
struct Deadline {
    uint64_t end_ms;
    explicit Deadline(uint64_t budget_ms) : end_ms(mono_ms() + budget_ms) {}
    // 0 表示已到期；不返回无符号下溢值。
    uint64_t remaining_ms() const {
        uint64_t now = mono_ms();
        return now >= end_ms ? 0 : end_ms - now;
    }
};

void set_socket_timeout(int fd, uint64_t ms) {
    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(ms / 1000);
    tv.tv_usec = static_cast<suseconds_t>((ms % 1000) * 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// 数字字面量 -> sockaddr。仅 inet_pton，不触发任何解析/网络查询。
bool numeric_endpoint(const std::string& host, int port, struct sockaddr_storage* ss,
                      socklen_t* slen) {
    memset(ss, 0, sizeof(*ss));
    if (inet_pton(AF_INET, host.c_str(),
                  &reinterpret_cast<struct sockaddr_in*>(ss)->sin_addr) == 1) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(static_cast<uint16_t>(port));
        *slen = sizeof(struct sockaddr_in);
        return true;
    }
    if (inet_pton(AF_INET6, host.c_str(),
                  &reinterpret_cast<struct sockaddr_in6*>(ss)->sin6_addr) == 1) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(static_cast<uint16_t>(port));
        sin6->sin6_scope_id = 0;
        *slen = sizeof(struct sockaddr_in6);
        return true;
    }
    return false;
}

// 返回值：>=0 = fd；-1 = 连接失败；-2 = 地址不是数字 IP（dns_failed）
int connect_deadline(const std::string& host, int port, const Deadline& dl) {
    struct sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!numeric_endpoint(host, port, &ss, &slen)) return -2;
    uint64_t rem = dl.remaining_ms();
    if (rem == 0) return -1;
    int fd = socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_socket_timeout(fd, rem);   // 单次 syscall 的辅助保护（不替代 deadline）
    if (connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen) == 0) return fd;
    close(fd);
    return -1;
}

// 严格解析状态行："HTTP/1.x SP 3DIGIT"，第 12 字节（下标 12）必须是 SP 或 CR。
// [B.4] 输入契约（F-19）：`buf` 至少有 `len` 字节可读，**不要求** NUL 终止。
//   因此长度门禁必须覆盖下标 12（即 len >= 13），不得依赖调用者的额外前提。
bool parse_status_line(const char* buf, size_t len, int* status_out) {
    if (!buf || !status_out) return false;
    if (len < 13) return false;                       // "HTTP/1.1 200\r" 已是 13 字节
    if (strncmp(buf, "HTTP/1.", 7) != 0) return false;
    if (buf[7] < '0' || buf[7] > '9') return false;
    if (buf[8] != ' ') return false;
    if (buf[9] < '0' || buf[9] > '9' || buf[10] < '0' || buf[10] > '9' ||
        buf[11] < '0' || buf[11] > '9')
        return false;
    if (buf[12] != ' ' && buf[12] != '\r') return false;
    *status_out = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
    return true;
}
}  // namespace

HttpResult http_post(const char* base_url, const char* path, const uint8_t* body, size_t len,
                     const char* extra_headers, int64_t timeout_ms) {
    HttpResult res;
    // Q-05.1：timeout_ms <= 0 明确定义为 1ms（fail-closed，绝不无限等待）。
    const uint64_t budget_ms = timeout_ms <= 0 ? 1u : static_cast<uint64_t>(timeout_ms);
    const Deadline deadline(budget_ms);

    Url u;
    if (!parse_url(base_url, &u)) {
        LOGW("bad notifier url: %s", base_url ? base_url : "(null)");
        res.outcome = HttpOutcome::bad_url;
        return res;
    }

    int fd = connect_deadline(u.host, u.port, deadline);
    if (fd == -2) {
        // 地址非数字 IP：本实现不做 DNS（正式契约是 IP 字面量），明确失败且不重试。
        LOGW("notifier host is not a numeric IP: %s", u.host.c_str());
        res.outcome = HttpOutcome::dns_failed;
        return res;
    }
    if (fd < 0) {
        LOGW("connect %s:%d failed", u.host.c_str(), u.port);
        res.outcome = HttpOutcome::connect_failed;
        return res;
    }

    char head[512];
    // [B.4] IPv6 字面量在 Host 头中必须加方括号（F-17）；IPv4 保持 `a.b.c.d:port` 不变。
    //   复用 parse_url 的括号识别结果（u.ipv6），不重复实现地址解析。
    char host_hdr[80];
    const int host_n = snprintf(host_hdr, sizeof(host_hdr), u.ipv6 ? "[%s]:%d" : "%s:%d",
                                u.host.c_str(), u.port);
    if (host_n <= 0 || static_cast<size_t>(host_n) >= sizeof(host_hdr)) {
        close(fd);
        res.outcome = HttpOutcome::send_failed;
        return res;
    }
    int n = snprintf(head, sizeof(head),
                     "POST %s%s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-msgpack\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n%s%s\r\n",
                     u.base_path.c_str(), path, host_hdr, len,
                     extra_headers ? extra_headers : "", extra_headers ? "\r\n" : "");
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(head)) {
        close(fd);
        res.outcome = HttpOutcome::send_failed;
        return res;
    }
    // 累计"完整请求"实际成功发出的字节数（header + body）。
    // 失败时把已发字节数写回 res.bytes_sent，供投递分类判断"是否可能已送达"。
    size_t sent_total = 0;
    for (size_t off = 0; off < static_cast<size_t>(n);) {
        uint64_t rem = deadline.remaining_ms();
        if (rem == 0) {
            close(fd);
            res.outcome = HttpOutcome::send_failed;
            res.bytes_sent = sent_total;
            return res;
        }
        set_socket_timeout(fd, rem);
        ssize_t w = PF_SEND(fd, head + off, static_cast<size_t>(n) - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            close(fd);
            res.outcome = HttpOutcome::send_failed;
            res.bytes_sent = sent_total;
            return res;
        }
        off += static_cast<size_t>(w);
        sent_total += static_cast<size_t>(w);
    }
    {
        size_t body_off = 0;
        while (body_off < len) {
            uint64_t rem = deadline.remaining_ms();
            if (rem == 0) {
                close(fd);
                res.outcome = HttpOutcome::send_failed;
                res.bytes_sent = sent_total;
                return res;
            }
            set_socket_timeout(fd, rem);
            ssize_t w = PF_SEND(fd, body + body_off, len - body_off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                close(fd);
                res.outcome = HttpOutcome::send_failed;
                res.bytes_sent = sent_total;
                return res;
            }
            body_off += static_cast<size_t>(w);
            sent_total += static_cast<size_t>(w);
        }
    }
    res.bytes_sent = sent_total;

    // 状态行可能分段到达：循环接收直到 CRLF / 上限 / 超时 / 对端关闭。
    // 未收到行结束符就不解析（避免把被截断的 "HTTP/1.1 200 OK" 当成成功）。
    char buf[1024];
    size_t have = 0;
    bool terminated = false;
    HttpOutcome err = HttpOutcome::bad_response;
    for (;;) {
        if (have >= sizeof(buf) - 1) { err = HttpOutcome::bad_response; break; }
        uint64_t rem = deadline.remaining_ms();
        if (rem == 0) { err = HttpOutcome::recv_timeout; break; }
        set_socket_timeout(fd, rem);
        ssize_t r = recv(fd, buf + have, sizeof(buf) - 1 - have, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            err = (errno == EAGAIN || errno == EWOULDBLOCK) ? HttpOutcome::recv_timeout
                                                           : HttpOutcome::recv_failed;
            break;
        }
        if (r == 0) { err = HttpOutcome::bad_response; break; }   // 未给出完整状态行即关闭
        have += static_cast<size_t>(r);
        buf[have] = 0;
        // 行结束符：CRLF 与单独 LF 在任意长度下都接受；单独 CR / 未终止一律拒绝。
        if (strchr(buf, '\n') != nullptr) { terminated = true; break; }
    }
    close(fd);

    if (!terminated) {
        res.outcome = err;
        return res;
    }
    if (!parse_status_line(buf, have, &res.status)) {
        res.outcome = HttpOutcome::bad_response;
        return res;
    }
    res.outcome = HttpOutcome::ok;
    return res;
}
}  // namespace pf

// ---------------------------------------------------------------------------
// [B.4] 仅主机测试（-DPF_TEST_HTTP_INTERNALS）；**生产构建不编译**。
//   目的：直接验证内部纯函数（不经 socket），包括 parse_status_line 的输入长度契约。
//   与既有 PF_TEST_SEND / PF_TEST_MPROTECT 等注入点同一风格。
// ---------------------------------------------------------------------------
#ifdef PF_TEST_HTTP_INTERNALS
namespace pf {
namespace test {
bool parse_status_line_for_test(const char* buf, size_t len, int* status) {
    return parse_status_line(buf, len, status);
}
bool parse_url_for_test(const char* url, char* host, size_t host_cap, int* port, char* base_path,
                        size_t base_cap, bool* ipv6) {
    Url u;
    if (!parse_url(url, &u)) return false;
    if (host && host_cap) snprintf(host, host_cap, "%s", u.host.c_str());
    if (port) *port = u.port;
    if (base_path && base_cap) snprintf(base_path, base_cap, "%s", u.base_path.c_str());
    if (ipv6) *ipv6 = u.ipv6;
    return true;
}
}  // namespace test
}  // namespace pf
#endif
