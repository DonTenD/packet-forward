#pragma once
#include <cstddef>
#include <cstdint>

namespace pf {

// 明确区分失败位置：决定"服务端是否可能已经收到/处理"，从而决定能否安全重试
enum class HttpOutcome : uint8_t {
    ok = 0,             // 拿到合法的 3 位状态码
    bad_url = 1,        // URL 非法（未发任何字节）
    connect_failed = 2, // 连接未建立（服务端一定没有收到）
    send_failed = 3,    // 发送阶段失败（看 bytes_sent 判断发出去多少）
    recv_timeout = 4,   // 等响应超时（服务端**可能**已处理）
    recv_failed = 5,    // 连接被重置/读失败（服务端**可能**已处理）
    bad_response = 6,   // 响应不完整或非法（服务端**可能**已处理）
    dns_failed = 7,     // 地址不是数字 IP（本实现不做 DNS；等价于解析失败，可证明未发出任何字节）
};

constexpr const char* http_outcome_name(HttpOutcome o) {
    switch (o) {
        case HttpOutcome::ok: return "ok";
        case HttpOutcome::bad_url: return "bad_url";
        case HttpOutcome::connect_failed: return "connect_failed";
        case HttpOutcome::send_failed: return "send_failed";
        case HttpOutcome::recv_timeout: return "recv_timeout";
        case HttpOutcome::recv_failed: return "recv_failed";
        case HttpOutcome::bad_response: return "bad_response";
        case HttpOutcome::dns_failed: return "dns_failed";
    }
    return "?";
}

struct HttpResult {
    HttpOutcome outcome = HttpOutcome::connect_failed;
    int status = 0;         // 仅 outcome==ok 时有意义
    // 已成功交给内核的**完整 HTTP 请求字节数**（请求头 + 正文）。
    // 失败时用于投递分类：0 表示连请求头都没发出（可证明未送达）；>0 表示服务端可能已收到。
    size_t bytes_sent = 0;
};

// POST 并将"状态行"解析为 3 位状态码；只读状态行，不读 body。
// 状态行可能被 TCP 分段，函数内部会循环接收直到 CRLF 或**整体 deadline**/上限。
// timeout_ms：单次请求的**绝对总预算**（CLOCK_MONOTONIC）；<=0 按 1ms 处理。
// 主机只接受数字 IP 字面量（IPv4 / [IPv6]），不发起 DNS。
HttpResult http_post(const char* base_url, const char* path, const uint8_t* body, size_t len,
                     const char* extra_headers, int64_t timeout_ms);

}  // namespace pf
