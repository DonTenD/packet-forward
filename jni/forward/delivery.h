#pragma once
#include <cstddef>
#include <cstdint>
#include "http.h"

namespace pf {

// 一次 POST 的"投递确定性"分类（决定能否安全重试）
enum class Delivery : uint8_t {
    answered = 0,              // 收到 HTTP 响应（含 4xx/5xx；不代表业务处理成功）
    provably_undelivered = 1,  // 能证明服务端没收到（连接未建立 / 一个 body 字节都没发出 / URL 非法）
    uncertain = 2,             // 服务端**可能**已收到并处理（超时 / 发送中途失败 / 响应非法）
    dns_failed = 3,            // 地址不是数字 IP（未发出任何字节）；**不重试**（避免无意义等待）
};

constexpr const char* delivery_name(Delivery d) {
    switch (d) {
        case Delivery::answered: return "answered";
        case Delivery::provably_undelivered: return "provably_undelivered";
        case Delivery::uncertain: return "uncertain";
        case Delivery::dns_failed: return "dns_failed";
    }
    return "?";
}

// 纯函数：只依据客户端可观测的事实做判定，不假设"超时=没处理"
inline Delivery classify_delivery(HttpOutcome outcome, size_t bytes_sent) {
    switch (outcome) {
        case HttpOutcome::ok:
            return Delivery::answered;
        case HttpOutcome::bad_url:
        case HttpOutcome::connect_failed:
            return Delivery::provably_undelivered;
        case HttpOutcome::dns_failed:
            return Delivery::dns_failed;
        case HttpOutcome::send_failed:
            return bytes_sent == 0 ? Delivery::provably_undelivered : Delivery::uncertain;
        case HttpOutcome::recv_timeout:
        case HttpOutcome::recv_failed:
        case HttpOutcome::bad_response:
            return Delivery::uncertain;
    }
    return Delivery::uncertain;
}

// 只有"能证明没送达"时才重试；DNS/地址失败（dns_failed）不重试（避免再次支付解析等待），
// 其余一律不重试（避免重复投递）。
constexpr bool should_retry(Delivery d) { return d == Delivery::provably_undelivered; }

}  // namespace pf
