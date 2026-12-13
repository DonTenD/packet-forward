#pragma once
#include <cstdint>

namespace pf {

// IL2CPP 数组对象头大小（Il2CppObject = klass + monitor，Il2CppArrayBounds = length，max_length）：
//   64 位：8+8 + 8 + 8 = 32   ← 本机 arm64 实测（日志 header_size=32）
//   32 位：4+4 + 4 + 4 = 16   ← 由对象布局推导，本仓库未在 32 位设备实测（见 Phase 3.2 报告）
// 只接受**当前 ABI 对应的唯一值**；其它值一律 fail-closed（不接受区间内伪值）。
constexpr uint32_t kArrayHeader64 = 32;
constexpr uint32_t kArrayHeader32 = 16;
constexpr uint32_t kArrayHeaderExpected = sizeof(void*) == 8 ? kArrayHeader64 : kArrayHeader32;

// 单包明文硬上限（先于任何 memcpy 生效）
constexpr uint32_t kMaxPayloadBytes = 8u * 1024 * 1024;

enum class ArrayStatus : uint8_t {
    ok = 0,
    bad_header = 1,   // 头大小与当前 ABI 期望不符
    empty = 2,        // 长度 0：不采集
    too_large = 3,    // 超过硬上限
};

constexpr const char* array_status_name(ArrayStatus s) {
    switch (s) {
        case ArrayStatus::ok: return "ok";
        case ArrayStatus::bad_header: return "bad_header";
        case ArrayStatus::empty: return "empty";
        case ArrayStatus::too_large: return "too_large";
    }
    return "?";
}

// 纯函数：只做参数判定，不做任何内存访问（便于单元测试）
inline ArrayStatus check_array(uint32_t header_size, uint32_t length) {
    if (header_size != kArrayHeaderExpected) return ArrayStatus::bad_header;
    if (length == 0) return ArrayStatus::empty;
    if (length > kMaxPayloadBytes) return ArrayStatus::too_large;
    return ArrayStatus::ok;
}

// 显式地址上界检查：不依赖"用户态地址不会接近地址空间顶端"这类假设。
// base 为对象地址，header 为头大小，length 为数据长度；成功时给出数据指针。
inline bool checked_array_span(uintptr_t base, uint32_t header, uint32_t length, uintptr_t* data_out) {
    if (header > kArrayHeader64) return false;                  // 头大小硬上界
    if (base > UINTPTR_MAX - header) return false;              // base + header 不溢出
    uintptr_t data = base + header;
    if (length != 0 && data > UINTPTR_MAX - length) return false;  // data + length 不溢出
    if (data_out) *data_out = data;
    return true;
}

}  // namespace pf
