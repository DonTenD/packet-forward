#pragma once
#include <cstdint>
#include <cstring>

namespace pf {

// 帧头 88 字节 = 4(类型 Q/I) + 16(id) + 32 + 36，全是可打印 ASCII（base64 文本）。
// 这里只做"够用的识别"：全部可打印 + 首字符合理 → 认为有帧头，取第 4..20 字节作为 id。
inline bool parse_frame_header(const uint8_t* p, uint32_t n, char* id_out /*>=17*/) {
    if (!p || n < 88) return false;
    if (!(p[0] == 'Q' || p[0] == 'I')) return false;
    for (int i = 0; i < 88; ++i) {
        if (p[i] < 0x21 || p[i] > 0x7e) return false;   // 只接受可打印
    }
    if (id_out) {
        memcpy(id_out, p + 4, 16);
        id_out[16] = 0;
    }
    return true;
}

}  // namespace pf
