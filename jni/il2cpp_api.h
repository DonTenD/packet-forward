#pragma once
#include <cstdint>
#include "array_check.h"
namespace pf {

// 只声明用得到的 il2cpp 运行时 API（全部运行时 dlsym，不做静态链接）
struct Il2CppApi {
    void* handle = nullptr;
    void* base = nullptr;              // dladdr 出来的 libil2cpp 基址（打日志/校验用）

    void* (*domain_get)() = nullptr;
    void* (*domain_assembly_open)(void*, const char*) = nullptr;
    void* (*domain_get_assemblies)(void*, size_t*) = nullptr;
    void* (*assembly_get_image)(void*) = nullptr;
    const char* (*image_get_name)(void*) = nullptr;
    void* (*class_from_name)(void*, const char*, const char*) = nullptr;
    void* (*class_get_method_from_name)(void*, const char*, int) = nullptr;
    uint32_t (*method_get_param_count)(void*) = nullptr;
    void* (*thread_attach)(void*) = nullptr;
    uint32_t (*array_length)(void*) = nullptr;
    uint32_t (*array_object_header_size)() = nullptr;  // 真实符号名：il2cpp_array_object_header_size
    uint32_t array_header = 0;   // 装载时验证过的数组对象头大小（0 = 不可用）

    bool load(void* libil2cpp_handle, void* base_hint = nullptr);
    // ready 必须包含数组头相关能力：否则会把对象头当 payload 送出
    bool ready() const {
        return domain_get && class_from_name && class_get_method_from_name &&
               array_length && array_object_header_size && array_header != 0;
    }
};

}  // namespace pf
