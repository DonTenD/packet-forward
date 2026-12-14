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
    // ready() 必须覆盖「解析路径 / 数组路径会**无条件解引用**」的全部符号。
    //   必需（无条件调用）：domain_get、thread_attach、class_from_name、
    //                      class_get_method_from_name、assembly_get_image、
    //                      array_length、array_object_header_size（+ 已通过 ABI 校验的 array_header）
    //   可选（resolve.cpp 内已显式判空，不纳入，避免把可用设备误判成 not ready）：
    //                      domain_assembly_open、domain_get_assemblies、
    //                      method_get_param_count、image_get_name
    // 任一必需符号缺失 → ready()==false → main 直接放弃（不进入解析，也绝不会调用空指针）。
    bool ready() const {
        return domain_get && thread_attach && class_from_name && class_get_method_from_name &&
               assembly_get_image && array_length && array_object_header_size &&
               array_header == kArrayHeaderExpected;
    }
};

}  // namespace pf
