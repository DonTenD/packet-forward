#pragma once
#include <cstdint>
#include "il2cpp_api.h"
namespace pf {

// 返回 MethodInfo->methodPointer（MethodInfo 偏移 0），失败返回 nullptr
void* find_method_pointer(Il2CppApi& api, const char* assembly, const char* ns, const char* klass,
                          const char* name, int argc);

// 在内置程序集里找类（assemblies 遍历兜底，应对程序集名变化）
void* find_class_any(Il2CppApi& api, const char* ns, const char* klass, const char** image_name_out);

}  // namespace pf
