// Phase B.2 · IL2CPP API 门禁主机测试（只读生产 jni/il2cpp_api.h）
//
// 目的：F-10 —— `ready()` 必须包含“解析/数组路径会无条件解引用”的全部符号。
// 为什么可以在主机跑：`Il2CppApi` 的字段都是普通函数指针，`ready()` 是纯判定函数，
// 不依赖 android/log、dlsym 或真实 libil2cpp（`load()` 不在本测试范围，见报告 §6）。
//
// 用法: g++ -std=c++17 -O2 -Wall -Wextra -I jni -o host_ready_test host_ready_test.cpp
#include "il2cpp_api.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

static int g_fail = 0;
static int g_cases = 0;

#define CHECK(cond, fmt, ...)                                            \
    do {                                                                 \
        ++g_cases;                                                       \
        if (!(cond)) {                                                   \
            ++g_fail;                                                    \
            printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__);     \
        }                                                                \
    } while (0)

// ---- 签名精确匹配的替身（只用于填充函数指针，不会被调用）------------------
static void* d_domain_get() { return nullptr; }
static void* d_domain_assembly_open(void*, const char*) { return nullptr; }
static void* d_domain_get_assemblies(void*, size_t* n) {
    if (n) *n = 0;
    return nullptr;
}
static void* d_assembly_get_image(void*) { return nullptr; }
static const char* d_image_get_name(void*) { return "x"; }
static void* d_class_from_name(void*, const char*, const char*) { return nullptr; }
static void* d_class_get_method_from_name(void*, const char*, int) { return nullptr; }
static uint32_t d_method_get_param_count(void*) { return 0; }
static void* d_thread_attach(void*) { return nullptr; }
static uint32_t d_array_length(void*) { return 0; }
static uint32_t d_array_object_header_size() { return pf::kArrayHeaderExpected; }

// 全部符号齐全 + 数组头通过 ABI 校验（模拟“正常设备上 load() 成功”的结果）
static pf::Il2CppApi make_full() {
    pf::Il2CppApi a;
    a.domain_get = d_domain_get;
    a.domain_assembly_open = d_domain_assembly_open;
    a.domain_get_assemblies = d_domain_get_assemblies;
    a.assembly_get_image = d_assembly_get_image;
    a.image_get_name = d_image_get_name;
    a.class_from_name = d_class_from_name;
    a.class_get_method_from_name = d_class_get_method_from_name;
    a.method_get_param_count = d_method_get_param_count;
    a.thread_attach = d_thread_attach;
    a.array_length = d_array_length;
    a.array_object_header_size = d_array_object_header_size;
    a.array_header = pf::kArrayHeaderExpected;
    return a;
}

// main_zygisk.cpp:445-446 / 460 的等价闸门：
//   if (!g_api.load(h, h)) { ...return nullptr; }
//   ... find_method_pointer(...)   // 只有 load()==true 才会走到这里
// load() 的返回值就是 ready()，故“是否进入解析”等价于 ready()。
static bool would_enter_resolve(const pf::Il2CppApi& a) { return a.ready(); }

int main() {
    printf("B2 IL2CPP GUARD (host) :: required=%d optional=%d\n", 7, 4);

    // A. 正向对照：全部符号齐全 → ready
    {
        const pf::Il2CppApi a = make_full();
        CHECK(a.ready(), "A: 符号齐全时 ready() 必须为 true");
        CHECK(would_enter_resolve(a), "A: 符号齐全时必须允许进入解析");
        printf("[A] full api -> ready=%d\n", a.ready() ? 1 : 0);
    }

    // B. 逐个清除“必需”符号 → ready=false，且不得进入解析
    {
        struct Req { const char* name; void (*clear)(pf::Il2CppApi&); };
        const Req reqs[] = {
            {"domain_get", [](pf::Il2CppApi& a) { a.domain_get = nullptr; }},
            {"thread_attach", [](pf::Il2CppApi& a) { a.thread_attach = nullptr; }},
            {"class_from_name", [](pf::Il2CppApi& a) { a.class_from_name = nullptr; }},
            {"class_get_method_from_name",
             [](pf::Il2CppApi& a) { a.class_get_method_from_name = nullptr; }},
            {"assembly_get_image", [](pf::Il2CppApi& a) { a.assembly_get_image = nullptr; }},
            {"array_length", [](pf::Il2CppApi& a) { a.array_length = nullptr; }},
            {"array_object_header_size",
             [](pf::Il2CppApi& a) { a.array_object_header_size = nullptr; }},
        };
        printf("[B] 必需符号缺失 → ready=false（并阻断解析）\n");
        for (const Req& r : reqs) {
            pf::Il2CppApi a = make_full();
            r.clear(a);
            CHECK(!a.ready(), "B: 缺 %s 时 ready() 必须为 false", r.name);
            CHECK(!would_enter_resolve(a), "B: 缺 %s 时不得进入解析（否则会空指针调用）", r.name);
            printf("      -%-26s ready=0 resolve=0\n", r.name);
        }
        // 数组头 ABI 校验
        {
            pf::Il2CppApi a = make_full();
            a.array_header = 0;
            CHECK(!a.ready(), "B: array_header=0 时 ready() 必须为 false");
            a.array_header = pf::kArrayHeaderExpected;
            CHECK(a.ready(), "B: array_header=期望值时 ready() 应为 true");
        }
    }

    // C. 可选项（resolve.cpp 内已显式判空）缺失不得影响 ready
    {
        struct Opt { const char* name; void (*clear)(pf::Il2CppApi&); };
        const Opt opts[] = {
            {"domain_assembly_open", [](pf::Il2CppApi& a) { a.domain_assembly_open = nullptr; }},
            {"domain_get_assemblies", [](pf::Il2CppApi& a) { a.domain_get_assemblies = nullptr; }},
            {"method_get_param_count", [](pf::Il2CppApi& a) { a.method_get_param_count = nullptr; }},
            {"image_get_name", [](pf::Il2CppApi& a) { a.image_get_name = nullptr; }},
        };
        printf("[C] 可选符号缺失 → ready 仍为 true（避免过度收紧）\n");
        for (const Opt& o : opts) {
            pf::Il2CppApi a = make_full();
            o.clear(a);
            CHECK(a.ready(), "C: 缺可选符号 %s 时 ready() 仍应为 true", o.name);
            printf("      -%-26s ready=%d\n", o.name, a.ready() ? 1 : 0);
        }
    }

    // D. F-10 专项：thread_attach 缺失（本次修复的核心）
    {
        pf::Il2CppApi a = make_full();
        a.thread_attach = nullptr;
        CHECK(!a.ready(), "D: F-10 未修（ready() 未纳入 thread_attach）");
        printf("[D] thread_attach=null -> ready=%d resolve=%d（修复目标：两者必须为 0）\n",
               a.ready() ? 1 : 0, would_enter_resolve(a) ? 1 : 0);
    }

    // E. 多重缺失（确定性）
    {
        pf::Il2CppApi a = make_full();
        a.thread_attach = nullptr;
        a.assembly_get_image = nullptr;
        a.array_header = 0;
        CHECK(!a.ready(), "E: 多重缺失时 ready() 必须为 false");
        printf("[E] multi-missing -> ready=0\n");
    }

    // F. 结构体默认构造：全部指针为 nullptr → 绝不 ready
    {
        const pf::Il2CppApi a;
        CHECK(!a.ready(), "F: 默认构造（全空）必须 not ready");
        CHECK(!would_enter_resolve(a), "F: 默认构造不得进入解析");
        printf("[F] default-constructed -> ready=0\n");
    }

    printf("\nB2 IL2CPP GUARD: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B2 IL2CPP GUARD HOST TEST PASS\n");
        return 0;
    }
    printf("B2 IL2CPP GUARD HOST TEST FAIL\n");
    return 1;
}
