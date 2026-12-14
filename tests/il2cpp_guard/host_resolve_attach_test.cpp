// Phase P1.9 · FIX-1：`find_method_pointer()` 的 thread_attach 失败处理回归测试
//
// 动机（P1.8-F R4）：旧实现 `api.thread_attach(domain);` **丢弃返回值**，
//   失败后仍继续调用 assembly_get_image / class_from_name / …（线程未附着时上下文不可信）。
//
// 本测试**直接链接生产 jni/resolve.cpp**（不是造假函数指针），用可控的假 IL2CPP 函数指针
//   驱动 `find_method_pointer()` 走真实代码路径，并**统计每个 API 的调用次数**以证明
//   “attach 失败后不再调用任何后续 API”。
//
// 覆盖：
//   T-1  thread_attach 成功 → 后续流程正常执行（各 API 被调用）
//   T-2  thread_attach 返回 null → 立即返回 nullptr
//   T-3  thread_attach 失败 → **后续 API 调用次数为 0**
//   T-4  domain 为空 → 原有失败路径不回归（且 thread_attach 不被调用）
//   T-5  thread_attach 指针为空（未装载）→ 立即失败，不崩溃
//   T-6  调用方（模拟 install）收到 nullptr 后不继续安装
//
// 用法: host_resolve_attach_test
#include "resolve.h"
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

// ---- 可控假 IL2CPP：统计调用次数 -----------------------------------------
struct Counters {
    int domain_get = 0;
    int thread_attach = 0;
    int domain_assembly_open = 0;
    int assembly_get_image = 0;
    int class_from_name = 0;
    int class_get_method_from_name = 0;
    int method_get_param_count = 0;
    int domain_get_assemblies = 0;
    int image_get_name = 0;
};

static Counters g_c;

// 假对象地址（非空即可；生产代码只做判空与指针比较）
static int g_domain_obj;
static int g_thread_obj;
static int g_asm_obj;
static int g_image_obj;
static int g_class_obj;
static void* g_method_info[4];   // [0] = methodPointer（void*，与生产 reinterpret_cast<void**> 一致）

// 控制开关
static bool g_attach_returns_null = false;
static bool g_domain_null = false;
static int  g_method_pointer_value = 0;
static int g_method_pointer_target;

extern "C" {
static void* fake_domain_get() { ++g_c.domain_get; return g_domain_null ? nullptr : &g_domain_obj; }
static void* fake_thread_attach(void*) { ++g_c.thread_attach; return g_attach_returns_null ? nullptr : &g_thread_obj; }
static void* fake_domain_assembly_open(void*, const char*) { ++g_c.domain_assembly_open; return &g_asm_obj; }
static void* fake_assembly_get_image(void*) { ++g_c.assembly_get_image; return &g_image_obj; }
static void* fake_class_from_name(void*, const char*, const char*) { ++g_c.class_from_name; return &g_class_obj; }
static void* fake_class_get_method_from_name(void*, const char*, int) {
    ++g_c.class_get_method_from_name;
    return &g_method_info;
}
static uint32_t fake_method_get_param_count(void*) { ++g_c.method_get_param_count; return 1; }
static void* fake_domain_get_assemblies(void*, size_t* n) {
    ++g_c.domain_get_assemblies;
    *n = 0;
    return nullptr;
}
static const char* fake_image_get_name(void*) { ++g_c.image_get_name; return "fake.dll"; }
}

static pf::Il2CppApi make_api() {
    pf::Il2CppApi a;
    a.domain_get = fake_domain_get;
    a.thread_attach = fake_thread_attach;
    a.domain_assembly_open = fake_domain_assembly_open;
    a.assembly_get_image = fake_assembly_get_image;
    a.class_from_name = fake_class_from_name;
    a.class_get_method_from_name = fake_class_get_method_from_name;
    a.method_get_param_count = fake_method_get_param_count;
    a.domain_get_assemblies = fake_domain_get_assemblies;
    a.image_get_name = fake_image_get_name;
    return a;
}

static void reset(pf::Il2CppApi&) {
    g_c = Counters{};
    g_attach_returns_null = false;
    g_domain_null = false;
    g_method_pointer_value = 0;
    g_method_info[0] = &g_method_pointer_target;
}

int main() {
    printf("P1.9 RESOLVE ATTACH GUARD (host)\n");

    // ---- T-1：attach 成功 → 后续流程正常 ----
    {
        pf::Il2CppApi a = make_api();
        reset(a);
        void* fn = pf::find_method_pointer(a, "umamusume.dll", "Gallop", "HttpHelper",
                                           "CompressRequest_BUMA", 1);
        CHECK(g_c.thread_attach == 1, "T-1 thread_attach 应调用 1 次（实际 %d）", g_c.thread_attach);
        CHECK(g_c.domain_assembly_open == 1, "T-1 domain_assembly_open 应调用（实际 %d）", g_c.domain_assembly_open);
        CHECK(g_c.assembly_get_image >= 1, "T-1 assembly_get_image 应调用（实际 %d）", g_c.assembly_get_image);
        CHECK(g_c.class_from_name >= 1, "T-1 class_from_name 应调用（实际 %d）", g_c.class_from_name);
        CHECK(g_c.class_get_method_from_name >= 1, "T-1 class_get_method_from_name 应调用");
        CHECK(fn != nullptr, "T-1 应返回非空 methodPointer（实际 %p）", fn);
    }

    // ---- T-2 / T-3：attach 返回 null → 立即返回，后续 API 调用为 0 ----
    {
        pf::Il2CppApi a = make_api();
        reset(a);
        g_attach_returns_null = true;
        void* fn = pf::find_method_pointer(a, "umamusume.dll", "Gallop", "HttpHelper",
                                           "CompressRequest_BUMA", 1);
        CHECK(fn == nullptr, "T-2 attach 失败应返回 nullptr（实际 %p）", fn);
        CHECK(g_c.thread_attach == 1, "T-2 thread_attach 应被调用 1 次（实际 %d）", g_c.thread_attach);
        // T-3：关键断言 —— 后续 API 调用次数必须为 0
        CHECK(g_c.domain_assembly_open == 0, "T-3 attach 失败后 domain_assembly_open 应为 0（实际 %d）",
              g_c.domain_assembly_open);
        CHECK(g_c.assembly_get_image == 0, "T-3 attach 失败后 assembly_get_image 应为 0（实际 %d）",
              g_c.assembly_get_image);
        CHECK(g_c.class_from_name == 0, "T-3 attach 失败后 class_from_name 应为 0（实际 %d）",
              g_c.class_from_name);
        CHECK(g_c.class_get_method_from_name == 0, "T-3 attach 失败后 class_get_method_from_name 应为 0");
        CHECK(g_c.method_get_param_count == 0, "T-3 attach 失败后 method_get_param_count 应为 0");
        CHECK(g_c.domain_get_assemblies == 0, "T-3 attach 失败后 domain_get_assemblies 应为 0");
        CHECK(g_c.image_get_name == 0, "T-3 attach 失败后 image_get_name 应为 0");
    }

    // ---- T-4：domain 为空 → 原有失败路径不回归，且 attach 不被调用 ----
    {
        pf::Il2CppApi a = make_api();
        reset(a);
        g_domain_null = true;
        void* fn = pf::find_method_pointer(a, "umamusume.dll", "Gallop", "HttpHelper", "X", 1);
        CHECK(fn == nullptr, "T-4 domain 为空应返回 nullptr");
        CHECK(g_c.domain_get == 1, "T-4 domain_get 应调用 1 次（实际 %d）", g_c.domain_get);
        CHECK(g_c.thread_attach == 0, "T-4 domain 为空时不得调用 thread_attach（实际 %d）", g_c.thread_attach);
        CHECK(g_c.assembly_get_image == 0, "T-4 domain 为空时不得调用 assembly_get_image");
    }

    // ---- T-5：thread_attach 指针为空（未装载）→ 立即失败，不崩溃 ----
    {
        pf::Il2CppApi a = make_api();
        reset(a);
        a.thread_attach = nullptr;
        void* fn = pf::find_method_pointer(a, "umamusume.dll", "Gallop", "HttpHelper", "X", 1);
        CHECK(fn == nullptr, "T-5 thread_attach 为空应返回 nullptr（不得空指针调用）");
        CHECK(g_c.assembly_get_image == 0, "T-5 不得继续调用 assembly_get_image");
    }

    // ---- T-6：调用方收到 nullptr 后不继续安装（模拟 main_zygisk 的 install lambda）----
    {
        pf::Il2CppApi a = make_api();
        reset(a);
        g_attach_returns_null = true;
        void* target = pf::find_method_pointer(a, "umamusume.dll", "Gallop", "HttpHelper",
                                               "CompressRequest_BUMA", 1);
        // 复刻 jni/main_zygisk.cpp:505 `if (!target) return InstallOutcome::failed;`
        bool install_attempted = (target != nullptr);
        CHECK(!install_attempted, "T-6 target 为 nullptr 时不得进入 hook_install");
    }

    printf("\n%s: %d checks, %d failed\n",
           g_fail ? "P1.9 RESOLVE ATTACH GUARD FAIL" : "P1.9 RESOLVE ATTACH GUARD PASS",
           g_cases, g_fail);
    printf("%s\n", g_fail ? "P1.9 ATTACH GUARD HOST TEST FAIL" : "P1.9 ATTACH GUARD HOST TEST PASS");
    return g_fail ? 1 : 0;
}
