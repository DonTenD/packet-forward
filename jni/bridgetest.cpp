// 设备端 x86_64 探针：确认 native bridge 的符号与加载行为（不是模块的一部分）
// 用法: bridgetest <arm64.so 路径>
#include <android/dlext.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <cerrno>

using LoadExtFn = void* (*)(const char*, int, void*);
using LoadFn = void* (*)(const char*, int);
using TrampFn = void* (*)(void*, const char*, const char*, int);
using NsFn = void* (*)(const char*);

static const char* kBridgePaths[] = {
    "/apex/com.android.art/lib64/libnativebridge.so",
    "/system/lib64/libnativebridge.so",
    "libnativebridge.so",
    "/system/lib64/libnativebridge_lazy.so",
};

int main(int argc, char** argv) {
    const char* payload = argc > 1 ? argv[1] : "/data/local/tmp/arm64-v8a.so";
    printf("payload = %s\n", payload);

    void* bridge = nullptr;
    for (const char* p : kBridgePaths) {
        dlerror();
        bridge = dlopen(p, RTLD_NOW | RTLD_LOCAL);
        printf("dlopen(%s) = %p  %s\n", p, bridge, bridge ? "" : dlerror());
        if (bridge) break;
    }
    if (!bridge) return 1;

    auto load_ext = (LoadExtFn)dlsym(bridge, "NativeBridgeLoadLibraryExt");
    auto load_ext_m = (LoadExtFn)dlsym(
        bridge, "_ZN7android26NativeBridgeLoadLibraryExtEPKciPNS_25native_bridge_namespace_tE");
    auto load = (LoadFn)dlsym(bridge, "NativeBridgeLoadLibrary");
    auto tramp = (TrampFn)dlsym(bridge, "NativeBridgeGetTrampoline");
    auto initialized = (bool (*)())dlsym(bridge, "NativeBridgeInitialized");
    auto is_supported = (bool (*)(const char*))dlsym(bridge, "NativeBridgeIsSupported");
    auto path_supported = (bool (*)(const char*))dlsym(bridge, "NativeBridgeIsPathSupported");
    printf("sym: load_ext=%p load_ext_mangled=%p load=%p tramp=%p init=%p is_sup=%p path_sup=%p\n",
           (void*)load_ext, (void*)load_ext_m, (void*)load, (void*)tramp, (void*)initialized,
           (void*)is_supported, (void*)path_supported);
    if (initialized) printf("NativeBridgeInitialized = %d\n", initialized() ? 1 : 0);
    if (is_supported) {
        printf("NativeBridgeIsSupported(arm64) = %d\n", is_supported("arm64") ? 1 : 0);
        printf("NativeBridgeIsSupported(arm64-v8a) = %d\n", is_supported("arm64-v8a") ? 1 : 0);
    }
    if (path_supported) printf("NativeBridgeIsPathSupported = %d\n", path_supported(payload) ? 1 : 0);

    void* ns = nullptr;
    void* dl = dlopen("libdl.so", RTLD_NOW | RTLD_NOLOAD);
    if (!dl) dl = dlopen("libdl.so", RTLD_NOW);
    auto get_ns = dl ? (NsFn)dlsym(dl, "android_get_exported_namespace") : nullptr;
    printf("android_get_exported_namespace = %p\n", (void*)get_ns);
    if (get_ns) {
        const char* names[] = {"classloader-namespace", "default", "system"};
        for (const char* n : names) printf("  ns(%s) = %p\n", n, get_ns(n));
        ns = get_ns("classloader-namespace");
    }

    int fd = open(payload, O_RDONLY | O_CLOEXEC);
    printf("open(fd) = %d %s\n", fd, fd < 0 ? strerror(errno) : "");

    struct Attempt { const char* name; void* h; };
    Attempt attempts[6] = {};
    int n = 0;

    if (load_ext) { dlerror(); attempts[n++] = {"A1 bridge+null-ns", load_ext(payload, RTLD_NOW, nullptr)}; }
    if (load_ext && ns) { dlerror(); attempts[n++] = {"A2 bridge+ns", load_ext(payload, RTLD_NOW, ns)}; }
    if (load) { dlerror(); attempts[n++] = {"A3 load", load(payload, RTLD_NOW)}; }
    if (ns) {
        android_dlextinfo info{};
        info.flags = ANDROID_DLEXT_USE_NAMESPACE;
        info.library_namespace = (struct android_namespace_t*)ns;
        dlerror(); attempts[n++] = {"B dlopen_ext(ns)", android_dlopen_ext(payload, RTLD_NOW, &info)};
    }
    if (ns && fd >= 0) {
        android_dlextinfo info{};
        info.flags = ANDROID_DLEXT_USE_NAMESPACE | ANDROID_DLEXT_USE_LIBRARY_FD;
        info.library_namespace = (struct android_namespace_t*)ns;
        info.library_fd = fd;
        dlerror(); attempts[n++] = {"C dlopen_ext(ns+fd)", android_dlopen_ext(payload, RTLD_NOW, &info)};
    }
    if (fd >= 0) {
        android_dlextinfo info{};
        info.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
        info.library_fd = fd;
        dlerror(); attempts[n++] = {"D dlopen_ext(fd)", android_dlopen_ext(payload, RTLD_NOW, &info)};
    }
    dlerror(); attempts[n++] = {"E dlopen", dlopen(payload, RTLD_NOW)};

    for (int i = 0; i < n; ++i) {
        printf("%-22s = %p  %s\n", attempts[i].name, attempts[i].h,
               attempts[i].h ? "" : dlerror());
    }

    // 找到一个成功的 handle 后尝试取 trampoline。
    // [B.5] F-20：原探针目标是 `pf_start`，该导出已作为无调用者死代码删除；
    //   改用 Zygisk 正式入口 `zygisk_module_entry`（同样由该 arm64 payload 导出），
    //   测试目的（native bridge trampoline 能否解析并调用 arm64 符号）不变。
    for (int i = 0; i < n; ++i) {
        if (!attempts[i].h) continue;
        if (tramp) {
            dlerror();
            void* fn = tramp(attempts[i].h, "zygisk_module_entry", "v", 0);
            printf("trampoline(zygisk_module_entry) via %s = %p %s\n", attempts[i].name, fn,
                   fn ? "" : dlerror());
        }
        break;
    }
    return 0;
}
