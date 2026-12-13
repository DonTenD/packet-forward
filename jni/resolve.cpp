#include "resolve.h"
#include "log.h"
#include <cstring>

namespace pf {
static void* find_method_in_class(Il2CppApi& api, void* klass, const char* name, int argc) {
    void* mi = api.class_get_method_from_name(klass, name, argc);
    if (!mi) return nullptr;
    if (api.method_get_param_count && api.method_get_param_count(mi) != static_cast<uint32_t>(argc)) {
        LOGW("param count mismatch for %s", name);
        return nullptr;
    }
    return *reinterpret_cast<void**>(mi);  // MethodInfo::methodPointer 在偏移 0
}

void* find_method_pointer(Il2CppApi& api, const char* assembly, const char* ns, const char* klass,
                          const char* name, int argc) {
    void* domain = api.domain_get();
    if (!domain) { LOGW("il2cpp domain not ready"); return nullptr; }
    api.thread_attach(domain);

    if (assembly && api.domain_assembly_open) {
        void* asm_ = api.domain_assembly_open(domain, assembly);
        if (asm_) {
            void* image = api.assembly_get_image(asm_);
            void* k = image ? api.class_from_name(image, ns, klass) : nullptr;
            if (k) {
                void* fn = find_method_in_class(api, k, name, argc);
                if (fn) return fn;
            }
        }
    }
    // 兜底：遍历所有已加载程序集
    if (api.domain_get_assemblies) {
        size_t n = 0;
        auto** asms = reinterpret_cast<void**>(api.domain_get_assemblies(domain, &n));
        for (size_t i = 0; i < n; ++i) {
            void* image = api.assembly_get_image(asms[i]);
            if (!image) continue;
            void* k = api.class_from_name(image, ns, klass);
            if (!k) continue;
            void* fn = find_method_in_class(api, k, name, argc);
            if (fn) {
                const char* in = api.image_get_name ? api.image_get_name(image) : "?";
                LOGI("found %s::%s in image=%s", klass, name, in ? in : "?");
                return fn;
            }
        }
    }
    return nullptr;
}

void* find_class_any(Il2CppApi& api, const char* ns, const char* klass, const char** image_name_out) {
    void* domain = api.domain_get();
    if (!domain || !api.domain_get_assemblies) return nullptr;
    size_t n = 0;
    auto** asms = reinterpret_cast<void**>(api.domain_get_assemblies(domain, &n));
    for (size_t i = 0; i < n; ++i) {
        void* image = api.assembly_get_image(asms[i]);
        if (!image) continue;
        void* k = api.class_from_name(image, ns, klass);
        if (!k) continue;
        if (image_name_out) *image_name_out = api.image_get_name ? api.image_get_name(image) : nullptr;
        return k;
    }
    return nullptr;
}
}  // namespace pf
