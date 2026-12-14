#include "il2cpp_api.h"
#include "elf_sym.h"
#include "log.h"
#include <dlfcn.h>

namespace pf {
bool Il2CppApi::load(void* h, void* base_hint) {
    // 可重复调用：先清空上一次的结果。否则“上次全成功、本次缺符号”时残留指针会让
    // ready() 假阳性，进而在解析路径上调用空指针。
    *this = Il2CppApi{};
    handle = h;
    if (base_hint) base = base_hint;
#define PF_SYM(name)                                             \
    name = reinterpret_cast<decltype(name)>(                         \
        base_hint ? elf_lookup_symbol(base_hint, "il2cpp_" #name)    \
                  : dlsym(handle, "il2cpp_" #name));                 \
    if (!name) LOGW("missing il2cpp_" #name)
    PF_SYM(domain_get);
    PF_SYM(domain_assembly_open);
    PF_SYM(domain_get_assemblies);
    PF_SYM(assembly_get_image);
    PF_SYM(image_get_name);
    PF_SYM(class_from_name);
    PF_SYM(class_get_method_from_name);
    PF_SYM(method_get_param_count);
    PF_SYM(thread_attach);
    PF_SYM(array_length);
    PF_SYM(array_object_header_size);
#undef PF_SYM

    // 数组头大小必须在装载时验证一次；不可靠就保持 0，ready() 即为 false
    if (array_object_header_size) {
        uint32_t h = array_object_header_size();
        if (check_array(h, 1) == ArrayStatus::ok) array_header = h;
        else LOGW("array header size %u != expected %u (ABI-derived)", h, kArrayHeaderExpected);
    }

    if (!base) {
        Dl_info info{};
        if (dladdr(reinterpret_cast<void*>(domain_get), &info)) base = const_cast<void*>(info.dli_fbase);
    }
    LOGI("il2cpp base=%p ready=%d header_size=%u", base, ready() ? 1 : 0,
         array_header);
    return ready();
}
}  // namespace pf
