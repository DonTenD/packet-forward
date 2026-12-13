#pragma once
#include <cstdint>
namespace pf {

// 在已加载的 PIE 镜像里查动态符号（绕开 linker 的 namespace）。
// 支持 DT_HASH(SysV) 与 DT_GNU_HASH；两者都存在时优先 SysV，GNU 作为兜底。
// 所有读取都先做映射范围校验；任何无法证明安全的情况返回 nullptr（fail-closed）。
void* elf_lookup_symbol(void* base, const char* name);

// 取可执行段范围（PT_LOAD & PF_X），用于给 hook_install 做目标越界校验。
bool elf_get_exec_range(void* base, void** begin, void** end);

// 供测试：解析结果的失败原因
enum class ElfStatus : uint8_t {
    ok = 0,
    bad_header = 1,
    no_dynamic = 2,
    no_symtab = 3,
    no_hash = 4,
    bad_hash = 5,
    out_of_range = 6,
    not_found = 7,
};
ElfStatus elf_last_status();

}  // namespace pf
