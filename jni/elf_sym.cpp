#include "elf_sym.h"
#include "log.h"
#include <cstring>
#include <elf.h>

namespace pf {
namespace {

ElfStatus g_status = ElfStatus::ok;

inline void set_status(ElfStatus s) { g_status = s; }

struct Load {
    uintptr_t begin;
    uintptr_t end;
    uint32_t flags;
};

struct View {
    void* base = nullptr;
    const Elf64_Phdr* ph = nullptr;
    int phnum = 0;
    uintptr_t symtab = 0, strtab = 0, sysv_hash = 0, gnu_hash = 0;
    size_t strsz = 0;
    Load loads[16];
    int nloads = 0;
};

inline uintptr_t fix_ptr(const View& v, uintptr_t p) {
    if (!p) return 0;
    uintptr_t base = reinterpret_cast<uintptr_t>(v.base);
    if (p >= base && p - base < (1ull << 32)) return p;   // 已被重定位成绝对地址
    return base + p;
}

// ptr[0..len) 是否完全落在某个 PT_LOAD（且可选地要求 flags 匹配）
bool fully_mapped(const View& v, uintptr_t ptr, size_t len, uint32_t need_flags = 0) {
    if (!len) return true;
    if (ptr + len < ptr) return false;                        // 加法溢出
    for (int i = 0; i < v.nloads; ++i) {
        const Load& l = v.loads[i];
        if ((l.flags & need_flags) != need_flags) continue;
        if (ptr >= l.begin && ptr + len <= l.end) return true;
    }
    return false;
}


bool build_view(void* base, View& v) {
    auto* eh = reinterpret_cast<const Elf64_Ehdr*>(base);
    if (!eh || eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum <= 0 || eh->e_phnum > 64) {
        set_status(ElfStatus::bad_header);
        return false;
    }
    v.base = base;
    v.ph = reinterpret_cast<const Elf64_Phdr*>(reinterpret_cast<uintptr_t>(base) + eh->e_phoff);
    v.phnum = eh->e_phnum;

    uintptr_t dyn_addr = 0;
    uintptr_t dyn_size = 0;
    for (int i = 0; i < v.phnum; ++i) {
        const Elf64_Phdr& p = v.ph[i];
        if (p.p_type == PT_LOAD && v.nloads < 16) {
            v.loads[v.nloads++] = {reinterpret_cast<uintptr_t>(base) + p.p_vaddr, 0, p.p_flags};
            v.loads[v.nloads - 1].end = v.loads[v.nloads - 1].begin + p.p_memsz;
        } else if (p.p_type == PT_DYNAMIC) {
            dyn_addr = reinterpret_cast<uintptr_t>(base) + p.p_vaddr;
            dyn_size = p.p_memsz;
        }
    }
    if (!dyn_addr || !dyn_size) { set_status(ElfStatus::no_dynamic); return false; }

    // 动态段自身必须在某个 PT_LOAD 内
    bool dyn_ok = false;
    for (int i = 0; i < v.nloads; ++i) {
        if (dyn_addr >= v.loads[i].begin && dyn_addr + dyn_size <= v.loads[i].end) { dyn_ok = true; break; }
    }
    if (!dyn_ok) { set_status(ElfStatus::out_of_range); return false; }

    auto* dyn = reinterpret_cast<const Elf64_Dyn*>(dyn_addr);
    uintptr_t symtab = 0, strtab = 0, hash = 0, gnu = 0;
    size_t strsz = 0;
    for (size_t i = 0; i * sizeof(Elf64_Dyn) < dyn_size && dyn[i].d_tag != DT_NULL; ++i) {
        switch (dyn[i].d_tag) {
            case DT_SYMTAB: symtab = dyn[i].d_un.d_ptr; break;
            case DT_STRTAB: strtab = dyn[i].d_un.d_ptr; break;
            case DT_STRSZ:  strsz  = dyn[i].d_un.d_val; break;
            case DT_HASH:   hash   = dyn[i].d_un.d_ptr; break;
            case DT_GNU_HASH: gnu  = dyn[i].d_un.d_ptr; break;
            default: break;
        }
    }
    v.symtab = fix_ptr(v, symtab);
    v.strtab = fix_ptr(v, strtab);
    v.sysv_hash = fix_ptr(v, hash);
    v.gnu_hash = fix_ptr(v, gnu);
    v.strsz = strsz;
    if (!v.symtab || !v.strtab || !v.strsz) { set_status(ElfStatus::no_symtab); return false; }
    // DT_STRSZ 声称的范围必须整体落在某个 PT_LOAD 内（不可信数据不参与后续地址计算）
    if (!fully_mapped(v, v.strtab, v.strsz)) { set_status(ElfStatus::out_of_range); return false; }
    return true;
}

inline const char* str_at(const View& v, uint32_t off) {
    if (off >= v.strsz) return nullptr;
    uintptr_t p = v.strtab + off;
    if (!fully_mapped(v, p, 1)) return nullptr;
    return reinterpret_cast<const char*>(p);
}

// 取第 idx 个 dynsym（带范围校验）
const Elf64_Sym* sym_at(const View& v, size_t idx, size_t sym_count) {
    if (idx >= sym_count) return nullptr;
    uintptr_t p = v.symtab + idx * sizeof(Elf64_Sym);
    if (!fully_mapped(v, p, sizeof(Elf64_Sym))) return nullptr;
    return reinterpret_cast<const Elf64_Sym*>(p);
}

uint32_t gnu_hash_str(const char* s) {
    uint32_t h = 5381;
    for (; *s; ++s) h = (h << 5) + h + static_cast<uint8_t>(*s);
    return h;
}

void* symbol_value(const View& v, const Elf64_Sym& sym) {
    if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) return nullptr;
    uintptr_t addr = reinterpret_cast<uintptr_t>(v.base) + sym.st_value;
    if (!fully_mapped(v, addr, 1, PF_X)) {
        // 翻译层（libnb / houdini）可能把 arm64 代码段映射成 r--p：仍要求落在某个
        // PT_LOAD 内，只是不再强制 PF_X，否则 il2cpp_* 符号全部解析失败。
        if (!fully_mapped(v, addr, 1)) { set_status(ElfStatus::out_of_range); return nullptr; }
        return reinterpret_cast<void*>(addr);
    }
    return reinterpret_cast<void*>(addr);
}

bool name_matches(const View& v, const Elf64_Sym& sym, const char* want) {
    const char* n = str_at(v, sym.st_name);
    return n && strcmp(n, want) == 0;
}

// DT_HASH: [nbucket][nchain][buckets...][chains...]
void* lookup_sysv(const View& v, const char* name, size_t* count_out) {
    if (!fully_mapped(v, v.sysv_hash, 8)) { set_status(ElfStatus::bad_hash); return nullptr; }
    auto* h = reinterpret_cast<const uint32_t*>(v.sysv_hash);
    uint32_t nchain = h[1];
    if (nchain == 0) { set_status(ElfStatus::bad_hash); return nullptr; }
    size_t tab_bytes = 8ull + 4ull * (static_cast<size_t>(h[0]) + nchain);
    if (!fully_mapped(v, v.sysv_hash, tab_bytes)) { set_status(ElfStatus::bad_hash); return nullptr; }
    if (!fully_mapped(v, v.symtab, static_cast<size_t>(nchain) * sizeof(Elf64_Sym))) {
        set_status(ElfStatus::out_of_range);
        return nullptr;
    }
    *count_out = nchain;
    for (size_t i = 1; i < nchain; ++i) {
        const Elf64_Sym* s = sym_at(v, i, nchain);
        if (!s) { set_status(ElfStatus::out_of_range); return nullptr; }
        if (!name_matches(v, *s, name)) continue;
        void* val = symbol_value(v, *s);
        if (!val) return nullptr;
        set_status(ElfStatus::ok);
        return val;
    }
    set_status(ElfStatus::not_found);
    return nullptr;
}

// DT_GNU_HASH: [nbuckets][symoffset][bloom_size][bloom_shift][bloom...][buckets...][chain...]
void* lookup_gnu(const View& v, const char* name) {
    if (!fully_mapped(v, v.gnu_hash, 16)) { set_status(ElfStatus::bad_hash); return nullptr; }
    auto* g = reinterpret_cast<const uint32_t*>(v.gnu_hash);
    uint32_t nbuckets = g[0], symoffset = g[1], maskwords = g[2];
    if (!nbuckets || maskwords > 4096) { set_status(ElfStatus::bad_hash); return nullptr; }
    size_t hdr = 16ull + 8ull * maskwords + 4ull * nbuckets;
    if (!fully_mapped(v, v.gnu_hash, hdr)) { set_status(ElfStatus::bad_hash); return nullptr; }
    auto* bloom = reinterpret_cast<const Elf64_Xword*>(v.gnu_hash + 16);
    auto* buckets = reinterpret_cast<const uint32_t*>(bloom + maskwords);
    auto* chain = buckets + nbuckets;

    uint32_t h = gnu_hash_str(name);
    Elf64_Xword bit = 1ull << (h % 64);
    size_t word = (h / 64) % maskwords;
    if ((bloom[word] & bit) == 0) { set_status(ElfStatus::not_found); return nullptr; }

    uint32_t idx = buckets[h % nbuckets];
    if (idx < symoffset) { set_status(ElfStatus::not_found); return nullptr; }

    for (uint32_t guard = 0; guard < (1u << 20); ++guard, ++idx) {
        uintptr_t cp = reinterpret_cast<uintptr_t>(chain) + static_cast<size_t>(idx - symoffset) * 4;
        if (!fully_mapped(v, cp, 4)) { set_status(ElfStatus::out_of_range); return nullptr; }
        uint32_t ch = *reinterpret_cast<const uint32_t*>(cp);
        if ((ch | 1u) == (h | 1u)) {
            // 校验该符号本身可读
            uintptr_t sp = v.symtab + static_cast<size_t>(idx) * sizeof(Elf64_Sym);
            if (!fully_mapped(v, sp, sizeof(Elf64_Sym))) { set_status(ElfStatus::out_of_range); return nullptr; }
            const auto* s = reinterpret_cast<const Elf64_Sym*>(sp);
            if (name_matches(v, *s, name)) {
                void* val = symbol_value(v, *s);
                if (val) set_status(ElfStatus::ok);
                return val;
            }
        }
        if (ch & 1u) break;
    }
    set_status(ElfStatus::not_found);
    return nullptr;
}
}  // namespace

ElfStatus elf_last_status() { return g_status; }

void* elf_lookup_symbol(void* base, const char* name) {
    set_status(ElfStatus::ok);
    View v;
    if (!build_view(base, v)) {
        LOGW("elf: view failed status=%d", static_cast<int>(g_status));
        return nullptr;
    }
    if (v.sysv_hash) {
        size_t count = 0;
        void* r = lookup_sysv(v, name, &count);
        if (r) return r;
        // SysV 表存在但没命中：继续尝试 GNU（两者可能并存且内容不同）
        if (g_status != ElfStatus::ok && g_status != ElfStatus::not_found) return nullptr;
        set_status(ElfStatus::not_found);
    }
    if (v.gnu_hash) return lookup_gnu(v, name);
    if (!v.sysv_hash) set_status(ElfStatus::no_hash);
    return nullptr;
}

bool elf_get_exec_range(void* base, void** begin, void** end) {
    View v;
    if (!build_view(base, v)) return false;
    uintptr_t lo = ~0ull, hi = 0;
    for (int i = 0; i < v.nloads; ++i) {
        if (!(v.loads[i].flags & PF_X)) continue;
        if (v.loads[i].begin < lo) lo = v.loads[i].begin;
        if (v.loads[i].end > hi) hi = v.loads[i].end;
    }
    if (lo == ~0ull || hi <= lo) return false;
    if (begin) *begin = reinterpret_cast<void*>(lo);
    if (end) *end = reinterpret_cast<void*>(hi);
    return true;
}
}  // namespace pf
