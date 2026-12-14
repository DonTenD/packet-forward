#include "elf_sym.h"
#include "base_diag.h"   // A2 诊断（PF_DIAG_BASE_SELECT=0 时全为空实现）
#include "log.h"
#include <cstdio>
#include <cstring>
#include <elf.h>

namespace pf {
namespace {

ElfStatus g_status = ElfStatus::ok;

inline void set_status(ElfStatus s) { g_status = s; }

// program header 数量上限（既有行为：> 64 一律拒绝）
constexpr int kMaxPhnum = 64;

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

// ---------------------------------------------------------------------------
// [B.6.1] F-26：解引用 ELF header / program header 表之前的**映射范围证明**
//
//   `base` 来自 dl_iterate_phdr 或 /proc/self/maps；两者都不保证 e_phoff / e_phnum 可信。
//   在读取任何字段前，先证明目标字节区间落在**同一个可读映射**内：
//     * 加法先用无符号 64 位判回绕，绝不让回绕后的“小地址”通过检查；
//     * 乘法在调用方先限住 e_phnum ≤ kMaxPhnum(64)、e_phentsize == sizeof(Elf64_Phdr)，
//       因此 phsize ≤ 3584 B 不会溢出（仍用 64 位计算，保留上界判断）；
//     * 无法确认（无 /proc/self/maps）→ fail-closed（bad_header），**绝不盲读**。
//   代价：每次 build_view 多读一遍 /proc/self/maps（启动期 11 个符号 + 1 次 exec range）。
// ---------------------------------------------------------------------------
#ifndef PF_TEST_RANGE_PROVIDER
// 唯一实现：既保持原有契约（2 参调用即原行为），又在诊断开启时带出**同一次扫描**
// 匹配到的映射身份 —— 因此使用阶段**不需要任何额外 maps 扫描**（P1.9.2.8 §2.2）。
// `out_ident`/`out_opened` 在生产构建中恒为 nullptr（诊断关闭时整段被优化掉）。
static bool range_readable_impl(uintptr_t addr, size_t len, pf::diag::MapIdent* out_ident,
                                bool* out_opened) {
#if PF_DIAG_BASE_SELECT
    if (out_opened) *out_opened = false;
#else
    (void)out_ident;
    (void)out_opened;
#endif
    if (len == 0) return false;
    if (addr > UINTPTR_MAX - len) return false;              // 区间回绕
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return false;
#if PF_DIAG_BASE_SELECT
    if (out_opened) *out_opened = true;                      // 区分 maps_unreadable / range_unreadable
#endif
    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long b = 0, e = 0;
        char perms[5] = {0};
        if (sscanf(line, "%lx-%lx %4s", &b, &e, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        const uintptr_t mb = static_cast<uintptr_t>(b);
        const uintptr_t me = static_cast<uintptr_t>(e);
        if (mb >= me) continue;
        if (addr >= mb && addr + len <= me) {
            ok = true;
#if PF_DIAG_BASE_SELECT
            if (out_ident) {
                // 诊断专用**第二次**解析取 dev/inode/offset/path；上面的 `!= 3` 判定逐字未动。
                unsigned long long b2 = 0, e2 = 0, off2 = 0, ino2 = 0;
                unsigned dm = 0, dn = 0;
                char perms2[5] = {0};
                char path2[160] = {0};
                const int n2 = sscanf(line, "%llx-%llx %4s %llx %x:%x %llu %159s", &b2, &e2, perms2,
                                      &off2, &dm, &dn, &ino2, path2);
                if (n2 >= 7) {
                    *out_ident = pf::diag::make_ident(static_cast<uintptr_t>(b2),
                                                     static_cast<uintptr_t>(e2),
                                                     static_cast<uintptr_t>(off2), perms2, dm, dn,
                                                     ino2, path2);
                }
            }
#endif
            break;
        }
    }
    fclose(f);
    return ok;
}

[[maybe_unused]] bool maps_range_readable(uintptr_t addr, size_t len) {
    return range_readable_impl(addr, len, nullptr, nullptr);
}

#define PF_RANGE_READABLE(a, l) maps_range_readable((a), (l))
#else
// 仅主机测试（Windows 无 /proc/self/maps）：同一契约的替身（测试侧用 VirtualQuery 判定范围）。
// 生产构建不定义该宏 → 上面的真实 maps 实现生效。
extern "C" int pf_test_range_readable(uintptr_t addr, size_t len);
#define PF_RANGE_READABLE(a, l) (pf_test_range_readable((a), (l)) != 0)

// 测试构建下，诊断所需的“匹配到的映射身份”由测试注入（生产构建从不设置 → nullptr）。
#if PF_DIAG_BASE_SELECT
static bool range_readable_impl(uintptr_t addr, size_t len, pf::diag::MapIdent* out_ident,
                                bool* out_opened) {
    const bool ok = PF_RANGE_READABLE(addr, len);
#if PF_DIAG_BASE_SELECT
    if (out_opened) *out_opened = pf::diag::test_maps_readable();
    if (ok && out_ident) {
        pf::diag::RangeIdentHook h = pf::diag::range_ident_hook();
        if (h) h(addr, len, out_ident);
    }
#else
    (void)out_ident;
    (void)out_opened;
#endif
    return ok;
}
#endif  // PF_DIAG_BASE_SELECT
#endif  // PF_TEST_RANGE_PROVIDER


bool build_view(void* base, View& v) {
    // [B.6.1] F-26 步骤 1：先证明 ELF header（含 e_phoff 字段本身）可读，
    //   否则下面读 eh->e_phoff 就可能直接越界（即使 base 首字节刚好可读）。
#if PF_DIAG_BASE_SELECT
    // A2 诊断：复用**同一次** maps 扫描带出匹配到的映射身份（不新增扫描）。
    pf::diag::MapIdent d_id{};
    bool d_maps_opened = true;
    #define DIAG_RANGE(a, l) range_readable_impl((a), (l), &d_id, &d_maps_opened)
    #define DIAG_VIEW(code) pf::diag::note_view(reinterpret_cast<uintptr_t>(base), (code), d_id.valid ? &d_id : nullptr)
#else
    #define DIAG_RANGE(a, l) PF_RANGE_READABLE((a), (l))
    #define DIAG_VIEW(code) do { } while (0)
#endif
    if (!base) {
        DIAG_VIEW(pf::diag::ViewCode::base_null);
        set_status(ElfStatus::bad_header);
        return false;
    }
    const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
    if (!DIAG_RANGE(base_addr, sizeof(Elf64_Ehdr))) {
        DIAG_VIEW(d_maps_opened ? pf::diag::ViewCode::range_unreadable
                                : pf::diag::ViewCode::maps_unreadable);
        set_status(ElfStatus::bad_header);
        return false;
    }
    auto* eh = reinterpret_cast<const Elf64_Ehdr*>(base);
    if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum <= 0 || eh->e_phnum > kMaxPhnum) {
#if PF_DIAG_BASE_SELECT
        // 仅赋标签：上面的门控条件表达式**逐字未改**（下面这个 if 只用于区分原因）。
        pf::diag::ViewCode d_code = pf::diag::ViewCode::magic_mismatch;
        if (eh->e_ident[EI_MAG0] == ELFMAG0) {
            d_code = (eh->e_ident[EI_CLASS] != ELFCLASS64)
                         ? pf::diag::ViewCode::class_mismatch
                         : (eh->e_phentsize != sizeof(Elf64_Phdr)
                                ? pf::diag::ViewCode::phentsize_mismatch
                                : pf::diag::ViewCode::phnum_out_of_range);
        }
        DIAG_VIEW(d_code);
#endif
        set_status(ElfStatus::bad_header);
        return false;
    }
    // [B.6.1] F-26 步骤 2：program header 表的**整段**必须落在同一可读映射内。
    //   上界已由上面的 e_phnum/phentsize 检查限定（≤ 64×56），乘法不会溢出；
    //   base + e_phoff 用 64 位无符号判定回绕。
    const unsigned long long phoff = static_cast<unsigned long long>(eh->e_phoff);
    const unsigned long long phsize =
        static_cast<unsigned long long>(eh->e_phnum) * static_cast<unsigned long long>(eh->e_phentsize);
    if (phoff > static_cast<unsigned long long>(UINTPTR_MAX) ||
        phsize > static_cast<unsigned long long>(UINTPTR_MAX) ||
        static_cast<unsigned long long>(base_addr) >
            static_cast<unsigned long long>(UINTPTR_MAX) - phoff) {
        DIAG_VIEW(pf::diag::ViewCode::phoff_overflow);
        set_status(ElfStatus::bad_header);          // 加法/乘法越界
        return false;
    }
    const uintptr_t pht = base_addr + static_cast<uintptr_t>(phoff);
    if (!DIAG_RANGE(pht, static_cast<size_t>(phsize))) {
        DIAG_VIEW(d_maps_opened ? pf::diag::ViewCode::phdr_unreadable
                                : pf::diag::ViewCode::maps_unreadable);
        set_status(ElfStatus::bad_header);          // 表落在不可读/不完整映射
        return false;
    }
#if PF_DIAG_BASE_SELECT
    {
        // 门控已全部通过：只**记录**（不参与判定）endianness / machine / version / "ELF" 尾部。
        // 与 <elf.h> 宏取值等价；不用宏是因为主机测试替身头不含这些名字（与 STT_* 同理）。
        pf::diag::ViewCode d_code = pf::diag::ViewCode::ok;
        if (eh->e_ident[5] != 1) d_code = pf::diag::ViewCode::endian_mismatch;              // EI_DATA=5, ELFDATA2LSB=1
        else if (eh->e_machine != 0xb7) d_code = pf::diag::ViewCode::machine_mismatch;     // EM_AARCH64
        else if (eh->e_ident[6] != 1 || eh->e_version != 1)                                // EI_VERSION / EV_CURRENT
            d_code = pf::diag::ViewCode::version_mismatch;
        else if (!(eh->e_ident[1] == 'E' && eh->e_ident[2] == 'L' && eh->e_ident[3] == 'F'))
            d_code = pf::diag::ViewCode::ident_tail_mismatch;
        DIAG_VIEW(d_code);
    }
#endif
    v.base = base;
    v.ph = reinterpret_cast<const Elf64_Phdr*>(pht);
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

#undef DIAG_RANGE
#undef DIAG_VIEW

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

// [P1.2 / FIX-1] 符号类型：取 st_info 低 4 位（ELF64_ST_TYPE）。
//   不用 <elf.h> 的 STT_* 宏：测试替身头（tests/elf_guard/stub/elf.h）不含这些宏，
//   而取值在 System V ABI 中是固定的，硬编码即可保持主机/设备完全一致。
//   * STT_FUNC      = 2  → 接受（普通函数）
//   * STT_GNU_IFUNC = 10 → **拒绝**：本 resolver 不做 IFUNC 间接解析，
//     st_value 指向的是 resolver 而非最终函数入口；把它当函数直接调用是错的。
//   * 其它（OBJECT/TLS/NOTYPE/…）→ 拒绝
inline bool symbol_is_direct_func(const Elf64_Sym& sym) {
    const unsigned type = static_cast<unsigned>(sym.st_info) & 0xfu;
    return type == 2u;   // STT_FUNC
}

void* symbol_value(const View& v, const Elf64_Sym& sym) {
    if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) return nullptr;

    // [P1.2] 1) 符号类型必须可直接调用（非 IFUNC、非数据对象）
    if (!symbol_is_direct_func(sym)) { set_status(ElfStatus::not_found); return nullptr; }

    // [P1.2] 2) 地址加法溢出检查（base + st_value 回绕）
    const uintptr_t base = reinterpret_cast<uintptr_t>(v.base);
    if (base > UINTPTR_MAX - static_cast<uintptr_t>(sym.st_value)) {
        set_status(ElfStatus::out_of_range);
        return nullptr;
    }
    const uintptr_t addr = base + static_cast<uintptr_t>(sym.st_value);

    // [P1.2] 3) AArch64 指令对齐（4 字节）。非 4 字节对齐的地址不可能是合法函数入口。
    if ((addr & 0x3u) != 0) { set_status(ElfStatus::out_of_range); return nullptr; }

    // [P1.2] 4) 完整区间校验：
    //   * st_size >= 4：整个 [addr, addr+st_size) 必须落在**同一个** PF_X 映射内；
    //   * st_size < 4（含 0）：至少校验 4 字节（1 条指令），仍要求 PF_X。
    //   fully_mapped() 已做加法溢出检查，并要求“**单一** 映射完整包含区间”。
    const size_t need = (sym.st_size >= 4u) ? static_cast<size_t>(sym.st_size) : 4u;
    if (!fully_mapped(v, addr, need, PF_X)) {
        // 翻译层（libnb / houdini）可能把 arm64 代码段映射成 r--p：仍要求落在某个
        // PT_LOAD 内，只是不再强制 PF_X，否则 il2cpp_* 符号全部解析失败。
        // 注意：此放宽分支**同样**要求完整 need 字节连续可映射（而非旧版的 1 字节）。
        if (!fully_mapped(v, addr, need)) { set_status(ElfStatus::out_of_range); return nullptr; }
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
//
// [B.3] 头部字段的边界约束（全部在**任何除法/取模/指针运算**之前完成）：
//   * nbuckets == 0 → 后面 `h % nbuckets` 非法 → bad_hash
//   * bloom_size(maskwords) == 0 → `(h/64) % maskwords` 除零（SIGFPE）→ bad_hash
//   * maskwords > 4096 → 异常膨胀的头部，直接拒绝（上限与 elf 符号表规模量级一致）
//   * hdr = 16 + 8*maskwords + 4*nbuckets：maskwords ≤ 4096 且 nbuckets 为 uint32，
//     在 64-bit size_t（本模块只构建 arm64-v8a / x86_64）下不会溢出；
//     即使取到巨大值，下一行的 fully_mapped() 也会把它与真实映射比对而拒绝。
//   * 后续 `(idx - symoffset)` 已先转 size_t 再乘 4，chain 指针每次读取前都重新 fully_mapped 校验。
void* lookup_gnu(const View& v, const char* name) {
    if (!fully_mapped(v, v.gnu_hash, 16)) { set_status(ElfStatus::bad_hash); return nullptr; }
    auto* g = reinterpret_cast<const uint32_t*>(v.gnu_hash);
    uint32_t nbuckets = g[0], symoffset = g[1], maskwords = g[2];
    if (!nbuckets || maskwords == 0 || maskwords > 4096) {
        set_status(ElfStatus::bad_hash);
        return nullptr;
    }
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
    pf::diag::begin_lookup(name);   // A2 诊断：仅记录当前符号名（空实现于关闭态）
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
