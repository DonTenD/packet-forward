// ELF 解析自测（设备端）：SysV / GNU / 双 Hash / 损坏数据 / 越界校验
#include "elf_sym.h"
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <elf.h>
#include <sys/mman.h>
#include <unistd.h>

static int g_fail = 0;
#define CHECK(c, fmt, ...)                                                     \
    do {                                                                       \
        if (!(c)) { printf("  FAIL %d: " fmt "\n", __LINE__, ##__VA_ARGS__); ++g_fail; } \
    } while (0)

namespace {

constexpr size_t kImgSize = 0x2000;
constexpr uint32_t kDynstr = 0x100;
constexpr uint32_t kDynsym = 0x300;
constexpr uint32_t kHash = 0x500;
constexpr uint32_t kDyn = 0x800;
constexpr uint32_t kCode = 0x1000;   // 可执行"代码"（只需在 PF_X 的 PT_LOAD 内）

struct Opts {
    bool sysv = true;
    bool gnu = false;
    // [B.6.1] F-26：8=表尾恰好到末端(合法) 9=表尾超1字节 10=起点=末端 11=phnum=0 12=phnum=65
    //                13=phentsize=32 14=只够1条 15=base+e_phoff 回绕
    int corrupt = 0;   // 1=strsz 2=symtab 3=st_value 4=sysv nchain 5=gnu maskwords 6=gnu maskwords=0(B.3) 7=gnu nbuckets=0
};

uint32_t gnu_h(const char* s) {
    uint32_t h = 5381;
    for (; *s; ++s) h = (h << 5) + h + static_cast<uint8_t>(*s);
    return h;
}

// 构造一个最小可用 ELF64 镜像（已"加载"在 base）
void* build(void* base, const Opts& o) {
    memset(base, 0, kImgSize);
    auto* eh = static_cast<Elf64_Ehdr*>(base);
    memcpy(eh->e_ident, ELFMAG, 4);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_phoff = 0x40;
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = 2;
    auto* ph = reinterpret_cast<Elf64_Phdr*>(reinterpret_cast<uint8_t*>(base) + 0x40);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_vaddr = 0;
    ph[0].p_memsz = kImgSize;
    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_vaddr = kDyn;
    ph[1].p_memsz = 0x100;

    const char strtab[] = "\0test_sym\0";
    memcpy(reinterpret_cast<uint8_t*>(base) + kDynstr, strtab, sizeof(strtab));

    auto* sym = reinterpret_cast<Elf64_Sym*>(reinterpret_cast<uint8_t*>(base) + kDynsym);
    sym[1].st_name = 1;
    sym[1].st_info = 0x12;   // GLOBAL FUNC
    sym[1].st_shndx = 1;
    sym[1].st_value = (o.corrupt == 3) ? 0x9000 : kCode;   // 3: 落在 exec 段外

    // SysV hash: [nbucket][nchain][buckets][chains]
    auto* h = reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(base) + kHash);
    h[0] = 1;
    h[1] = (o.corrupt == 4) ? 0x7FFFFFFFu : 2;
    h[2] = 1;   // bucket
    h[3] = 0;   // chain[0]
    h[4] = 0;   // chain[1]

    // GNU hash 放在 0x600（避免和 SysV 重叠）
    auto* g = reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(base) + 0x600);
    uint32_t hv = gnu_h("test_sym");
    g[0] = 1;                                                           // nbuckets
    g[1] = 1;                                                           // symoffset
    g[2] = 1;                                                           // maskwords（先按合法布局写表）
    g[3] = 0;                                                           // bloom shift
    auto* bloom = reinterpret_cast<uint64_t*>(g + 4);
    bloom[0] = 1ull << (hv % 64);
    auto* buckets = reinterpret_cast<uint32_t*>(bloom + g[2]);
    buckets[0] = 1;
    auto* chain = buckets + 1;
    chain[0] = hv | 1u;
    if (o.corrupt == 5) g[2] = 0xFFFFu;   // 布局写完之后再破坏头，避免越界写
    if (o.corrupt == 6) g[2] = 0;        // B.3：bloom_size == 0（F-11）→ 必须 fail-closed
    if (o.corrupt == 7) g[0] = 0;        // B.3：nbuckets == 0 → `h % nbuckets` 非法

    auto* dyn = reinterpret_cast<Elf64_Dyn*>(reinterpret_cast<uint8_t*>(base) + kDyn);
    int i = 0;
    dyn[i].d_tag = DT_STRTAB;
    dyn[i++].d_un.d_ptr = kDynstr;
    dyn[i].d_tag = DT_STRSZ;
    dyn[i++].d_un.d_val = (o.corrupt == 1) ? 0x10000u : sizeof(strtab);
    dyn[i].d_tag = DT_SYMTAB;
    dyn[i++].d_un.d_ptr = (o.corrupt == 2) ? 0x8000u : kDynsym;
    if (o.sysv) { dyn[i].d_tag = DT_HASH; dyn[i++].d_un.d_ptr = kHash; }
    if (o.gnu) { dyn[i].d_tag = DT_GNU_HASH; dyn[i++].d_un.d_ptr = 0x600; }
    dyn[i].d_tag = DT_NULL;

    // [B.6.1] F-26：program header 表边界用例（布局写完之后再改头，避免越界写）
    if (o.corrupt >= 8 && o.corrupt <= 15) {
        auto* ph = reinterpret_cast<Elf64_Phdr*>(reinterpret_cast<uint8_t*>(base) + 0x40);
        const size_t tsize = sizeof(Elf64_Phdr);
        auto copy_at = [&](int idx, uint32_t off) {
            if (off + tsize <= kImgSize) {
                memcpy(reinterpret_cast<uint8_t*>(base) + off, &ph[idx], tsize);
            }
        };
        switch (o.corrupt) {
            case 8:   // 表尾恰好落在映射末端（合法，必须接受）
                eh->e_phoff = kImgSize - 2 * tsize;
                copy_at(0, kImgSize - 2 * tsize);
                copy_at(1, kImgSize - tsize);
                break;
            case 9:   // 起点在映像内，但 112 字节超出 1 字节
                eh->e_phoff = kImgSize - 2 * tsize + 1;
                break;
            case 10:  // 起点就在末端
                eh->e_phoff = kImgSize;
                break;
            case 11: eh->e_phnum = 0; break;
            case 12: eh->e_phnum = 65; break;
            case 13: eh->e_phentsize = 32; break;
            case 14:  // 只够 1 条，但 phnum=2
                eh->e_phoff = kImgSize - tsize;
                copy_at(0, kImgSize - tsize);
                break;
            case 15:  // base + e_phoff 回绕
                eh->e_phoff = static_cast<uint64_t>(UINTPTR_MAX) -
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(base)) + 1ull;
                break;
            default: break;
        }
    }
    return base;
}

const char* status_name(pf::ElfStatus s) {
    switch (s) {
        case pf::ElfStatus::ok: return "ok";
        case pf::ElfStatus::bad_header: return "bad_header";
        case pf::ElfStatus::no_dynamic: return "no_dynamic";
        case pf::ElfStatus::no_symtab: return "no_symtab";
        case pf::ElfStatus::no_hash: return "no_hash";
        case pf::ElfStatus::bad_hash: return "bad_hash";
        case pf::ElfStatus::out_of_range: return "out_of_range";
        case pf::ElfStatus::not_found: return "not_found";
    }
    return "?";
}

void case_found(const char* label, Opts o) {
    void* img = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED, "%s mmap 失败", label);
    if (img == MAP_FAILED) return;
    build(img, o);
    void* r = pf::elf_lookup_symbol(img, "test_sym");
    CHECK(r == reinterpret_cast<uint8_t*>(img) + kCode, "%s 应解析到 code 段，实际 %p status=%s", label, r,
          status_name(pf::elf_last_status()));
    void* b = nullptr;
    void* e = nullptr;
    CHECK(pf::elf_get_exec_range(img, &b, &e), "%s 取 exec 范围失败", label);
    CHECK(b == img && e == reinterpret_cast<uint8_t*>(img) + kImgSize, "%s exec 范围不对", label);
    munmap(img, kImgSize);
}

void case_reject(const char* label, Opts o, pf::ElfStatus expect) {
    void* img = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED, "%s mmap 失败", label);
    if (img == MAP_FAILED) return;
    build(img, o);
    void* r = pf::elf_lookup_symbol(img, "test_sym");
    CHECK(r == nullptr, "%s 应拒绝解析，实际返回 %p", label, r);
    printf("      %-28s status=%s (expect %s)\n", label, status_name(pf::elf_last_status()),
           status_name(expect));
    munmap(img, kImgSize);
}

void case_reject_status(const char* label, Opts o, pf::ElfStatus expect) {
    void* img = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(img != MAP_FAILED, "%s mmap 失败", label);
    if (img == MAP_FAILED) return;
    build(img, o);
    void* r = pf::elf_lookup_symbol(img, "test_sym");
    CHECK(r == nullptr, "%s 应拒绝解析，实际返回 %p", label, r);
    CHECK(pf::elf_last_status() == expect, "%s: status 期望 %s 实际 %s", label,
          status_name(expect), status_name(pf::elf_last_status()));
    printf("      %-28s status=%s (expect %s)\n", label, status_name(pf::elf_last_status()),
           status_name(expect));
    munmap(img, kImgSize);
}
}  // namespace

int main() {
    printf("[1] SysV hash only\n");
    { Opts o; o.sysv = true; o.gnu = false; case_found("sysv-only", o); }

    printf("[2] GNU hash only\n");
    { Opts o; o.sysv = false; o.gnu = true; case_found("gnu-only", o); }

    printf("[3] 双 hash\n");
    { Opts o; o.sysv = true; o.gnu = true; case_found("both", o); }

    printf("[4] 无 hash\n");
    { Opts o; o.sysv = false; o.gnu = false; case_reject("no-hash", o, pf::ElfStatus::no_hash); }

    printf("[5] 损坏数据\n");
    { Opts o; o.corrupt = 1; case_reject("strsz 越界", o, pf::ElfStatus::out_of_range); }
    { Opts o; o.corrupt = 2; case_reject("symtab 越界", o, pf::ElfStatus::out_of_range); }
    { Opts o; o.corrupt = 3; case_reject("st_value 不在 exec 段", o, pf::ElfStatus::out_of_range); }
    { Opts o; o.corrupt = 4; case_reject("sysv nchain 溢出", o, pf::ElfStatus::bad_hash); }
    { Opts o; o.sysv = false; o.gnu = true; o.corrupt = 5; case_reject("gnu maskwords 异常", o, pf::ElfStatus::bad_hash); }
    // B.3（F-11）：bloom_size == 0 必须拒绝；修复前会在 `% maskwords` 处整数除零
    { Opts o; o.sysv = false; o.gnu = true; o.corrupt = 6; case_reject("gnu bloom_size=0", o, pf::ElfStatus::bad_hash); }
    // B.3：nbuckets == 0（既有行为，加回归锁）
    { Opts o; o.sysv = false; o.gnu = true; o.corrupt = 7; case_reject("gnu nbuckets=0", o, pf::ElfStatus::bad_hash); }

    // [B.6.1] F-26：program header 表 / ELF header 的范围边界（读前拒绝，绝不盲读）
    printf("[5b] F-26：program header 表边界（B.6.1）\n");
    { Opts o; o.corrupt = 8; case_found("phdr 表尾恰在映射末端", o); }
    { Opts o; o.corrupt = 9; case_reject_status("phdr 表尾超 1 字节", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 10; case_reject_status("phdr 起点=映射末端", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 11; case_reject_status("e_phnum=0", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 12; case_reject_status("e_phnum=65", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 13; case_reject_status("e_phentsize=32", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 14; case_reject_status("phdr 只够 1 条", o, pf::ElfStatus::bad_header); }
    { Opts o; o.corrupt = 15; case_reject_status("base+e_phoff 回绕", o, pf::ElfStatus::bad_header); }
    {
        // ELF header 自身跨越映射末端：magic 写在「末端-32」，64B 的 Ehdr 会跨进未映射页
        void* img = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(img != MAP_FAILED, "header 越界 mmap 失败");
        if (img != MAP_FAILED) {
            build(img, Opts{});
            uint8_t* hdr = reinterpret_cast<uint8_t*>(img) + kImgSize - 32;
            memcpy(hdr, ELFMAG, 4);
            hdr[EI_CLASS] = ELFCLASS64;
            void* r = pf::elf_lookup_symbol(hdr, "test_sym");
            CHECK(r == nullptr, "Ehdr 跨映射末端应拒绝");
            CHECK(pf::elf_last_status() == pf::ElfStatus::bad_header,
                  "Ehdr 跨映射末端应判 bad_header，实际 %s", status_name(pf::elf_last_status()));
            printf("      %-28s status=%s\n", "Ehdr 跨映射末端", status_name(pf::elf_last_status()));
            munmap(img, kImgSize);
        }
    }

    printf("[6] 不存在的符号\n");
    {
        void* img = mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        Opts o;
        build(img, o);
        void* r = pf::elf_lookup_symbol(img, "no_such_symbol");
        CHECK(r == nullptr, "不存在的符号应返回 nullptr");
        printf("      status=%s\n", status_name(pf::elf_last_status()));
        munmap(img, kImgSize);
    }

    if (g_fail == 0) { printf("\nELFTEST PASS\n"); return 0; }
    printf("\nELFTEST FAIL (%d)\n", g_fail);
    return 2;
}
