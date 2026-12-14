// Phase B.6.1 · F-26：ELF header / program header 表边界主机测试
//
// 做法：
//   * 用 VirtualAlloc 分配 **2 页映像 + 1 页 PAGE_NOACCESS 保护页**，把最小 ELF 放在前两页；
//     任何越过映像末端的读取都会立刻触发访问违例（而不是读进无关堆内存）。
//   * 生产 `jni/elf_sym.cpp` 在测试构建下（`-DPF_TEST_RANGE_PROVIDER`）把“区间可读”查询
//     交给本文件的 `pf_test_range_readable()`，它用 VirtualQuery 回答（契约与生产
//     `/proc/self/maps` 实现一致）。
//   * 本测试验证的是**边界判定链与拒绝行为**；生产用的 /proc/self/maps 扫描本身不在主机验证。
//
// 用法：
//   host_phdr_bounds_test            # 全量
//   host_phdr_bounds_test oob        # 只跑“表头提前 56 字节、尾项落在保护页”——用于
//                                    #   与修复前 elf_sym.cpp 做崩溃对照
#include "elf_sym.h"

#include <elf.h>   // tests/elf_guard/stub/elf.h
#include <windows.h>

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

// ---------------------------------------------------------------------------
// 测试影像：2 页可读写 + 1 页不可访问
// ---------------------------------------------------------------------------
static constexpr size_t kImgSize = 0x2000;
static constexpr uint32_t kDynstr = 0x100;
static constexpr uint32_t kDynsym = 0x300;
static constexpr uint32_t kHash = 0x500;
static constexpr uint32_t kGnu = 0x600;
static constexpr uint32_t kDyn = 0x800;
static constexpr uint32_t kCode = 0x1000;

struct Opts {
    long long table_off = -1;  // <0 → 使用默认位置 0x40；否则把表放到该偏移
    int phnum = 2;
    int phentsize = 0;         // 0 → sizeof(Elf64_Phdr)
    int copy_entries = 0;      // 需要从 0x40 复制几条到 table_off（整条落在映像内才拷）
};

static unsigned g_queries = 0;
static uintptr_t g_last_addr = 0;
static size_t g_last_len = 0;

extern "C" int pf_test_range_readable(uintptr_t addr, size_t len) {
    ++g_queries;
    g_last_addr = addr;
    g_last_len = len;
    if (len == 0) return 0;
    if (addr > UINTPTR_MAX - len) return 0;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    const DWORD p = mbi.Protect & 0xFF;
    const bool readable = (p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                           p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE ||
                           p == PAGE_EXECUTE_WRITECOPY);
    if (!readable) return 0;
    const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const uintptr_t re = rb + mbi.RegionSize;
    return (addr >= rb && addr + len <= re) ? 1 : 0;
}

static uint32_t gnu_h(const char* s) {
    uint32_t h = 5381;
    for (; *s; ++s) h = (h << 5) + h + static_cast<uint8_t>(*s);
    return h;
}

// 与 elftest.cpp 同构的最小 ELF64（前两页）
static void build(uint8_t* base, const Opts& o) {
    memset(base, 0, kImgSize);
    auto* eh = reinterpret_cast<Elf64_Ehdr*>(base);
    memcpy(eh->e_ident, ELFMAG, 4);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_phoff = 0x40;   // 默认表位置（table_off >= 0 时会被覆盖）
    eh->e_phentsize = static_cast<uint16_t>(o.phentsize ? o.phentsize : sizeof(Elf64_Phdr));
    eh->e_phnum = static_cast<uint16_t>(o.phnum);

    auto* ph = reinterpret_cast<Elf64_Phdr*>(base + 0x40);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_vaddr = 0;
    ph[0].p_memsz = kImgSize;
    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_vaddr = kDyn;
    ph[1].p_memsz = 0x100;

    if (o.table_off >= 0 && o.table_off != 0x40) {
        eh->e_phoff = static_cast<uint64_t>(o.table_off);
        for (int i = 0; i < o.copy_entries; ++i) {
            const long long src = 0x40 + static_cast<long long>(i) * sizeof(Elf64_Phdr);
            const long long dst = o.table_off + static_cast<long long>(i) * sizeof(Elf64_Phdr);
            if (dst >= 0 && dst + static_cast<long long>(sizeof(Elf64_Phdr)) <=
                                static_cast<long long>(kImgSize)) {
                memcpy(base + dst, base + src, sizeof(Elf64_Phdr));
            }
        }
    }

    const char strtab[] = "\0test_sym\0";
    memcpy(base + kDynstr, strtab, sizeof(strtab));
    auto* sym = reinterpret_cast<Elf64_Sym*>(base + kDynsym);
    sym[1].st_name = 1;
    sym[1].st_info = 2;   // STT_FUNC（P1.2）
    sym[1].st_size = 4;   // 1 条指令（P1.2）
    sym[1].st_shndx = 1;
    sym[1].st_value = kCode;

    auto* h = reinterpret_cast<uint32_t*>(base + kHash);
    h[0] = 1;
    h[1] = 2;
    h[2] = 1;

    auto* g = reinterpret_cast<uint32_t*>(base + kGnu);
    const uint32_t hv = gnu_h("test_sym");
    g[0] = 1;   // nbuckets
    g[1] = 1;   // symoffset
    g[2] = 1;   // bloom_size
    g[3] = 0;
    auto* bloom = reinterpret_cast<uint64_t*>(g + 4);
    bloom[0] = 1ull << (hv % 64);
    auto* buckets = reinterpret_cast<uint32_t*>(bloom + 1);
    buckets[0] = 1;
    auto* chain = buckets + 1;
    chain[0] = hv | 1u;

    auto* dyn = reinterpret_cast<Elf64_Dyn*>(base + kDyn);
    int i = 0;
    dyn[i].d_tag = DT_STRTAB;
    dyn[i++].d_un.d_ptr = kDynstr;
    dyn[i].d_tag = DT_STRSZ;
    dyn[i++].d_un.d_val = sizeof(strtab);
    dyn[i].d_tag = DT_SYMTAB;
    dyn[i++].d_un.d_ptr = kDynsym;
    dyn[i].d_tag = DT_HASH;
    dyn[i++].d_un.d_ptr = kHash;
    dyn[i].d_tag = DT_GNU_HASH;
    dyn[i++].d_un.d_ptr = kGnu;
    dyn[i].d_tag = DT_NULL;
}

struct Image {
    void* region = nullptr;
    uint8_t* base = nullptr;
    bool ok = false;
};

static Image alloc_image() {
    Image im{};
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const size_t page = si.dwPageSize;
    const size_t total = 3 * page;   // 2 页映像 + 1 页保护
    void* r = VirtualAlloc(nullptr, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!r) return im;
    DWORD old = 0;
    if (!VirtualProtect(static_cast<uint8_t*>(r) + 2 * page, page, PAGE_NOACCESS, &old)) {
        VirtualFree(r, 0, MEM_RELEASE);
        return im;
    }
    im.region = r;
    im.base = static_cast<uint8_t*>(r);
    im.ok = true;
    return im;
}

static void free_image(Image& im) {
    if (im.region) VirtualFree(im.region, 0, MEM_RELEASE);
    im.region = nullptr;
    im.base = nullptr;
    im.ok = false;
}

static const char* status_name(pf::ElfStatus s) {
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

// 期望成功：`test_sym` 解析到 base + kCode
static void case_found(const char* label, const Opts& o) {
    Image im = alloc_image();
    if (!im.ok) { ++g_fail; printf("  FAIL: VirtualAlloc\n"); return; }
    build(im.base, o);
    void* r = pf::elf_lookup_symbol(im.base, "test_sym");
    CHECK(r == im.base + kCode, "%s: 期望 %p 实际 %p status=%s", label,
          static_cast<void*>(im.base + kCode), r, status_name(pf::elf_last_status()));
    void* b = nullptr;
    void* e = nullptr;
    CHECK(pf::elf_get_exec_range(im.base, &b, &e), "%s: exec range 失败", label);
    printf("      %-34s %-12s status=%s\n", label, r ? "found" : "nullptr",
           status_name(pf::elf_last_status()));
    free_image(im);
}

// 期望拒绝：nullptr + bad_header（且全程未触发访问违例）
static void case_reject(const char* label, const Opts& o) {
    Image im = alloc_image();
    if (!im.ok) { ++g_fail; printf("  FAIL: VirtualAlloc\n"); return; }
    build(im.base, o);
    void* r = pf::elf_lookup_symbol(im.base, "test_sym");
    const pf::ElfStatus st = pf::elf_last_status();
    CHECK(r == nullptr, "%s: 应返回 nullptr，实际 %p", label, r);
    CHECK(st == pf::ElfStatus::bad_header, "%s: 期望 bad_header 实际 %s", label, status_name(st));
    printf("      %-34s %-12s status=%s\n", label, r ? "found" : "nullptr", status_name(st));
    free_image(im);
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const bool only_oob = (argc > 1 && strcmp(argv[1], "oob") == 0);
    printf("B6.1 PHDR BOUNDS (host) :: mode=%s\n", only_oob ? "oob" : "full");

    if (only_oob) {
        // 只跑“表头落在映像内、第 2 条 phdr 落在保护页”的用例：
        //   修复前会把保护页当数据读 → 访问违例；修复后应在读取前拒绝。
        Opts o;
        o.table_off = static_cast<long long>(kImgSize) - 56;  // 只够 1 条
        o.phnum = 2;
        o.copy_entries = 1;   // 第 0 条合法；第 1 条整段落进保护页
        Image im = alloc_image();
        if (!im.ok) return 2;
        build(im.base, o);
        printf("  calling elf_lookup_symbol(phdr crosses mapping end) ...\n");
        void* r = pf::elf_lookup_symbol(im.base, "test_sym");
        const bool ok = (r == nullptr) && (pf::elf_last_status() == pf::ElfStatus::bad_header);
        printf("  result=%s status=%s\n", r ? "found" : "nullptr",
               status_name(pf::elf_last_status()));
        free_image(im);
        printf("%s\n", ok ? "OOB SAFE-REJECT PASS" : "OOB SAFE-REJECT FAIL");
        return ok ? 0 : 1;
    }

    printf("[A] 合法 program header 表\n");
    {
        Opts o;              // phoff=0x40, phnum=2, phentsize=56
        case_found("legal(table at 0x40)", o);
    }

    printf("[B] 表尾恰好落在映射末端（必须接受）\n");
    {
        Opts o;
        o.table_off = static_cast<long long>(kImgSize) - 2 * static_cast<long long>(sizeof(Elf64_Phdr));
        o.copy_entries = 2;   // 112 字节恰好用满到映射末端
        case_found("table ends exactly at mapping end", o);
    }

    printf("[C] 表超出映射末端（必须拒绝，不得越界读）\n");
    {
        Opts o;
        o.table_off = static_cast<long long>(kImgSize) - 2 * static_cast<long long>(sizeof(Elf64_Phdr)) + 1;
        o.copy_entries = 0;   // 起点在映像内，但 112 字节会超出 1 字节
        case_reject("table ends 1 byte past mapping", o);
    }
    {
        Opts o;
        o.table_off = static_cast<long long>(kImgSize);  // 表起点就在末端
        case_reject("phoff == mapping size", o);
    }
    {
        Opts o;
        o.table_off = static_cast<long long>(kImgSize) - 56;  // 只够 1 条，但 phnum=2
        o.copy_entries = 1;
        case_reject("table truncated (needs 112B)", o);
    }

    printf("[D] e_phnum 边界\n");
    {
        Opts o;
        o.phnum = 0;
        case_reject("phnum == 0", o);
    }
    {
        Opts o;
        o.phnum = 65;        // 既有上限 64
        case_reject("phnum == 65 (> 64)", o);
    }
    {
        Opts o;
        o.phnum = 0xFFFF;    // 异常大值（若未限幅，phsize 会远超映射）
        case_reject("phnum == 0xFFFF", o);
    }

    printf("[E] e_phentsize 与结构大小不符\n");
    {
        Opts o;
        o.phentsize = 32;
        case_reject("phentsize == 32", o);
    }
    {
        Opts o;
        o.phentsize = 64;
        case_reject("phentsize == 64", o);
    }

    printf("[F] base + e_phoff 加法回绕（必须在区间查询前拒绝）\n");
    {
        Image im = alloc_image();
        if (im.ok) {
            Opts o;
            build(im.base, o);
            // e_phoff = UINTPTR_MAX - base + 1  →  base + e_phoff == 0（回绕）
            auto* eh = reinterpret_cast<Elf64_Ehdr*>(im.base);
            eh->e_phoff = static_cast<uint64_t>(UINTPTR_MAX) -
                          static_cast<uint64_t>(reinterpret_cast<uintptr_t>(im.base)) + 1ull;
            g_queries = 0;
            g_last_len = 0;
            void* r = pf::elf_lookup_symbol(im.base, "test_sym");
            CHECK(r == nullptr, "加法回绕：应返回 nullptr");
            CHECK(pf::elf_last_status() == pf::ElfStatus::bad_header, "加法回绕：应判 bad_header");
            CHECK(g_queries == 1, "加法回绕：只应查询 ELF header(64B) 一次，实际 %u 次", g_queries);
            CHECK(g_last_len == sizeof(Elf64_Ehdr), "加法回绕：最后一次查询应为 header(64)，实际 %zu",
                  g_last_len);
            printf("      %-34s %-12s status=%s (queries=%u)\n", "base+phoff wraps",
                   r ? "found" : "nullptr", status_name(pf::elf_last_status()), g_queries);
            free_image(im);
        }
    }

    printf("[G] ELF header 自身跨越映射末端（必须拒绝，不得读 e_phoff）\n");
    {
        Image im = alloc_image();
        if (im.ok) {
            build(im.base, Opts{});
            // 把 magic 写到“距末端 32 字节”处，使 64B 的 Ehdr 跨进保护页
            uint8_t* hdr = im.base + kImgSize - 32;
            memcpy(hdr, ELFMAG, 4);
            hdr[EI_CLASS] = ELFCLASS64;
            void* r = pf::elf_lookup_symbol(hdr, "test_sym");
            CHECK(r == nullptr, "header 越界：应返回 nullptr");
            CHECK(pf::elf_last_status() == pf::ElfStatus::bad_header,
                  "header 越界：应判 bad_header，实际 %s", status_name(pf::elf_last_status()));
            printf("      %-34s %-12s status=%s\n", "header crosses mapping end",
                   r ? "found" : "nullptr", status_name(pf::elf_last_status()));
            free_image(im);
        }
    }

    printf("[H] 合法输入解析结果与修复前一致（地址/exec range）\n");
    {
        Image im = alloc_image();
        if (im.ok) {
            build(im.base, Opts{});
            void* r = pf::elf_lookup_symbol(im.base, "test_sym");
            CHECK(r == im.base + kCode, "合法输入应解析到 code 段");
            void* b = nullptr;
            void* e = nullptr;
            CHECK(pf::elf_get_exec_range(im.base, &b, &e), "exec range 应可用");
            CHECK(b == im.base && e == im.base + kImgSize, "exec range 应为整段映射");
            // 重复查找稳定
            for (int i = 0; i < 6; ++i) {
                CHECK(pf::elf_lookup_symbol(im.base, "test_sym") == im.base + kCode,
                      "重复查找第 %d 次结果不一致", i);
            }
            printf("      %-34s ok (6 次重复查找一致)\n", "legal result unchanged");
            free_image(im);
        }
    }

    printf("\nB6.1 PHDR BOUNDS: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B6.1 PHDR BOUNDS HOST TEST PASS\n");
        return 0;
    }
    printf("B6.1 PHDR BOUNDS HOST TEST FAIL\n");
    return 1;
}
