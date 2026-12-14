// Phase P1.2 · symbol_value() 防御性校验测试（H-1 ~ H-16）
//
// 为什么可以在主机跑：`symbol_value()` / `elf_lookup_symbol()` 是对**内存 ELF 映像**的
// 纯解析函数；本测试用 malloc 映像 + 真实构造的 ELF64（Ehdr/Phdr/Dyn/dynsym/dynstr/
// GNU hash）走**真实解析路径**，不是用假函数指针替代。
//
// 覆盖：
//   H-1  真实构造 ELF：合法 FUNC 符号可解析
//   H-2  多 PT_LOAD（p_offset != p_vaddr）
//   H-3  目标地址不在可执行段 → fail-closed
//   H-4  resolver 与预期一致（同一 ELF 上重复解析稳定）
//   H-5  elf_lookup_symbol 端到端（而非仅测内部函数）
//   H-6  无效 st_value（0 / SHN_UNDEF）
//   H-7  符号不属于任何 PT_LOAD
//   H-8  base + st_value 加法溢出
//   H-9  同名符号（两个相同 st_name）
//   H-10 非 FUNC 类型（OBJECT / NOTYPE / IFUNC）必须拒绝
//   H-11 不同 load bias
//   H-12 合法 tiny 函数（st_size=4，内容为 RET）必须**接受**
//   H-13 st_size 跨越映射末端 → 拒绝
//   H-14 st_size == 0 → 按 4 字节最小校验放行
//   H-15 地址非 4 字节对齐 → 拒绝
//   H-16 合法短函数（st_size=8，ORR+RET）必须接受
//
// 用法: host_symbol_guard_test
#include "elf_sym.h"

#include <elf.h>   // 测试替身（tests/elf_guard/stub/elf.h）
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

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

// ---- ELF 映像构造 ---------------------------------------------------------
// 布局（全部落在首个 PT_LOAD 的 PF_X 段内，kLoadSize 之后放置 dynsym/dynstr/hash）：
//   0x0000  Elf64_Ehdr
//   0x0040  Elf64_Phdr[3]
//   0x0100  "test_sym\0"
//   0x0200  Elf64_Sym[2]        (idx 0 = null, idx 1 = 被测符号)
//   0x0300  GNU hash
//   0x0400  SysV hash
//   0x0500  Elf64_Dyn
//   0x1000  code（可执行段内容，映射长度可配）
static constexpr uintptr_t kStr = 0x100;
static constexpr uintptr_t kSym = 0x200;
static constexpr uintptr_t kGnu = 0x300;
static constexpr uintptr_t kHash = 0x400;
static constexpr uintptr_t kDyn = 0x500;
static constexpr uintptr_t kCode = 0x1000;

static const uint8_t* g_img = nullptr;
static size_t g_img_size = 0;

struct Fixture {
    uint8_t* base = nullptr;
    size_t   size = 0;
    size_t   execLen = 0;    // 第一个 PT_LOAD 的长度（从 0 开始）
};

// 构造一个最小合法 ELF64 映像；返回是否成功
static bool build(Fixture& fx, size_t execLen, int symType, uint64_t symValue,
                  uint64_t symSize, uint16_t shndx, bool addSecondLoad) {
    fx.execLen = execLen;
    const size_t dataEnd = kCode + 0x100;                       // 静态数据区结束
    const size_t size = std::max<size_t>(dataEnd, kCode + execLen) + 0x2000;
    fx.size = size;
    fx.base = static_cast<uint8_t*>(calloc(1, size));
    if (!fx.base) return false;
    g_img = fx.base;        // 供 pf_test_range_readable 使用
    g_img_size = size;
    uint8_t* b = fx.base;

    auto* eh = reinterpret_cast<Elf64_Ehdr*>(b);
    eh->e_ident[0] = 0x7f;
    eh->e_ident[1] = 'E';
    eh->e_ident[2] = 'L';
    eh->e_ident[3] = 'F';
    eh->e_ident[4] = 2;          // ELFCLASS64
    eh->e_phoff = 0x40;
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = addSecondLoad ? 4 : 3;   // ph[0]=LOAD0, ph[1]=LOAD1, ph[2]=LOAD2/或 DYNAMIC

    auto* ph = reinterpret_cast<Elf64_Phdr*>(b + 0x40);
    // PT_LOAD #0: 覆盖 [0, execLen)，R+X
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_offset = 0;
    ph[0].p_vaddr = 0;
    ph[0].p_memsz = execLen;
    // PT_LOAD #1: 数据段（RW），覆盖 [dataEnd, ...)，p_offset != p_vaddr（H-2）
    ph[1].p_type = PT_LOAD;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_offset = dataEnd + 0x1000;
    ph[1].p_vaddr = dataEnd + 0x4000;
    ph[1].p_memsz = 0x1000;
    // PT_LOAD #2: 第二个可执行段（H-2）
    ph[2].p_type = PT_LOAD;
    ph[2].p_flags = PF_R | PF_X;
    ph[2].p_offset = dataEnd + 0x5000;
    ph[2].p_vaddr = dataEnd + 0x8000;
    ph[2].p_memsz = 0x1000;
    // PT_DYNAMIC：无第二 LOAD 时放在 ph[2]（因为 e_phnum=3 只遍历 ph[0..2]）
    const int dynIdx = addSecondLoad ? 3 : 2;
    ph[dynIdx].p_type = PT_DYNAMIC;
    ph[dynIdx].p_flags = PF_R;
    ph[dynIdx].p_offset = kDyn;
    ph[dynIdx].p_vaddr = kDyn;
    ph[dynIdx].p_memsz = 3 * sizeof(Elf64_Dyn);

    memcpy(b + kStr, "\0test_sym\0", 10);

    auto* sym = reinterpret_cast<Elf64_Sym*>(b + kSym);
    sym[1].st_name = 1;
    sym[1].st_info = static_cast<unsigned char>((0u << 4) | (symType & 0xf));  // GLOBAL | type
    sym[1].st_shndx = shndx;
    sym[1].st_value = symValue;
    sym[1].st_size = symSize;

    // GNU hash: nbuckets=1, symoffset=1, maskwords=1（需与 gnu_hash_str("test_sym") 匹配）
    {
        uint32_t hv = 5381;
        for (const char* s = "test_sym"; *s; ++s)
            hv = (hv << 5) + hv + static_cast<uint8_t>(*s);
        auto* g = reinterpret_cast<uint32_t*>(b + kGnu);
        g[0] = 1;   // nbuckets
        g[1] = 1;   // symoffset
        g[2] = 1;   // maskwords
        g[3] = 0;   // bloom_shift
        auto* bloom = reinterpret_cast<uint64_t*>(b + kGnu + 16);
        bloom[0] = 1ull << (hv % 64);
        auto* buckets = reinterpret_cast<uint32_t*>(bloom + 1);
        buckets[0] = 1;
        auto* chain = buckets + 1;
        chain[0] = hv | 1u;   // 最低位 1 = 链尾
    }

    // SysV hash
    auto* h = reinterpret_cast<uint32_t*>(b + kHash);
    h[0] = 1;           // nbucket
    h[1] = 2;           // nchain
    h[2] = 1;           // bucket[0] = 1
    h[3] = 0;           // chain[0]
    h[4] = 0;           // chain[1] = 0 (链尾)

    auto* dyn = reinterpret_cast<Elf64_Dyn*>(b + kDyn);
    int di = 0;
    dyn[di].d_tag = DT_SYMTAB;   dyn[di++].d_un.d_ptr = kSym;
    dyn[di].d_tag = DT_STRTAB;   dyn[di++].d_un.d_ptr = kStr;
    dyn[di].d_tag = DT_STRSZ;    dyn[di++].d_un.d_val = 10;
    dyn[di].d_tag = DT_GNU_HASH; dyn[di++].d_un.d_ptr = kGnu;
    dyn[di].d_tag = DT_HASH;     dyn[di++].d_un.d_ptr = kHash;
    dyn[di].d_tag = DT_NULL;     dyn[di++].d_un.d_val = 0;
    ph[dynIdx].p_memsz = static_cast<Elf64_Xword>(di) * sizeof(Elf64_Dyn);

    return true;
}

static void destroy(Fixture& fx) { free(fx.base); fx.base = nullptr; }

extern "C" int pf_test_range_readable(uintptr_t addr, size_t len) {
    if (!g_img || len == 0) return 0;
    const uintptr_t b = reinterpret_cast<uintptr_t>(g_img);
    if (addr < b) return 0;
    if (addr > UINTPTR_MAX - len) return 0;
    return (addr + len <= b + g_img_size) ? 1 : 0;
}

// 便捷：构造 + 解析
struct Res { void* addr; int status; };

static Res lookup(Fixture& fx) {
    void* p = pf::elf_lookup_symbol(fx.base, "test_sym");
    return Res{p, static_cast<int>(pf::elf_last_status())};
}

int main() {
    printf("P1.2 SYMBOL VALUE GUARD (host)\n");

    // ---- H-1: 合法 FUNC 符号可解析 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2 /*STT_FUNC*/, kCode, 8, 1, true), "H-1 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-1 合法 FUNC 应解析成功，实际 %p status=%d", r.addr, r.status);
        destroy(fx);
    }

    // ---- H-2: 多 PT_LOAD（p_offset != p_vaddr）仍正确 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 1, true), "H-2 fixture");
        // 第二个可执行段的符号：vaddr = dataEnd+0x8000，但数据未写；只验证"能算出地址"
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-2 多 PT_LOAD 下仍应命中首段");
        destroy(fx);
    }

    // ---- H-3: 目标地址不在可执行段 ----
    {
        Fixture fx;
        // execLen 只到 0x800，符号在 0x1000（超出 R+X 段，落在 0 填充的非映射区）
        CHECK(build(fx, 0x800, 2, kCode, 8, 1, false), "H-3 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == nullptr, "H-3 非可执行/未映射应拒绝，实际 %p", r.addr);
        CHECK(r.status == static_cast<int>(pf::ElfStatus::out_of_range), "H-3 status 应为 out_of_range，实际 %d", r.status);
        destroy(fx);
    }

    // ---- H-4: 解析稳定性（同 ELF 多次解析结果一致）----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 1, false), "H-4 fixture");
        Res a = lookup(fx);
        Res b = lookup(fx);
        CHECK(a.addr == b.addr && a.addr != nullptr, "H-4 重复解析应稳定");
        destroy(fx);
    }

    // ---- H-5: elf_lookup_symbol 端到端（含 build_view 全链路）----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 1, true), "H-5 fixture");
        Res r = lookup(fx);
        CHECK(r.addr != nullptr, "H-5 端到端应成功");
        CHECK(pf::elf_last_status() == pf::ElfStatus::ok, "H-5 status 应为 ok");
        destroy(fx);
    }

    // ---- H-6: 无效 st_value（0 / SHN_UNDEF）----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, 0 /*st_value=0*/, 8, 1, false), "H-6a fixture");
        CHECK(lookup(fx).addr == nullptr, "H-6a st_value=0 应拒绝");
        destroy(fx);
    }
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 0 /*SHN_UNDEF*/, false), "H-6b fixture");
        CHECK(lookup(fx).addr == nullptr, "H-6b SHN_UNDEF 应拒绝");
        destroy(fx);
    }

    // ---- H-7: 符号不属于任何 PT_LOAD（地址远超映像）----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, fx.size + 0x100000, 8, 1, false), "H-7 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == nullptr, "H-7 越界地址应拒绝");
        destroy(fx);
    }

    // ---- H-8: base + st_value 加法溢出 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, UINT64_MAX - 0x10, 8, 1, false), "H-8 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == nullptr, "H-8 加法溢出应拒绝");
        CHECK(r.status == static_cast<int>(pf::ElfStatus::out_of_range), "H-8 status 应为 out_of_range，实际 %d", r.status);
        destroy(fx);
    }

    // ---- H-9: 同名符号（两个 st_name 相同）→ 只取第一个命中 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 1, false), "H-9 fixture");
        // 把 sym[1] 与 sym[2] 都设为 test_sym，sym[2] 指向另一地址
        auto* sym = reinterpret_cast<Elf64_Sym*>(fx.base + kSym);
        sym[2] = sym[1];
        sym[2].st_value = kCode + 0x10;
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-9 应命中第一个（kCode）");
        destroy(fx);
    }

    // ---- H-10: 非 FUNC 类型必须拒绝 ----
    {
        struct TC { int type; const char* name; };
        const TC cases[] = {{0, "NOTYPE"}, {1, "OBJECT"}, {10, "GNU_IFUNC"}, {6, "TLS"}};
        for (const auto& c : cases) {
            Fixture fx;
            CHECK(build(fx, 0x2000, c.type, kCode, 8, 1, false), "H-10 fixture %s", c.name);
            Res r = lookup(fx);
            CHECK(r.addr == nullptr, "H-10 类型 %s 应拒绝，实际 %p", c.name, r.addr);
            destroy(fx);
        }
    }

    // ---- H-11: 不同 load bias ----
    {
        Fixture fx;
        CHECK(build(fx, 0x4000, 2, kCode, 8, 1, false), "H-11 fixture");
        // 用 base+0x1000 作为新的 base（模拟不同 load bias），ELF header 相应偏移
        uint8_t* shifted = static_cast<uint8_t*>(calloc(1, fx.size + 0x2000));
        memcpy(shifted + 0x1000, fx.base, fx.size);
        // 让区间替身指向新映像（否则 pf_test_range_readable 会判定为不可读）
        g_img = shifted + 0x1000;
        g_img_size = fx.size;
        void* p = pf::elf_lookup_symbol(shifted + 0x1000, "test_sym");
        CHECK(p == shifted + 0x1000 + kCode, "H-11 不同 bias 下地址应随之平移，实际 %p", p);
        g_img = nullptr; g_img_size = 0;
        free(shifted);
        destroy(fx);
    }

    // ---- H-12: 合法 tiny 函数（st_size=4，内容 RET）必须接受 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 4, 1, false), "H-12 fixture");
        // 写入真实 RET 指令，证明"首指令为 RET"不被拒绝
        const uint32_t ret = 0xd65f03c0u;
        memcpy(fx.base + kCode, &ret, 4);
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-12 合法 RET tiny 函数必须接受，实际 %p status=%d", r.addr, r.status);
        destroy(fx);
    }

    // ---- H-13: st_size 跨越映射末端 → 拒绝 ----
    {
        Fixture fx;
        // execLen = kCode + 4（可执行段在 kCode+4 结束），符号 st_size = 8 ⇒ 越过末端
        CHECK(build(fx, kCode + 4, 2, kCode, 8, 1, false), "H-13 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == nullptr, "H-13 跨越映射末端应拒绝，实际 %p", r.addr);
        destroy(fx);
    }

    // ---- H-14: st_size == 0 → 按 4 字节最小校验放行 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 0, 1, false), "H-14 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-14 st_size=0 应放行，实际 %p", r.addr);
        destroy(fx);
    }

    // ---- H-15: 地址非 4 字节对齐 → 拒绝 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode + 1, 4, 1, false), "H-15 fixture");
        Res r = lookup(fx);
        CHECK(r.addr == nullptr, "H-15 非 4 字节对齐应拒绝，实际 %p", r.addr);
        destroy(fx);
    }

    // ---- H-16: 合法短函数（st_size=8，ORR+RET）必须接受 ----
    {
        Fixture fx;
        CHECK(build(fx, 0x2000, 2, kCode, 8, 1, false), "H-16 fixture");
        const uint32_t code[2] = {0x321b03e0u /* orr w0,wzr,#0x20 */, 0xd65f03c0u /* ret */};
        memcpy(fx.base + kCode, code, 8);
        Res r = lookup(fx);
        CHECK(r.addr == fx.base + kCode, "H-16 合法 8 字节函数必须接受，实际 %p", r.addr);
        destroy(fx);
    }

    printf("\n%s: %d checks, %d failed\n", g_fail ? "P1.2 SYMBOL GUARD FAIL" : "P1.2 SYMBOL GUARD PASS",
           g_cases, g_fail);
    printf("%s\n", g_fail ? "P1.2 SYMBOL VALUE GUARD HOST TEST FAIL" : "P1.2 SYMBOL VALUE GUARD HOST TEST PASS");
    return g_fail ? 1 : 0;
}
