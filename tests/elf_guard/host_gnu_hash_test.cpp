// Phase B.3 · DT_GNU_HASH bloom_size 主机回归测试
//
// 直接链接**生产** jni/elf_sym.cpp（通过 stub 头提供 <elf.h> 与 <android/log.h>），
// 在 malloc 出来的内存映像里构造最小 ELF64 + GNU hash 表。
//
// 用法:
//   host_gnu_hash_test            # 全量用例
//   host_gnu_hash_test bloom0     # 只跑 bloom_size==0（用于“修复前/修复后”对照；
//                                 #  修复前会在 `% maskwords` 处产生整数除零异常）
#include "elf_sym.h"
#include <elf.h>   // 测试替身（tests/elf_guard/stub/elf.h），与设备 <elf.h> 布局一致

#include <cstdint>
#include <cstdio>
#include <cstdlib>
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

namespace {

constexpr size_t kImgSize = 0x2000;
constexpr uint32_t kDynstr = 0x100;
constexpr uint32_t kDynsym = 0x300;
constexpr uint32_t kHash   = 0x500;
constexpr uint32_t kGnu    = 0x600;
constexpr uint32_t kDyn    = 0x800;
constexpr uint32_t kCode   = 0x1000;

enum Corrupt {
    C_NONE = 0,
    C_STRZ = 1,
    C_SYMTAB = 2,
    C_STVAL = 3,
    C_SYSV_NCHAIN = 4,
    C_GNU_MASKWORDS_BIG = 5,
    C_GNU_MASKWORDS_ZERO = 6,   // B.3 新增：bloom_size == 0
    C_GNU_NBUCKETS_ZERO = 7,
    C_GNU_TRUNCATED = 8,
};

struct Opts {
    bool sysv = true;
    bool gnu = false;
    int corrupt = C_NONE;
};

uint32_t gnu_h(const char* s) {
    uint32_t h = 5381;
    for (; *s; ++s) h = (h << 5) + h + static_cast<uint8_t>(*s);
    return h;
}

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
    sym[1].st_info = 2;   // STT_FUNC（P1.2：symbol_value 现校验符号类型）
    sym[1].st_size = 4;   // 1 条指令（P1.2：现校验完整 st_size 区间）
    sym[1].st_shndx = 1;
    sym[1].st_value = (o.corrupt == C_STVAL) ? 0x9000 : kCode;

    // SysV hash: [nbucket][nchain][buckets][chains]
    auto* h = reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(base) + kHash);
    h[0] = 1;
    h[1] = (o.corrupt == C_SYSV_NCHAIN) ? 0x7FFFFFFFu : 2;
    h[2] = 1;
    h[3] = 0;
    h[4] = 0;

    // GNU hash（合法布局：nbuckets=1, symoffset=1, bloom_size=1）
    auto* g = reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(base) + kGnu);
    const uint32_t hv = gnu_h("test_sym");
    g[0] = 1;   // nbuckets
    g[1] = 1;   // symoffset
    g[2] = 1;   // bloom_size（maskwords）
    g[3] = 0;   // bloom_shift
    auto* bloom = reinterpret_cast<uint64_t*>(g + 4);
    bloom[0] = 1ull << (hv % 64);
    auto* buckets = reinterpret_cast<uint32_t*>(bloom + g[2]);
    buckets[0] = 1;
    auto* chain = buckets + 1;
    chain[0] = hv | 1u;

    // 布局写完后只破坏头部字段（避免越界写）
    if (o.corrupt == C_GNU_MASKWORDS_BIG) g[2] = 0xFFFFu;
    if (o.corrupt == C_GNU_MASKWORDS_ZERO) g[2] = 0;   // ← F-11：除零点
    if (o.corrupt == C_GNU_NBUCKETS_ZERO) g[0] = 0;

    auto* dyn = reinterpret_cast<Elf64_Dyn*>(reinterpret_cast<uint8_t*>(base) + kDyn);
    int i = 0;
    dyn[i].d_tag = DT_STRTAB;
    dyn[i++].d_un.d_ptr = kDynstr;
    dyn[i].d_tag = DT_STRSZ;
    dyn[i++].d_un.d_val = (o.corrupt == C_STRZ) ? 0x10000u : sizeof(strtab);
    dyn[i].d_tag = DT_SYMTAB;
    dyn[i++].d_un.d_ptr = (o.corrupt == C_SYMTAB) ? 0x8000u : kDynsym;
    if (o.sysv) {
        dyn[i].d_tag = DT_HASH;
        dyn[i++].d_un.d_ptr = kHash;
    }
    if (o.gnu) {
        dyn[i].d_tag = DT_GNU_HASH;
        // 截断：头部 16 字节已超出 PT_LOAD 尾（kImgSize）
        dyn[i++].d_un.d_ptr = (o.corrupt == C_GNU_TRUNCATED) ? (kImgSize - 8) : kGnu;
    }
    dyn[i].d_tag = DT_NULL;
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

// [B.6.1] F-26：生产代码新增了“区间可读”证明（读 /proc/self/maps）。主机（Windows）
// 没有该文件，因此本测试用同一契约的替身：只回答 [addr, addr+len) 是否落在当前
// malloc 出来的测试映像内。生产实现（maps 扫描）本身不在主机侧验证。
static const unsigned char* g_img = nullptr;
static size_t g_img_size = 0;

extern "C" int pf_test_range_readable(uintptr_t addr, size_t len) {
    if (!g_img || len == 0) return 0;
    const uintptr_t b = reinterpret_cast<uintptr_t>(g_img);
    if (addr < b) return 0;
    if (addr > UINTPTR_MAX - len) return 0;
    return (addr + len <= b + g_img_size) ? 1 : 0;
}

void* make_image(const Opts& o) {
    void* img = malloc(kImgSize);
    if (!img) {
        printf("  FAIL: malloc\n");
        ++g_fail;
        return nullptr;
    }
    build(img, o);
    g_img = static_cast<const unsigned char*>(img);
    g_img_size = kImgSize;
    return img;
}

// 期望解析成功（`test_sym` → base + kCode）
void case_found(const char* label, Opts o) {
    void* img = make_image(o);
    if (!img) return;
    void* r = pf::elf_lookup_symbol(img, "test_sym");
    ++g_cases;
    if (r != reinterpret_cast<uint8_t*>(img) + kCode) {
        ++g_fail;
        printf("  FAIL %s: 期望 %p 实际 %p status=%s\n", label,
               reinterpret_cast<void*>(reinterpret_cast<uint8_t*>(img) + kCode), r,
               status_name(pf::elf_last_status()));
    }
    printf("      %-30s result=%-14s status=%s\n", label, r ? "found" : "nullptr",
           status_name(pf::elf_last_status()));
    free(img);
}

// 期望拒绝（nullptr + 指定 status）
void case_reject(const char* label, Opts o, pf::ElfStatus expect, const char* name = "test_sym") {
    void* img = make_image(o);
    if (!img) return;
    void* r = pf::elf_lookup_symbol(img, name);
    const pf::ElfStatus st = pf::elf_last_status();
    CHECK(r == nullptr, "%s: 应返回 nullptr，实际 %p", label, r);
    CHECK(st == expect, "%s: status 期望 %s 实际 %s", label, status_name(expect), status_name(st));
    printf("      %-30s result=nullptr status=%s (expect %s)\n", label, status_name(st),
           status_name(expect));
    free(img);
}

}  // namespace

int main(int argc, char** argv) {
    // 无缓冲输出：即使本次查找在生产代码里异常终止（例如修复前真的除零崩溃），
    // 也能看到崩溃前已经执行到哪一步。
    setvbuf(stdout, nullptr, _IONBF, 0);

    const bool only_bloom0 = (argc > 1 && strcmp(argv[1], "bloom0") == 0);

    printf("B3 GNU HASH GUARD (host) :: mode=%s\n", only_bloom0 ? "bloom0" : "full");

    if (only_bloom0) {
        // 只跑 F-11 的触发点：bloom_size == 0
        void* img = make_image(Opts{false, true, C_GNU_MASKWORDS_ZERO});
        if (!img) return 2;
        printf("calling elf_lookup_symbol(bloom_size=0) ...\n");
        void* r = pf::elf_lookup_symbol(img, "test_sym");
        const pf::ElfStatus st = pf::elf_last_status();
        printf("bloom_size=0 -> result=%s status=%s\n", r ? "found" : "nullptr", status_name(st));
        const bool ok = (r == nullptr) && (st == pf::ElfStatus::bad_hash);
        free(img);
        printf("%s\n", ok ? "BLOOM0 SAFE-REJECT PASS" : "BLOOM0 SAFE-REJECT FAIL");
        return ok ? 0 : 1;
    }

    printf("[1] 合法 GNU hash（bloom_size=1 边界）\n");
    case_found("gnu-only(maskwords=1)", Opts{false, true, C_NONE});

    printf("[2] 合法 SysV hash（优先路径）\n");
    case_found("sysv-only", Opts{true, false, C_NONE});

    printf("[3] SysV + GNU（SysV 优先，仍然成功）\n");
    case_found("both", Opts{true, true, C_NONE});

    printf("[4] F-11：bloom_size == 0\n");
    case_reject("gnu maskwords=0", Opts{false, true, C_GNU_MASKWORDS_ZERO}, pf::ElfStatus::bad_hash);
    // SysV 同时存在时：SysV 优先命中，不应受 GNU 头损坏影响
    case_found("sysv+gnu(maskwords=0)", Opts{true, true, C_GNU_MASKWORDS_ZERO});

    printf("[5] 其他头部边界\n");
    case_reject("gnu nbuckets=0", Opts{false, true, C_GNU_NBUCKETS_ZERO}, pf::ElfStatus::bad_hash);
    case_reject("gnu maskwords>4096", Opts{false, true, C_GNU_MASKWORDS_BIG}, pf::ElfStatus::bad_hash);
    case_reject("gnu header truncated", Opts{false, true, C_GNU_TRUNCATED}, pf::ElfStatus::bad_hash);

    printf("[6] 既有损坏数据用例（回归）\n");
    case_reject("strsz 越界", Opts{true, false, C_STRZ}, pf::ElfStatus::out_of_range);
    case_reject("symtab 越界", Opts{true, false, C_SYMTAB}, pf::ElfStatus::out_of_range);
    case_reject("st_value 不在 exec 段", Opts{true, false, C_STVAL}, pf::ElfStatus::out_of_range);
    case_reject("sysv nchain 溢出", Opts{true, false, C_SYSV_NCHAIN}, pf::ElfStatus::bad_hash);

    printf("[7] 不存在的符号\n");
    case_reject("no_such_symbol", Opts{false, true, C_NONE}, pf::ElfStatus::not_found, "no_such_symbol");

    printf("[8] 重复查找（bloom_size=0 映像 1000 次）\n");
    {
        void* img = make_image(Opts{false, true, C_GNU_MASKWORDS_ZERO});
        if (img) {
            int non_null = 0;
            int wrong_status = 0;
            for (int i = 0; i < 1000; ++i) {
                void* r = pf::elf_lookup_symbol(img, "test_sym");
                if (r != nullptr) ++non_null;
                if (pf::elf_last_status() != pf::ElfStatus::bad_hash) ++wrong_status;
            }
            CHECK(non_null == 0, "重复查找: 不得返回非空（%d 次）", non_null);
            CHECK(wrong_status == 0, "重复查找: status 必须始终 bad_hash（%d 次异常）", wrong_status);
            printf("      1000 次 -> non_null=%d wrong_status=%d\n", non_null, wrong_status);
            free(img);
        }
    }

    printf("[9] 拒绝后仍可解析新的合法映像（无粘滞状态）\n");
    case_found("after-reject gnu-only", Opts{false, true, C_NONE});

    printf("[10] exec range 回归\n");
    {
        void* img = make_image(Opts{false, true, C_NONE});
        if (img) {
            void* b = nullptr;
            void* e = nullptr;
            CHECK(pf::elf_get_exec_range(img, &b, &e), "取 exec 范围失败");
            CHECK(b == img && e == reinterpret_cast<uint8_t*>(img) + kImgSize, "exec 范围不对");
            printf("      exec range ok\n");
            free(img);
        }
    }

    printf("\nB3 GNU HASH GUARD: %d checks, %d failed\n", g_cases, g_fail);
    if (g_fail == 0) {
        printf("B3 GNU HASH GUARD HOST TEST PASS\n");
        return 0;
    }
    printf("B3 GNU HASH GUARD HOST TEST FAIL\n");
    return 1;
}
