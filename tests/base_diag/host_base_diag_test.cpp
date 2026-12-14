// P1.9.2.9 · A2 运行时映射诊断（base_diag + build_view 分类）主机测试
//
// 目标（P1.9.2.9 需求 6）：
//   1) 诊断**开启/关闭**两种构型下，`build_view()` 的成功/失败判定与 `ElfStatus`
//      **完全一致**（同一份用例表打印成确定性的 verdict 行，两个二进制逐行比对）；
//   2) 诊断开启时，每条失败原因能被**准确分类**（14 个不同标签，含 4 个 non-gating）；
//   3) 选择记录（原始行 / 七项身份 / 谓词 / 4 字节 magic）与身份变化判定（SAME/CHANGED/GONE）
//      由 `base_diag` 的纯函数与状态机覆盖；
//   4) 诊断失败（日志预算耗尽、原始行不可回读）**不改变** fail-closed 行为。
//
// 编译（与既有 host 测试同一套路，见 tests/elf_guard/*.cpp 头注释）：
//   g++ -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -DPF_TEST_RANGE_PROVIDER
//       -I jni -I tests/elf_guard/stub
//       -o host_base_diag_off tests/base_diag/host_base_diag_test.cpp jni/elf_sym.cpp jni/base_diag.cpp
//   g++ ... -DPF_DIAG_BASE_SELECT=1 ... -o host_base_diag_on  （同上，加宏）
//
// 运行：
//   host_base_diag_off            # 打印 verdict 表（与 on 版应逐字节相同）
//   PF_STUB_LOG=1 host_base_diag_on   # 同时把诊断日志打到 stderr
#include "base_diag.h"
#include "elf_sym.h"

#include <elf.h>   // tests/elf_guard/stub/elf.h（与设备 <elf.h> 布局一致）

#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// 测试替身：__android_log_print（捕获诊断输出，不链接 stub_log.cpp）
// ---------------------------------------------------------------------------
static std::vector<std::string>& log_lines() {
    static std::vector<std::string> v;
    return v;
}

extern "C" int __android_log_print(int /*prio*/, const char* /*tag*/, const char* fmt, ...) {
    char buf[1200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    log_lines().emplace_back(buf);
    if (const char* on = getenv("PF_STUB_LOG")) {
        if (on[0] == '1') fprintf(stderr, "[stub] %s\n", buf);
    }
    return 0;
}

[[maybe_unused]] static bool log_has(const char* needle) {
    for (const auto& l : log_lines())
        if (l.find(needle) != std::string::npos) return true;
    return false;
}

[[maybe_unused]] static const char* log_find_prefix(const char* prefix) {
    for (auto it = log_lines().rbegin(); it != log_lines().rend(); ++it)
        if (it->rfind(prefix, 0) == 0) return it->c_str();
    return nullptr;
}

static void log_clear() { log_lines().clear(); }

// ---------------------------------------------------------------------------
// 测试替身：区间可读性（契约与生产 /proc/self/maps 实现一致）+ 身份注入
// ---------------------------------------------------------------------------
struct FakeMap {
    uintptr_t begin, end;
    bool readable;
};

static std::vector<FakeMap> g_maps;
static int g_last_query_result = -1;

extern "C" int pf_test_range_readable(uintptr_t addr, size_t len) {
    if (len == 0) return 0;
    if (addr > UINTPTR_MAX - len) return 0;
    for (const auto& m : g_maps) {
        if (!m.readable) continue;
        if (m.begin >= m.end) continue;
        if (addr >= m.begin && addr + len <= m.end) { g_last_query_result = 1; return 1; }
    }
    g_last_query_result = 0;
    return 0;
}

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
// 最小 ELF64 映像构造（只用于 build_view 的门控测试）
// ---------------------------------------------------------------------------
static constexpr size_t kImg = 0x3000;
static constexpr uint32_t kPhdrOff = 0x40;
static constexpr uint32_t kDyn = 0x400;
static constexpr uint32_t kStr = 0x600;
static constexpr uint32_t kSym = 0x700;
static constexpr uint32_t kCode = 0x1000;

struct ImgOpts {
    uint8_t magic0 = 0x7f;
    uint8_t magic1 = 'E', magic2 = 'L', magic3 = 'F';
    uint8_t cls = 2;         // ELFCLASS64
    uint8_t data = 1;        // ELFDATA2LSB（生产不校验；诊断只记录）
    uint8_t ident_ver = 1;   // EI_VERSION
    uint16_t machine = 0xb7; // EM_AARCH64
    uint32_t version = 1;
    uint16_t phentsize = sizeof(Elf64_Phdr);
    uint16_t phnum = 3;
    uint64_t phoff = kPhdrOff;
    bool phoff_huge = false;   // 触发 phoff_overflow
    bool phdr_outside = false; // 触发 phdr_unreadable（表放到映像之外）
};

class Img {
public:
    explicit Img(const ImgOpts& o) : o_(o) {
        mem_ = static_cast<uint8_t*>(calloc(1, kImg));
        build();
    }
    ~Img() { free(mem_); }
    Img(const Img&) = delete;
    Img& operator=(const Img&) = delete;

    uint8_t* base() const { return mem_; }
    size_t size() const { return kImg; }

private:
    void build() {
        auto* eh = reinterpret_cast<Elf64_Ehdr*>(mem_);
        eh->e_ident[0] = o_.magic0;
        eh->e_ident[1] = o_.magic1;
        eh->e_ident[2] = o_.magic2;
        eh->e_ident[3] = o_.magic3;
        eh->e_ident[4] = o_.cls;
        eh->e_ident[5] = o_.data;
        eh->e_ident[6] = o_.ident_ver;
        eh->e_type = 3;   // ET_DYN（stub elf.h 不含该宏，用字面量）
        eh->e_machine = o_.machine;
        eh->e_version = o_.version;
        eh->e_phoff = o_.phoff_huge ? 0xfffffffffffff000ull
                       : (o_.phdr_outside ? static_cast<uint64_t>(kImg) + 0x40 : o_.phoff);
        eh->e_phentsize = o_.phentsize;
        eh->e_phnum = o_.phnum;

        auto* ph = reinterpret_cast<Elf64_Phdr*>(mem_ + kPhdrOff);

        ph[0].p_type = PT_LOAD;   // 可读段（覆盖 header/phdr/strtab/symtab）
        ph[0].p_offset = 0;
        ph[0].p_vaddr = 0;
        ph[0].p_filesz = kImg;
        ph[0].p_memsz = kImg;
        ph[0].p_flags = PF_R;

        ph[1].p_type = PT_LOAD;   // 可执行段（供 elf_get_exec_range 找到范围）
        ph[1].p_offset = kCode;
        ph[1].p_vaddr = kCode;
        ph[1].p_filesz = 0x100;
        ph[1].p_memsz = 0x100;
        ph[1].p_flags = PF_R | PF_X;

        ph[2].p_type = PT_DYNAMIC;
        ph[2].p_offset = kDyn;
        ph[2].p_vaddr = kDyn;
        ph[2].p_filesz = 0x80;
        ph[2].p_memsz = 0x80;
        ph[2].p_flags = PF_R | PF_W;

        auto* dyn = reinterpret_cast<Elf64_Dyn*>(mem_ + kDyn);
        dyn[0].d_tag = DT_STRTAB; dyn[0].d_un.d_ptr = kStr;
        dyn[1].d_tag = DT_SYMTAB; dyn[1].d_un.d_ptr = kSym;
        dyn[2].d_tag = DT_STRSZ;  dyn[2].d_un.d_val = 0x40;
        dyn[3].d_tag = DT_NULL;

        mem_[kStr] = 'x';   // 非空字符串表（避免误触其它分支）
    }
    ImgOpts o_;
    uint8_t* mem_ = nullptr;
};

static void map_whole(const Img& img) {
    g_maps.clear();
    g_maps.push_back({reinterpret_cast<uintptr_t>(img.base()), reinterpret_cast<uintptr_t>(img.base()) + img.size(), true});
}

// 每次用例前重置诊断状态与替身状态
static void reset_all() {
    g_maps.clear();
    log_clear();
    pf::diag::test_reset_state();
    pf::diag::reset_selection();
    pf::diag::range_ident_hook() = nullptr;
    pf::diag::test_maps_readable() = true;
}

// 用 elf_get_exec_range() 作为 build_view 的探针（不依赖符号/hash）
static bool probe(uint8_t* base) {
    void* b = nullptr;
    void* e = nullptr;
    return pf::elf_get_exec_range(base, &b, &e);
}

#if PF_DIAG_BASE_SELECT
static void hook_ident(uintptr_t begin, uintptr_t end, const char* perms, unsigned dm,
                       unsigned dn, unsigned long long ino, const char* path) {
    static pf::diag::MapIdent s;
    s = pf::diag::make_ident(begin, end, 0, perms, dm, dn, ino, path);
    pf::diag::range_ident_hook() = [](uintptr_t, size_t, pf::diag::MapIdent* out) {
        *out = s;
        return true;
    };
}
#endif

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    printf("== P1.9.2.9 base_diag host test (PF_DIAG_BASE_SELECT=%d) ==\n", PF_DIAG_BASE_SELECT);

    // -----------------------------------------------------------------------
    // 1) verdict 表（开启/关闭两个二进制必须逐行相同）
    // -----------------------------------------------------------------------
    printf("\n-- verdict table (must be identical for diag on/off) --\n");
    struct Case { const char* name; ImgOpts o; bool expect_pass; const char* expect_code; bool maps_unreadable; };
    std::vector<Case> cases = {
        {"ok",                       {}, true,  "ok",                   false},
        {"magic_mismatch",           {.magic0 = 0x01}, false, "magic_mismatch", false},
        {"class_mismatch",           {.cls = 1}, false, "class_mismatch", false},
        {"phentsize_mismatch",       {.phentsize = 32}, false, "phentsize_mismatch", false},
        {"phnum_zero",               {.phnum = 0}, false, "phnum_out_of_range", false},
        {"phnum_too_big",            {.phnum = 65}, false, "phnum_out_of_range", false},
        {"phoff_overflow",           {.phoff_huge = true}, false, "phoff_overflow", false},
        {"phdr_outside",             {.phdr_outside = true}, false, "phdr_unreadable", false},
        {"maps_unreadable",          {}, false, "maps_unreadable", true},
        // 以下 4 项是 non-gating：今天**不校验**，因此仍然 pass
        {"endian_non_gating",        {.data = 2}, true, "endian_mismatch", false},
        {"machine_non_gating",       {.machine = 0x3e}, true, "machine_mismatch", false},
        {"version_non_gating",       {.ident_ver = 0}, true, "version_mismatch", false},
        {"ident_tail_non_gating",    {.magic2 = 'X'}, true, "ident_tail_mismatch", false},
    };

    for (auto& c : cases) {
        reset_all();
        Img img(c.o);
        map_whole(img);
        if (c.maps_unreadable) { pf::diag::test_maps_readable() = false; g_maps.clear(); }
        const bool got = probe(img.base());
        printf("VERDICT case=%-22s pass=%d status=%d\n", c.name, got ? 1 : 0,
               static_cast<int>(pf::elf_last_status()));
        CHECK(got == c.expect_pass, "%s: verdict 应为 %d 实际 %d", c.name, c.expect_pass, got);
        if (!c.expect_pass) {
            CHECK(pf::elf_last_status() == pf::ElfStatus::bad_header,
                  "%s: 失败时 status 应为 bad_header", c.name);
        }
#if PF_DIAG_BASE_SELECT
        const char* line = log_find_prefix("A2 VIEW ");
        CHECK(line != nullptr, "%s: 应输出 A2 VIEW 记录", c.name);
        if (line) {
            char want[64];
            snprintf(want, sizeof want, "code=%s ", c.expect_code);
            CHECK(std::string(line).find(want) != std::string::npos,
                  "%s: code 应为 %s（实际: %s）", c.name, c.expect_code, line);
        }
        // fail-closed 不变：非 gating 项的 gating=0
        if (line) {
            const bool got_gating = std::string(line).find("gating=1") != std::string::npos;
            CHECK(got_gating == !c.expect_pass, "%s: gating 标志与预期不符（%s）", c.name, line);
        }
#endif
    }

    // base_null（不经过 maps，单独一条）
    reset_all();
    printf("VERDICT case=%-22s pass=%d status=%d\n", "base_null", 0,
           static_cast<int>(pf::elf_last_status()));
    CHECK(!probe(nullptr), "base_null: 必须拒绝");
#if PF_DIAG_BASE_SELECT
    {
        const char* line = log_find_prefix("A2 VIEW ");
        CHECK(line && strstr(line, "code=base_null") != nullptr, "base_null 应被分类（%s）",
              line ? line : "(none)");
    }
#endif

    // -----------------------------------------------------------------------
    // 2) 选择记录：原始行 / 七项身份 / 4 字节 magic
    // -----------------------------------------------------------------------
#if PF_DIAG_BASE_SELECT
    printf("\n-- selection record --\n");
    {
        reset_all();
        // 真实的 R2 行（第 843 行）
        const char* raw =
            "71aca27000-71b45d1000 r--p 00000000 fc:2e 88980                          "
            "/data/app/~~JgQ2qsfktPGmGfEXqaHkbA==/com.bilibili.umamusu-H2SoMlqSqQwK4Ok5qvfITw==/lib/arm64/libil2cpp.so";
        pf::diag::MapIdent id = pf::diag::make_ident(0x71aca27000ull, 0x71b45d1000ull, 0, "r--p",
                                                     0, 0, 0,
                                                     "/data/app/x/lib/arm64/libil2cpp.so");
        bool stale = true;
        pf::diag::fill_from_line(&id, raw, &stale);
        const unsigned char magic[4] = {0x7f, 'E', 'L', 'F'};
        pf::diag::note_final_candidate(843, id, raw, stale, magic, true);

        CHECK(id.valid, "identity 应有效");
        CHECK(id.begin == 0x71aca27000ull, "begin");
        CHECK(id.end == 0x71b45d1000ull, "end");
        CHECK(id.offset == 0, "offset");
        CHECK(strcmp(id.perms, "r--p") == 0, "perms");
        CHECK(id.dev_major == 0xfc && id.dev_minor == 0x2e, "dev 应为十六进制 fc:2e（实际 %x:%x）",
              id.dev_major, id.dev_minor);
        CHECK(id.inode == 88980ull, "inode 应为十进制 88980（实际 %llu）", id.inode);
        CHECK(strstr(id.path, "libil2cpp.so") != nullptr, "path 应保留");
        CHECK(!stale, "fill_from_line 不应判 stale（行与已解析字段一致）");
        CHECK(pf::diag::has_selection(), "应记录已选中");
        CHECK(pf::diag::selected_base() == 0x71aca27000ull, "selected_base");

        CHECK(log_has("A2 SELECT source=maps"), "应有 SELECT 行");
        CHECK(log_has("magic_ok=1"), "SELECT 应带 magic_ok=1");
        CHECK(log_has("A2 LINE raw=\"71aca27000-71b45d1000 r--p"), "应记录原始行");
        CHECK(log_has("ino=88980"), "IDENT 应带十进制 inode");
        CHECK(log_has("dev=fc:2e"), "IDENT 应带十六进制 dev");
        CHECK(log_has("A2 MAGIC 7f 45 4c 46 (ELF)"), "应记录 4 字节 magic");
        CHECK(log_has("A2 PHDR entries="), "应记录 dl_iterate_phdr 摘要");

        // stale 检测：给出与身份不符的行
        pf::diag::MapIdent id2 = pf::diag::make_ident(0x769fffe000ull, 0x769ffff000ull, 0, "r--s",
                                                     0, 0, 0, "/dev/ashmem/x");
        bool stale2 = false;
        pf::diag::fill_from_line(&id2, raw, &stale2);
        CHECK(stale2, "行与身份不符时必须置 stale=1");
    }

    // 4 字节 magic 非 ELF 时：仍然记录，但不得被当作"已选中"
    {
        reset_all();
        pf::diag::MapIdent id = pf::diag::make_ident(0x769fffe000ull, 0x769ffff000ull, 0, "r--s",
                                                     0, 1, 29820778ull, "/dev/ashmem/y");
        const unsigned char magic[4] = {0x01, 0x00, 0x00, 0x00};
        pf::diag::note_final_candidate(5259, id, "769fffe000-769ffff000 r--s 00000000 00:01 29820778 /dev/ashmem/y",
                                       false, magic, false);
        CHECK(!pf::diag::has_selection(), "magic 不符时不得记录为已选中");
        CHECK(log_has("REJECT magic_not_elf"), "应记录 magic_not_elf 拒绝原因");
        CHECK(!log_has("A2 SELECT"), "不得输出 SELECT");
    }

#else
    // 关闭态：诊断必须完全静默且不改变任何状态
    {
        reset_all();
        pf::diag::MapIdent id = pf::diag::make_ident(1, 2, 0, "r--p", 1, 2, 3ull, "/x");
        pf::diag::note_final_candidate(1, id, "1-2 r--p 0 1:2 3 /x", false, (const unsigned char*)"\x7f" "ELF", true);
        CHECK(!pf::diag::has_selection(), "关闭态：has_selection() 恒 false");
        CHECK(pf::diag::selected_base() == 0, "关闭态：selected_base() 恒 0");
        CHECK(!id.valid, "关闭态：make_ident 返回 invalid");
        CHECK(!pf::diag::read_line_at(nullptr, 0, nullptr, 0), "关闭态：read_line_at 恒 false");
        CHECK(log_lines().empty(), "关闭态：不产生任何日志");
    }
#endif

    // -----------------------------------------------------------------------
    // 3) 身份变化：SAME / CHANGED / GONE
    // -----------------------------------------------------------------------
    printf("\n-- identity verdicts --\n");
#if PF_DIAG_BASE_SELECT
    {
        Img img{ImgOpts{}};
        const uintptr_t base = reinterpret_cast<uintptr_t>(img.base());

        // (a) SAME
        reset_all();
        map_whole(img);
        hook_ident(base, base + img.size(), "r--p", 0xfc, 0x2e, 88980ull, "/x/libil2cpp.so");
        pf::diag::note_final_candidate(1, pf::diag::make_ident(base, base + img.size(), 0, "r--p",
                                                              0xfc, 0x2e, 88980ull, "/x/libil2cpp.so"),
                                       nullptr, false, (const unsigned char*)"\x7f" "ELF", true);
        log_clear();
        CHECK(probe(img.base()), "SAME: build_view 应成功");
        CHECK(log_has("identity_vs_selected=SAME"), "应判 SAME（%s）",
              log_find_prefix("A2 VIEWID ") ? log_find_prefix("A2 VIEWID ") : "(none)");
        CHECK(log_has("match_selected=1"), "应判 match_selected=1");

        // (b) CHANGED（同一路径、不同页 —— 只比 path 会误判）
        reset_all();
        map_whole(img);
        hook_ident(base - 0x1000, base, "r--s", 0, 1, 29820778ull, "/dev/ashmem/z");
        pf::diag::note_final_candidate(
            1, pf::diag::make_ident(base, base + img.size(), 0, "r--p", 0xfc, 0x2e, 88980ull,
                                    "/x/libil2cpp.so"),
            nullptr, false, (const unsigned char*)"\x7f" "ELF", true);
        log_clear();
        CHECK(probe(img.base()), "CHANGED: build_view 应成功");
        CHECK(log_has("identity_vs_selected=CHANGED"), "应判 CHANGED");
        CHECK(log_has("A2 DIFF field="), "应指出第一个差异字段");

        // (c) GONE（没有注入身份 → 该地址当前不落在任何可读映射）
        reset_all();
        map_whole(img);
        pf::diag::range_ident_hook() = nullptr;
        pf::diag::note_final_candidate(
            1, pf::diag::make_ident(base, base + img.size(), 0, "r--p", 0xfc, 0x2e, 88980ull,
                                    "/x/libil2cpp.so"),
            nullptr, false, (const unsigned char*)"\x7f" "ELF", true);
        log_clear();
        CHECK(probe(img.base()), "GONE: build_view 应成功");
        CHECK(log_has("identity_vs_selected=GONE"), "应判 GONE");
    }
#endif

    // -----------------------------------------------------------------------
    // 4) 日志预算：视图记录条数有界（不刷屏）
    // -----------------------------------------------------------------------
    printf("\n-- log budget --\n");
#if PF_DIAG_BASE_SELECT
    {
        reset_all();
        for (int i = 0; i < 40; ++i) pf::diag::note_view(0x1000, pf::diag::ViewCode::ok, nullptr);
        size_t views = 0, caps = 0;
        for (const auto& l : log_lines()) {
            if (l.rfind("A2 VIEW ", 0) == 0) ++views;
            if (l.find("views_capped") != std::string::npos) ++caps;
        }
        CHECK(views == 16, "视图记录应被限制为 16 条（实际 %zu）", views);
        CHECK(caps == 1, "应输出一次 views_capped");
    }
#endif

    // -----------------------------------------------------------------------
    // 5) 纯函数：身份比较/渲染/回读
    // -----------------------------------------------------------------------
    printf("\n-- pure helpers --\n");
#if PF_DIAG_BASE_SELECT
    {
        auto a = pf::diag::make_ident(0x1000, 0x2000, 0, "r--p", 0xfc, 0x2e, 7ull, "/p/lib.so");
        auto b = a;
        CHECK(pf::diag::ident_equal(a, b), "同身份应相等");
        b.inode = 8;
        CHECK(!pf::diag::ident_equal(a, b), "inode 不同应不等");
        auto c = a;
        c.path[0] = 'q';
        CHECK(!pf::diag::ident_equal(a, c), "path 不同应不等");
        auto d = pf::diag::make_ident(0x1000, 0x2000, 0, "r--p", 0xfc, 0x2e, 7ull, "/p/lib.so");
        d.valid = false;
        CHECK(!pf::diag::ident_equal(a, d), "invalid 身份永不相等（防止把未知当相同）");

        char buf[512];
        auto q = pf::diag::make_ident(1, 2, 3, "r--p", 1, 2, 3ull, "we\"ird\\pa\nth");
        pf::diag::format_ident(q, buf, sizeof buf);
        CHECK(strstr(buf, "\\\"") != nullptr && strstr(buf, "\\\\") != nullptr,
              "format_ident 应转义 \\\" 与 \\\\（%s）", buf);
        CHECK(strchr(buf, '\n') == nullptr, "format_ident 不得输出换行");

        // read_line_at：写一个临时文件，按偏移回读
        const char* path = "host_base_diag_tmp_maps.txt";
        FILE* w = fopen(path, "wb");
        CHECK(w != nullptr, "临时文件应可写");
        if (w) {
            fputs("1000-2000 r--p 00000000 fc:2e 88980  /a/libil2cpp.so\n", w);
            fputs("769fffe000-769ffff000 r--s 00000000 00:01 29820778  /dev/ashmem/x (deleted)\n", w);
            fclose(w);
            unsigned long long off2 = 0;   // 第二行起始（按第一行实际长度计算）
            { FILE* m = fopen(path, "rb"); char l0[512]; if (fgets(l0, sizeof l0, m)) off2 = strlen(l0); fclose(m); }
            FILE* r = fopen(path, "rb");
            char line[512], first[512], after[512];
            CHECK(fgets(first, sizeof first, r) != nullptr, "顺序读第一行");
            CHECK(strncmp(first, "1000-2000 r--p", 14) == 0, "第一行内容正确");
            CHECK(pf::diag::read_line_at(r, 0, line, sizeof line), "回读第一行");
            CHECK(strncmp(line, first, strlen(first)) == 0, "回读内容与顺序读一致");
            CHECK(pf::diag::read_line_at(r, off2, line, sizeof line), "回读第二行");
            CHECK(strncmp(line, "769fffe000-769ffff000", 21) == 0, "第二行内容正确（偏移 %llu）", off2);
            CHECK(fgets(after, sizeof after, r) != nullptr && strcmp(after, line) == 0,
                  "read_line_at 应恢复到调用时刻的读位置");
            fclose(r);
            remove(path);
        }
    }
#endif

    // -----------------------------------------------------------------------
    // 6) 诊断行持久化镜像（P1.9.2.12）：内容不变、1:1 镜像、可落盘
    // -----------------------------------------------------------------------
    printf("\n-- persistence mirror (pf.log) --\n");
#if PF_DIAG_BASE_SELECT
    {
        static std::vector<std::string> mirrored;
        mirrored.clear();
        pf::diag::set_line_sink([](const char* s, size_t n) { mirrored.emplace_back(s, n); });
        CHECK(pf::diag::line_sink() != nullptr, "sink 应已安装");

        // 驱动一次完整的选择 + 视图记录（与真实运行同一条代码路径）
        reset_all();
        log_clear();
        mirrored.clear();
        Img img{ImgOpts{}};
        const uintptr_t base = reinterpret_cast<uintptr_t>(img.base());
        map_whole(img);
        hook_ident(base, base + img.size(), "r--p", 0xfc, 0x2e, 88980ull, "/x/libil2cpp.so");
        pf::diag::note_final_candidate(
            843,
            pf::diag::make_ident(base, base + img.size(), 0, "r--p", 0xfc, 0x2e, 88980ull,
                                 "/x/libil2cpp.so"),
            "1000-2000 r--p 00000000 fc:2e 88980  /x/libil2cpp.so", false,
            (const unsigned char*)"\x7f" "ELF", true);
        CHECK(probe(img.base()), "镜像用例：build_view 应成功");
        pf::diag::note_reject(pf::diag::RejectStage::perms, 7);   // 一条 CAND 明细

        // (a) 1:1 镜像（顺序与内容逐行一致）
        CHECK(mirrored.size() == log_lines().size(), "镜像行数(%zu) 应等于 logcat 行数(%zu)",
              mirrored.size(), log_lines().size());
        size_t mismatched = 0, maxlen = 0;
        for (size_t i = 0; i < mirrored.size() && i < log_lines().size(); ++i) {
            if (mirrored[i] != log_lines()[i]) ++mismatched;
            if (mirrored[i].size() > maxlen) maxlen = mirrored[i].size();
        }
        CHECK(mismatched == 0, "逐行内容必须完全一致（不一致 %zu 行）", mismatched);
        CHECK(!mirrored.empty(), "镜像不得为空");

        // (b) 只含 A2 诊断行、无换行、单行不超 logd max payload(4068)
        size_t bad_prefix = 0, bad_nl = 0;
        for (const auto& l : mirrored) {
            if (l.rfind("A2 ", 0) != 0) ++bad_prefix;
            if (l.find('\n') != std::string::npos) ++bad_nl;
        }
        CHECK(bad_prefix == 0, "每行都应以 \"A2 \" 开头（异常 %zu 行）", bad_prefix);
        CHECK(bad_nl == 0, "镜像行不得内含换行（异常 %zu 行）", bad_nl);
        CHECK(maxlen < 4068, "单行长度 %zu 应小于 logd max payload 4068", maxlen);

        // (c) 关键字段在镜像中可见（持久化后可离线定位）
        bool has_sel = false, has_line = false, has_ident = false, has_magic = false,
             has_view = false, has_vid = false, has_cand = false;
        for (const auto& l : mirrored) {
            if (l.rfind("A2 SELECT source=maps", 0) == 0) has_sel = true;
            if (l.rfind("A2 LINE raw=", 0) == 0) has_line = true;
            if (l.rfind("A2 IDENT ", 0) == 0) has_ident = true;
            if (l.rfind("A2 MAGIC ", 0) == 0) has_magic = true;
            if (l.rfind("A2 VIEW ", 0) == 0) has_view = true;
            if (l.rfind("A2 VIEWID ", 0) == 0) has_vid = true;
            if (l.find("REJECT") != std::string::npos) has_cand = true;
        }
        CHECK(has_sel && has_line && has_ident && has_magic, "选择块应完整落盘");
        CHECK(has_view && has_vid, "视图块应完整落盘");
        CHECK(has_cand, "候选拒绝明细应落盘");

        // (d) 真实落盘：sink 按 flog 语义（"%s\n" + fflush）追加写文件
        static FILE* sinkfile = nullptr;
        const char* spath = "host_base_diag_pflog.txt";
        remove(spath);
        static std::string sfile = spath;
        pf::diag::set_line_sink([](const char* s, size_t) {
            if (!sinkfile) sinkfile = fopen(sfile.c_str(), "a");
            if (!sinkfile) return;
            fprintf(sinkfile, "%s\n", s);
            fflush(sinkfile);
        });
        reset_all();
        map_whole(img);
        hook_ident(base, base + img.size(), "r--p", 0xfc, 0x2e, 88980ull, "/x/libil2cpp.so");
        pf::diag::note_final_candidate(
            843,
            pf::diag::make_ident(base, base + img.size(), 0, "r--p", 0xfc, 0x2e, 88980ull,
                                 "/x/libil2cpp.so"),
            "1000-2000 r--p 00000000 fc:2e 88980  /x/libil2cpp.so", false,
            (const unsigned char*)"\x7f" "ELF", true);
        (void)probe(img.base());
        if (sinkfile) { fflush(sinkfile); }
        pf::diag::set_line_sink(nullptr);
        if (sinkfile) { fclose(sinkfile); sinkfile = nullptr; }

        std::vector<std::string> persisted;
        {
            FILE* rf = fopen(spath, "rb");
            if (rf) {
                char buf[1200];
                while (fgets(buf, sizeof buf, rf)) {
                    std::string s(buf);
                    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
                    persisted.push_back(s);
                }
                fclose(rf);
            }
        }
        CHECK(persisted.size() >= 5, "落盘行数应 ≥5（实际 %zu）", persisted.size());
        bool ok_sel = false, ok_ident = false, ok_viewid = false, ok_ino = false;
        for (const auto& l : persisted) {
            if (l.rfind("A2 SELECT source=maps", 0) == 0 && l.find("magic_ok=1") != std::string::npos) ok_sel = true;
            if (l.rfind("A2 IDENT ", 0) == 0 && l.find("ino=88980") != std::string::npos) { ok_ident = true; ok_ino = true; }
            if (l.rfind("A2 VIEWID ", 0) == 0 && l.find("identity_vs_selected=SAME") != std::string::npos) ok_viewid = true;
        }
        CHECK(ok_sel, "落盘内容应含 SELECT + magic_ok=1");
        CHECK(ok_ident && ok_ino, "落盘内容应含 IDENT（十进制 inode）");
        CHECK(ok_viewid, "落盘内容应含 VIEWID=SAME");
        remove(spath);

        // (e) 未安装 sink：不写、不崩、logcat 内容不变
        pf::diag::set_line_sink(nullptr);
        reset_all();
        log_clear();
        pf::diag::note_view(0x1000, pf::diag::ViewCode::magic_mismatch, nullptr);
        CHECK(pf::diag::line_sink() == nullptr, "sink 应已卸载");
        CHECK(log_lines().size() == 2, "未安装 sink 时仍应只产生 2 条 logcat 行（实际 %zu）",
              log_lines().size());

        // (f) 镜像成本（host，60 行，模拟 flog 的 fprintf+fflush）
        {
            const char* bp = "host_base_diag_bench.txt";
            remove(bp);
            FILE* bf = fopen(bp, "a");
            const int n = 60;
            auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < n; ++i) {
                if (bf) {
                    fprintf(bf, "A2 VIEW base=%#llx match_selected=%d code=%s gating=%d delta_ms=%llu sym=%s\n",
                            0x7635161000ull, 1, "ok", 0, 20ull, "il2cpp_domain_get");
                    fflush(bf);
                }
            }
            auto t1 = std::chrono::steady_clock::now();
            const double us = std::chrono::duration<double, std::micro>(t1 - t0).count() / n;
            if (bf) fclose(bf);
            printf("  mirror cost (host): %.1f us/line (fprintf+fflush), %d lines = %.2f ms\n",
                   us, n, us * n / 1000.0);
            CHECK(us < 2000.0, "单行镜像成本应远小于 2 ms（实测 %.1f us）", us);
            remove(bp);
        }
    }
#else
    {
        pf::diag::set_line_sink(nullptr);   // 关闭态：空实现，不应崩溃
        CHECK(pf::diag::line_sink() == nullptr, "关闭态：line_sink() 恒 nullptr");
        CHECK(log_lines().empty(), "关闭态：不产生任何日志");
    }
#endif

    // -----------------------------------------------------------------------
    // 7) SELECT 一次性记录（P1.9.2.14）：不受 attempts 预算门控、每进程只 1 条
    // -----------------------------------------------------------------------
    printf("\n-- SELECT one-shot (P1.9.2.14) --\n");
#if PF_DIAG_BASE_SELECT
    {
        static int sel_count = 0;
        auto count_sel = [&]() {
            int n = 0;
            for (const auto& l : log_lines())
                if (l.rfind("A2 SELECT ", 0) == 0) ++n;
            return n;
        };

        // (a) 正常情况：第 1 次尝试即命中 → 1 条 SELECT，且带 try/base/phdr 摘要
        reset_all();
        log_clear();
        // reset_all() 内部已调用 reset_selection() ⇒ attempts = 1
        pf::diag::note_phdr_entry("/x/libil2cpp.so");
        pf::diag::note_phdr_registered("/x/libil2cpp.so");
        pf::diag::note_selected_from_phdr("/x/libil2cpp.so", 0x7b90ab4000ull);
        CHECK(count_sel() == 1, "正常情况应恰好 1 条 SELECT（实际 %d）", count_sel());
        CHECK(log_has("A2 SELECT source=phdr try=1 base=0x7b90ab4000"), "应含 try/base");
        CHECK(log_has("phdr={entries=1,il2cpp_hits=1,libil2cpp_registered=1}"), "应含 PHDR 摘要");
        CHECK(pf::diag::has_selection() && pf::diag::selected_base() == 0x7b90ab4000ull,
              "选择状态不应改变");

        // (b) attempts > 3（模拟冷启动多次重试）→ **仍然**输出 1 条 SELECT，try=5
        reset_all();
        log_clear();
        for (int i = 0; i < 4; ++i) pf::diag::reset_selection();   // attempts = 1+4 = 5
        pf::diag::note_phdr_entry("/x/libil2cpp.so");
        pf::diag::note_selected_from_phdr("/x/libil2cpp.so", 0x7b90ab4000ull);
        CHECK(count_sel() == 1, "attempts>3 时仍应恰好 1 条 SELECT（实际 %d）", count_sel());
        CHECK(log_has("A2 SELECT source=phdr try=5 base=0x7b90ab4000"), "应记录真实 try=5");

        // (c) 重复选择（防御性）→ 仍然只有 1 条
        pf::diag::note_selected_from_phdr("/x/libil2cpp.so", 0x7b90ab4000ull);
        pf::diag::note_selected_from_phdr("/x/libil2cpp.so", 0x7b90ab4000ull);
        CHECK(count_sel() == 1, "重复选择不得重复记录（实际 %d）", count_sel());
        (void)sel_count;

        // (d) 预算仍对"每次尝试的明细"生效（未改变既有行为）：
        //     attempts>3 时 maps 选择的 SELECT 仍输出，但 LINE/IDENT/MAGIC 不输出
        reset_all();
        log_clear();
        for (int i = 0; i < 4; ++i) pf::diag::reset_selection();   // attempts = 1+4 = 5
        pf::diag::note_final_candidate(
            843, pf::diag::make_ident(0x7b90ab4000ull, 0x7b97d36000ull, 0, "r-xp", 0xfc, 0x2e,
                                      88980ull, "/x/libil2cpp.so"),
            "1000-2000 r--p 00000000 fc:2e 88980  /x/libil2cpp.so", false,
            (const unsigned char*)"\x7f" "ELF", true);
        CHECK(count_sel() == 1, "maps 选择也应恰好 1 条 SELECT（实际 %d）", count_sel());
        CHECK(log_has("A2 SELECT source=maps try=5"), "maps SELECT 应记录真实 try=5");
        CHECK(!log_has("A2 LINE raw="), "attempts>3 时明细（LINE）仍受预算抑制（行为不变）");
        CHECK(!log_has("A2 IDENT "), "attempts>3 时明细（IDENT）仍受预算抑制（行为不变）");

        // (e) 一次运行中 phdr 与 maps 选择互不重复（同一进程只会发生一种）
        CHECK(log_has("A2 SELECT source=phdr") == false, "本用例中不应出现 phdr SELECT");
    }
#else
    {
        CHECK(!pf::diag::has_selection(), "关闭态：has_selection 恒 false");
        CHECK(log_lines().empty(), "关闭态：无日志");
    }
#endif

    printf("\n%d checks, %d failed\n", g_cases, g_fail);
    return g_fail ? 1 : 0;
}
