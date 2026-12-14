// Phase B.3 测试替身：最小 ELF64 头定义（仅用于主机测试 elf_sym.cpp）
//
// 用途：MinGW/主机环境没有 <elf.h>，而生产 elf_sym.cpp 只用到下面这些类型/常量。
// 这里按 System V ABI（ELF64）精确定义，并用 static_assert 锁定 sizeof/offsetof，
// 保证主机测试与设备编译使用的是同一套内存布局。
#pragma once

#include <cstdint>
#include <cstddef>

// e_ident 下标
#define EI_MAG0 0
#define EI_CLASS 4
#define ELFMAG0 0x7f
#define ELFMAG "\177ELF"
#define SELFMAG 4
#define ELFCLASS64 2

// 程序头
#define PT_LOAD 1
#define PT_DYNAMIC 2
#define PF_X 0x1
#define PF_W 0x2
#define PF_R 0x4

// 动态段标签
#define DT_NULL 0
#define DT_HASH 4
#define DT_STRTAB 5
#define DT_SYMTAB 6
#define DT_STRSZ 10
#define DT_GNU_HASH 0x6ffffef5

// 节索引
#define SHN_UNDEF 0

typedef uint64_t Elf64_Addr;
typedef uint64_t Elf64_Off;
typedef uint16_t Elf64_Half;
typedef uint32_t Elf64_Word;
typedef uint64_t Elf64_Xword;

typedef struct {
    unsigned char e_ident[16];
    Elf64_Half e_type;
    Elf64_Half e_machine;
    Elf64_Word e_version;
    Elf64_Addr e_entry;
    Elf64_Off e_phoff;
    Elf64_Off e_shoff;
    Elf64_Word e_flags;
    Elf64_Half e_ehsize;
    Elf64_Half e_phentsize;
    Elf64_Half e_phnum;
    Elf64_Half e_shentsize;
    Elf64_Half e_shnum;
    Elf64_Half e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    Elf64_Word p_type;
    Elf64_Word p_flags;
    Elf64_Off p_offset;
    Elf64_Addr p_vaddr;
    Elf64_Addr p_paddr;
    Elf64_Xword p_filesz;
    Elf64_Xword p_memsz;
    Elf64_Xword p_align;
} Elf64_Phdr;

typedef struct {
    Elf64_Word st_name;
    unsigned char st_info;
    unsigned char st_other;
    Elf64_Half st_shndx;
    Elf64_Addr st_value;
    Elf64_Xword st_size;
} Elf64_Sym;

typedef struct {
    int64_t d_tag;
    union {
        Elf64_Xword d_val;
        Elf64_Addr d_ptr;
    } d_un;
} Elf64_Dyn;

// ---- 布局锁定（与 System V ABI / 设备 <elf.h> 一致）-------------------------
static_assert(sizeof(Elf64_Ehdr) == 64, "Elf64_Ehdr 必须 64 字节");
static_assert(offsetof(Elf64_Ehdr, e_phoff) == 32, "e_phoff 偏移");
static_assert(offsetof(Elf64_Ehdr, e_phentsize) == 54, "e_phentsize 偏移");
static_assert(offsetof(Elf64_Ehdr, e_phnum) == 56, "e_phnum 偏移");

static_assert(sizeof(Elf64_Phdr) == 56, "Elf64_Phdr 必须 56 字节");
static_assert(offsetof(Elf64_Phdr, p_flags) == 4, "p_flags 偏移");
static_assert(offsetof(Elf64_Phdr, p_vaddr) == 16, "p_vaddr 偏移");
static_assert(offsetof(Elf64_Phdr, p_memsz) == 40, "p_memsz 偏移");

static_assert(sizeof(Elf64_Sym) == 24, "Elf64_Sym 必须 24 字节");
static_assert(offsetof(Elf64_Sym, st_name) == 0, "st_name 偏移");
static_assert(offsetof(Elf64_Sym, st_shndx) == 6, "st_shndx 偏移");
static_assert(offsetof(Elf64_Sym, st_value) == 8, "st_value 偏移");

static_assert(sizeof(Elf64_Dyn) == 16, "Elf64_Dyn 必须 16 字节");
static_assert(offsetof(Elf64_Dyn, d_un) == 8, "d_un 偏移");
