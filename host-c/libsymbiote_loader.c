/* host-c/libsymbiote_loader.c — -nostdlib 39-bit VA, merged-interval W^X, CTR_EL0 & PROT_BTI loader */
#include <elf.h>
#include <stdint.h>

#ifndef PROT_NONE
#define PROT_NONE       0x0
#endif
#ifndef PROT_READ
#define PROT_READ       0x1
#endif
#ifndef PROT_WRITE
#define PROT_WRITE      0x2
#endif
#ifndef PROT_EXEC
#define PROT_EXEC       0x4
#endif
#ifndef PROT_BTI
#define PROT_BTI        0x10
#endif

#ifndef MAP_PRIVATE
#define MAP_PRIVATE     0x02
#endif
#ifndef MAP_FIXED
#define MAP_FIXED       0x10
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS   0x20
#endif

#define SYMBIOTE_MAX_INTERVALS   64U
#define ANDROID_VA39_HI          0x0000007800000000ULL
#define SYMBIOTE_FALLBACK_EXIT   123

#ifndef AT_NULL
#define AT_NULL   0
#define AT_PHDR   3
#define AT_PHNUM  5
#define AT_BASE   7
#define AT_ENTRY  9
#endif

#if defined(__aarch64__)
#define SYS_read           63L
#define SYS_openat         56L
#define SYS_close          57L
#define SYS_lseek          62L
#define SYS_rt_sigprocmask 135L
#define SYS_exit_group     94L
#define SYS_munmap         215L
#define SYS_mmap           222L
#define SYS_mprotect       226L
#elif defined(__x86_64__)
#define SYS_read           0L
#define SYS_close          3L
#define SYS_lseek          8L
#define SYS_mmap           9L
#define SYS_mprotect       10L
#define SYS_munmap         11L
#define SYS_rt_sigprocmask 14L
#define SYS_exit_group     231L
#define SYS_openat         257L
#ifndef MAP_32BIT
#define MAP_32BIT          0x40
#endif
#endif

#define SIG_UNBLOCK 1L
#define SUB_SIGQUIT 3
#define SUB_SIGUSR1 10

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
    uint8_t   prot;
} symbiote_page_iv_t;

static inline long sym_sys6(long n, long a, long b, long c, long d, long e, long f) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8  __asm__("r8")  = e;
    register long r9  __asm__("r9")  = f;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
#else
    (void)n; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    return -38L;
#endif
}

static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void copy_bytes(uint8_t *d, const uint8_t *s, uint64_t n) {
    while (n--) *d++ = *s++;
}

static void sync_icache_arm64_ctr(uintptr_t lo, uintptr_t hi) {
#if defined(__aarch64__)
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xFULL);
    uint64_t iline = 4ULL << (ctr & 0xFULL);
    if (((ctr >> 28) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(dline - 1ULL); p < hi; p += dline) {
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        }
        __asm__ volatile("dsb ish" ::: "memory");
    }
    if (((ctr >> 29) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(iline - 1ULL); p < hi; p += iline) {
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
        }
        __asm__ volatile("dsb ish" ::: "memory");
    }
    __asm__ volatile("isb" ::: "memory");
#else
    (void)lo;
    (void)hi;
    __asm__ volatile("" ::: "memory");
#endif
}

int symbiote_unblock_art_signals(void) {
    uint64_t mask = (1ULL << (SUB_SIGQUIT - 1)) | (1ULL << (SUB_SIGUSR1 - 1));
    long rc = sym_sys6(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&mask, 0L, 8L, 0L, 0L);
    return (int)rc;
}

int symbiote_elf_has_bti(const uint8_t *elf, const Elf64_Ehdr *eh, const Elf64_Phdr *ph) {
    if (!elf || !eh || !ph) return 0;
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != 0x6474e553U || ph[i].p_filesz < 28) continue;
        const uint8_t *p = elf + ph[i].p_offset;
        const uint8_t *end = p + ph[i].p_filesz;
        while (p + 16 <= end) {
            uint32_t namesz = rd32_le(p);
            uint32_t descsz = rd32_le(p + 4);
            uint32_t type   = rd32_le(p + 8);
            const uint8_t *desc = p + ((12U + namesz + 7U) & ~7U);
            const uint8_t *next = desc + ((descsz + 7U) & ~7U);
            if (next > end || desc > end) break;
            if (type == 5U && namesz == 4U &&
                p[12] == 'G' && p[13] == 'N' && p[14] == 'U' && p[15] == '\0') {
                const uint8_t *q = desc;
                while (q + 12 <= desc + descsz) {
                    uint32_t pr_type   = rd32_le(q);
                    uint32_t pr_datasz = rd32_le(q + 4);
                    if (pr_type == 0xc0000000U && pr_datasz >= 4U && (rd32_le(q + 8) & 1U)) {
                        return 1;
                    }
                    q += 8U + ((pr_datasz + 7U) & ~7U);
                }
            }
            p = next;
        }
    }
    return 0;
}

/* Splits & unions overlapping page spans so shared .rodata/.data 16KB boundaries never clobber */
int symbiote_add_merged_interval(
    symbiote_page_iv_t *ivs,
    uint32_t *niv,
    uintptr_t lo,
    uintptr_t hi,
    uint8_t prot)
{
    if (!ivs || !niv) return -1;
    for (uint32_t i = 0; i < *niv && lo < hi; i++) {
        if (hi <= ivs[i].lo || lo >= ivs[i].hi) continue;
        if (lo < ivs[i].lo) {
            if (symbiote_add_merged_interval(ivs, niv, lo, ivs[i].lo, prot) < 0) return -1;
            lo = ivs[i].lo;
        }
        if (lo > ivs[i].lo) {
            if (*niv >= SYMBIOTE_MAX_INTERVALS) return -1;
            ivs[*niv].lo   = ivs[i].lo;
            ivs[*niv].hi   = lo;
            ivs[*niv].prot = ivs[i].prot;
            (*niv)++;
            ivs[i].lo = lo;
        }
        if (hi < ivs[i].hi) {
            if (*niv >= SYMBIOTE_MAX_INTERVALS) return -1;
            ivs[*niv].lo   = hi;
            ivs[*niv].hi   = ivs[i].hi;
            ivs[*niv].prot = ivs[i].prot;
            (*niv)++;
            ivs[i].hi = hi;
        }
        ivs[i].prot |= prot;
        lo = ivs[i].hi;
    }
    if (lo < hi) {
        if (*niv >= SYMBIOTE_MAX_INTERVALS) return -1;
        ivs[*niv].lo   = lo;
        ivs[*niv].hi   = hi;
        ivs[*niv].prot = prot;
        (*niv)++;
    }
    return 0;
}

int symbiote_check_wx_collision(const symbiote_page_iv_t *ivs, uint32_t niv) {
    for (uint32_t i = 0; i < niv; i++) {
        if ((ivs[i].prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            return 1;
        }
    }
    return 0;
}

uintptr_t symbiote_map_elf(
    const uint8_t *elf,
    uint64_t page_sz,
    int host_supports_bti,
    uintptr_t *out_load_base,
    Elf64_Addr *out_phdr,
    int *out_needs_4k_uml_fallback)
{
    if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 0;
    if (!elf || page_sz == 0ULL || (page_sz & (page_sz - 1ULL)) != 0ULL) return 0;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
        eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64) {
        return 0;
    }

    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    const uint64_t pmask = page_sz - 1ULL;
    const uint8_t bti_flag = (host_supports_bti && symbiote_elf_has_bti(elf, eh, ph)) ? PROT_BTI : 0;

    symbiote_page_iv_t ivs[SYMBIOTE_MAX_INTERVALS];
    uint32_t niv = 0;
    uintptr_t min_va = UINTPTR_MAX, max_va = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t lo = (uintptr_t)ph[i].p_vaddr & ~pmask;
        uintptr_t hi = ((uintptr_t)ph[i].p_vaddr + ph[i].p_memsz + pmask) & ~pmask;
        if (lo < min_va) min_va = lo;
        if (hi > max_va) max_va = hi;

        uint8_t pf = ((ph[i].p_flags & PF_R) ? PROT_READ  : 0) |
                     ((ph[i].p_flags & PF_W) ? PROT_WRITE : 0) |
                     ((ph[i].p_flags & PF_X) ? (PROT_EXEC | bti_flag) : 0);
        if (symbiote_add_merged_interval(ivs, &niv, lo, hi, pf) < 0) {
            return 0;
        }
    }

    if (min_va >= max_va || (max_va - min_va) >= ANDROID_VA39_HI) {
        return 0;
    }

    if (symbiote_check_wx_collision(ivs, niv)) {
        if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
        return 0; /* Clean W^X refusal -> transparent 4KB UML execution */
    }

    uint64_t span = max_va - min_va;
    int rflags = MAP_PRIVATE | MAP_ANONYMOUS | ((eh->e_type == ET_EXEC) ? MAP_FIXED : 0);
#if defined(__x86_64__) && defined(SYMBIOTE_NO_START)
    if (eh->e_type != ET_EXEC) rflags |= MAP_32BIT;
#endif
    long base_res;
    if (eh->e_type == ET_EXEC) {
        base_res = sym_sys6(SYS_mmap, (long)min_va, (long)span, PROT_NONE, rflags, -1L, 0L);
    } else {
        uint64_t alloc_span = span + page_sz;
        long raw_res = sym_sys6(SYS_mmap, 0L, (long)alloc_span, PROT_NONE, rflags, -1L, 0L);
        if (raw_res < 0) return 0;
        uintptr_t aligned = ((uintptr_t)raw_res + pmask) & ~pmask;
        uintptr_t prefix = aligned - (uintptr_t)raw_res;
        if (prefix > 0U) {
            sym_sys6(SYS_munmap, raw_res, (long)prefix, 0L, 0L, 0L, 0L);
        }
        uintptr_t suffix = ((uintptr_t)raw_res + alloc_span) - (aligned + span);
        if (suffix > 0U) {
            sym_sys6(SYS_munmap, (long)(aligned + span), (long)suffix, 0L, 0L, 0L, 0L);
        }
        base_res = (long)aligned;
    }
    if (base_res < 0 || (uint64_t)base_res + span >= ANDROID_VA39_HI) {
        if (base_res > 0) sym_sys6(SYS_munmap, base_res, (long)span, 0L, 0L, 0L, 0L);
        return 0;
    }

    uintptr_t bias = (eh->e_type == ET_EXEC) ? 0 : ((uintptr_t)base_res - min_va);

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t va = bias + ph[i].p_vaddr;
        uintptr_t lo = va & ~pmask;
        uintptr_t hi = (va + ph[i].p_memsz + pmask) & ~pmask;

        if (sym_sys6(SYS_mprotect, (long)lo, (long)(hi - lo), PROT_READ | PROT_WRITE, 0L, 0L, 0L) < 0) {
            sym_sys6(SYS_munmap, base_res, (long)span, 0L, 0L, 0L, 0L);
            return 0;
        }
        copy_bytes((uint8_t *)va, elf + ph[i].p_offset, ph[i].p_filesz);

        if (ph[i].p_offset <= eh->e_phoff &&
            eh->e_phoff < ph[i].p_offset + ph[i].p_filesz && out_phdr) {
            *out_phdr = (Elf64_Addr)(va + (eh->e_phoff - ph[i].p_offset));
        }
    }

    for (uint32_t i = 0; i < niv; i++) {
        uintptr_t lo = bias + ivs[i].lo;
        uintptr_t hi = bias + ivs[i].hi;
        if (ivs[i].prot & PROT_EXEC) sync_icache_arm64_ctr(lo, hi);
        if (sym_sys6(SYS_mprotect, (long)lo, (long)(hi - lo), (long)ivs[i].prot, 0L, 0L, 0L) < 0) {
            sym_sys6(SYS_munmap, base_res, (long)span, 0L, 0L, 0L, 0L);
            if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
            return 0;
        }
    }

    if (out_load_base) *out_load_base = min_va + bias;
    return bias + eh->e_entry;
}

#if defined(__aarch64__) && !defined(SYMBIOTE_NO_START)
static int str_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static long parse_dec(const char *s) {
    long v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10L + (*s - '0');
        s++;
    }
    return v;
}

static uint64_t detect_arm64_page_size(long *auxv) {
    for (long *a = auxv; a[0] != AT_NULL; a += 2) {
        if (a[0] == 6 /* AT_PAGESZ */ && a[1] > 0) return (uint64_t)a[1];
    }
    return 16384ULL;
}

static int detect_arm64_bti(long *auxv) {
    for (long *a = auxv; a[0] != AT_NULL; a += 2) {
        if (a[0] == 26 /* AT_HWCAP2 */) return ((uint64_t)a[1] & (1ULL << 17)) != 0;
    }
    return 0;
}

void symbiote_trampoline_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)&sp[1];
    char **envp = argv + argc + 1;
    char **ep = envp;
    while (*ep != 0) ep++;
    long *auxv = (long *)(ep + 1);

    (void)symbiote_unblock_art_signals();

    int elf_fd = -1;
    for (char **e = envp; *e != 0; e++) {
        if (str_starts_with(*e, "SUBSTRATE_SYMBIOTE_FD=")) {
            elf_fd = (int)parse_dec(*e + 22);
            break;
        }
    }
    if (elf_fd < 0 && argc >= 2) {
        elf_fd = (int)sym_sys6(SYS_openat, -100L /* AT_FDCWD */, (long)argv[1], 0L /* O_RDONLY */, 0L, 0L, 0L);
    }
    if (elf_fd < 0) {
        sym_sys6(SYS_exit_group, 127L, 0L, 0L, 0L, 0L, 0L);
    }

    long fsize = sym_sys6(SYS_lseek, (long)elf_fd, 0L, 2L /* SEEK_END */, 0L, 0L, 0L);
    if (fsize <= (long)sizeof(Elf64_Ehdr)) {
        sym_sys6(SYS_exit_group, 126L, 0L, 0L, 0L, 0L, 0L);
    }
    (void)sym_sys6(SYS_lseek, (long)elf_fd, 0L, 0L /* SEEK_SET */, 0L, 0L, 0L);

    uint64_t page_sz = detect_arm64_page_size(auxv);
    uint64_t map_len = ((uint64_t)fsize + page_sz - 1ULL) & ~(page_sz - 1ULL);
    long buf = sym_sys6(SYS_mmap, 0L, (long)map_len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L);
    if (buf < 0) {
        sym_sys6(SYS_exit_group, 125L, 0L, 0L, 0L, 0L, 0L);
    }

    long off = 0;
    while (off < fsize) {
        long nr = sym_sys6(SYS_read, (long)elf_fd, buf + off, fsize - off, 0L, 0L, 0L);
        if (nr <= 0) break;
        off += nr;
    }
    sym_sys6(SYS_close, (long)elf_fd, 0L, 0L, 0L, 0L, 0L);

    uintptr_t load_base = 0;
    Elf64_Addr mapped_phdr = 0;
    int needs_4k = 0;
    uintptr_t entry = symbiote_map_elf(
        (const uint8_t *)buf, page_sz, detect_arm64_bti(auxv),
        &load_base, &mapped_phdr, &needs_4k);
    sym_sys6(SYS_munmap, buf, (long)map_len, 0L, 0L, 0L, 0L);

    if (needs_4k) {
        sym_sys6(SYS_exit_group, SYMBIOTE_FALLBACK_EXIT, 0L, 0L, 0L, 0L, 0L);
    }
    if (entry == 0) {
        sym_sys6(SYS_exit_group, 124L, 0L, 0L, 0L, 0L, 0L);
    }

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)load_base;
    for (long *a = auxv; a[0] != AT_NULL; a += 2) {
        if (a[0] == AT_PHDR && mapped_phdr) a[1] = (long)mapped_phdr;
        else if (a[0] == AT_PHNUM) a[1] = (long)eh->e_phnum;
        else if (a[0] == AT_ENTRY) a[1] = (long)entry;
        else if (a[0] == AT_BASE)  a[1] = (long)load_base;
    }

    register uintptr_t x16_entry __asm__("x16") = entry;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, #0\n"
        "br %1\n"
        :
        : "r"(sp), "r"(x16_entry)
        : "x0", "memory");
    __builtin_unreachable();
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov x0, sp\n"
        "b symbiote_trampoline_c\n");
}
#endif
