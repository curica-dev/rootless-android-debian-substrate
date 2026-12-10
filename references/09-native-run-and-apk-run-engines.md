# 09 — `native-run` & `apk-run` Execution Engines & Bidirectional `STDIO`

> **Navigation:** [Index](./README.md) | **Previous:** [08 — The `/android` `io_uring` FUSE3 Filesystem](./08-android-fuse3-synthetic-filesystem.md) | **Next:** [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](./10-networking-dns-and-settings-sync.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Execution Domain Separation (`native-run` vs. `apk-run`)

`SUBSTRATE-MD-1.0` gives Linux users and shell pipelines an unambiguous separation between two distinct execution engines:

1. **`native-run` (`/android/native/`):** Executes standard `aarch64` Linux `ELF64` binaries (`clang`, `zstd`, Go/Rust static tools, `./a.out`) directly on the host Android SoC **outside UML syscall emulation**, inheriting genuine kernel `fd 0/1/2` pipes and PTYs.
2. **`apk-run` (`/android/apk/`):** Launches Android `.apk` applications inside isolated Android UIDs hosted on resizable GTK4 `[APK]` `VirtualDisplay` windows (or `LockTask` fallback) inside `Phoc`, bridged with 3-mode `stdin` and demuxed `stdout`/`stderr`.

```mermaid
flowchart TD
    Cmd["User / Script Invocation"] --> Choice{"Artifact Type?"}
    Choice -->|"Linux aarch64 ELF64"| NR["native-run -> /android/native/exec"]
    NR --> Policy{"Policy / Compatibility Check"}
    Policy -->|"policy != off AND W^X valid for host page size"| HostRun["Bare-Metal Host Execution (Uid2000Server or 20-slot APK Semaphore)"]
    Policy -->|"4 KB W^X collision on 16 KB host OR policy == off"| UMLFallback["Transparent 4 KB UML Guest Execution"]

    Choice -->|"Android .apk Package"| AR["apk-run -> /android/apk/packages/<pkg>/start"]
    AR --> DispCheck{"VirtualDisplay permitted & !FLAG_SECURE?"}
    DispCheck -->|"Yes"| Win["GTK4 [APK] Resizable VirtualDisplay Window (android-window-host)"]
    DispCheck -->|"No (FLAG_SECURE / API 28-29 No-ADB / Missing ADD_TRUSTED_DISPLAY)"| LT["Automatic LockTask Fullscreen Handoff"]
```

### Side-by-Side Architecture Comparison

| Property | `native-run` (`/android/native/`) | `apk-run` (`/android/apk/`) |
| :--- | :--- | :--- |
| **Target Artifact** | Linux `aarch64` `ELF64` binary (`./a.out`, `/usr/bin/clang`, static Go/Rust) | Android `.apk` package ID (`org.videolan.vlc`, `org.koreader.launcher`) |
| **Host Execution Domain** | Supervised by `Uid2000Server` (`u:r:shell:s0`, escaping Zygote `seccomp` and app UID `memory.max`/Phantom limits) when paired; APK `native_runner_hostd` (`20`-slot semaphore) when standalone | `ActivityManager` / `Zygote64` fork into isolated Android app UID + `VirtualDisplay` (`LockTask` automatic fallback on `FLAG_SECURE`, API 28–29 without ADB, or Android 15 builds lacking `ADD_TRUSTED_DISPLAY`) |
| **`STDIN` (`fd 0`)** | True inherited kernel pipe/socket/PTY descriptor (`ParcelFileDescriptor` / `SCM_RIGHTS` + `dup2` + `SIGWINCH`) | 3-mode bridge (`--stdin=pipe` zero-write RAM `ContentProvider` URI; `--stdin=input` UI text stream; `--stdin=raw` socketpair) |
| **`STDOUT` & `STDERR` (`fd 1, 2`)** | True inherited kernel file descriptors (`100%` binary-safe) | Per-PID `logd` demux inside `Uid2000Server` (avoiding Android 13–17's `60 s` `LogcatManagerService` modal; `ApplicationExitInfo` + `ContentProvider` stream when No-ADB) |
| **Force-Kill Integration** | Reaped in `< 1 ms` via `/android/native/jobs/<pid>/kill` or `app-kill` | Closed & frozen immediately via `/android/apk/packages/<pkg>/stop` |

---

## `native-run` Bare-Metal Engine & `libsymbiote_loader.c`

### Promotion Policies, Big.LITTLE Pinning & `BLAKE3` Cache

* **Execution Policies (`/android/native/policy`):**
  * `"auto"`: Promotes eligible `aarch64` `ELF64` binaries transparently.
  * `"tagged"`: Executes bare-metal only if explicitly stamped with extended attribute `user.exec_mode="baremetal"` via `/android/native/promote` (`demote` clears it back to pure UML).
  * `"manual"`: Bare-metal only when invoked via `/usr/bin/native-run` (`guest/cli/native_run.c`).
  * `"off"`: Forces pure UML execution everywhere.
* **Core Topology Pinning:** `/android/native/topology.json` publishes cluster bitmasks (e.g., `0x0f` efficiency, `0xf0` performance). Passing `--cores=big` (or writing `/android/native/jobs/<pid>/cores`) binds host execution threads via `sched_setaffinity()` to big cores.
* **Demand-Paged `BLAKE3` Host `.text` Cache:** When `UID 2000` is active, immutable SquashFS binaries and shared objects (`clang`, `libLLVM.so`, `ffmpeg`, `libc.so.6`) are materialized once by `BLAKE3-256` digest under **`/data/local/tmp/substrate-native-cache/` (`0555`)** so parallel `make -j8` workers share clean kernel demand-paged `.text` pages instead of duplicating anonymous RAM.
* **No-ADB Concurrency Guard:** When running standalone inside the APK (`native_runner_hostd.c`), `max_native_no_adb = 20` enforces a semaphore cap so guest UML + bare-metal workers never exceed Android's 32-process `PhantomProcessList` limit.

### Interval `W^X`, 39-Bit VA, `CTR_EL0` & `PROT_BTI` Mapper

Ephemeral or modified binaries not served from the `0555` `BLAKE3` cache are mapped from `ASharedMemory` inside `host-c/libsymbiote_loader.c`:
* **Zero BSS Cap & 39-Bit Clamp:** Maps directly from a sorted 64-entry stack interval table (fixing fixed-size `256 MiB` loader limits so `libllvm19` `> 256 MiB` loads smoothly) clamped strictly beneath Android's 39-bit virtual address ceiling (`ANDROID_VA39_HI = 0x0000007800000000ULL`).
* **16 KB Boundary Union & Clean 4 KB UML Fallback:** `add_merged_interval()` splits and unions overlapping page spans when `PT_LOAD` segments share a `16 KB` host page—legally merging `.rodata` + `.data` boundaries (`PF_R | PF_W`), while immediately detecting true `PROT_WRITE | PROT_EXEC` collisions and returning `0` with `*out_needs_4k_uml_fallback = 1` so legacy 4 KB-aligned ELFs run safely inside UML's 4 KB kernel rather than crashing with `SIGSEGV`.
* **Hardware Cache & ARMv9 BTI Compliance:** Flushes D-cache and invalidates I-cache dynamically using `CTR_EL0` (`dc cvau` + `ic ivau` + `dsb ish` + `isb`), parses `PT_GNU_PROPERTY` (`0x6474e553`, GNU property `0xc0000000` bit `0`) to apply **`PROT_BTI` (`0x10`)** on `PF_X` pages, and clears ART's inherited blocked signal mask (`SIGUSR1`, `SIGQUIT`) via `sigprocmask` before jumping to `e_entry`.

### Reference Implementation: `host-c/libsymbiote_loader.c`

```c
/* host-c/libsymbiote_loader.c — -nostdlib 39-bit VA, merged-interval W^X, CTR_EL0 & PROT_BTI loader */
#include <elf.h>
#include <stdint.h>

#define PROT_NONE       0x0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define PROT_EXEC       0x4
#define PROT_BTI        0x10
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20
#define SYS_munmap      215
#define SYS_mmap        222
#define SYS_mprotect    226
#define SYS_exit_group  94
#define MAX_INTERVALS   64
#define ANDROID_VA39_HI 0x0000007800000000ULL

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
    uint8_t   prot;
} page_iv_t;

static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void copy_bytes(uint8_t *d, const uint8_t *s, uint64_t n) {
    while (n--) *d++ = *s++;
}

static void sync_icache_arm64_ctr(uintptr_t lo, uintptr_t hi) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xFULL);
    uint64_t iline = 4ULL << (ctr & 0xFULL);
    if (((ctr >> 28) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(dline - 1ULL); p < hi; p += dline)
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        __asm__ volatile("dsb ish" ::: "memory");
    }
    if (((ctr >> 29) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(iline - 1ULL); p < hi; p += iline)
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
        __asm__ volatile("dsb ish" ::: "memory");
    }
    __asm__ volatile("isb" ::: "memory");
}

static int elf_has_bti(const uint8_t *elf, const Elf64_Ehdr *eh, const Elf64_Phdr *ph) {
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != 0x6474e553U || ph[i].p_filesz < 28) continue;
        const uint8_t *p = elf + ph[i].p_offset, *end = p + ph[i].p_filesz;
        while (p + 16 <= end) {
            uint32_t namesz = rd32_le(p), descsz = rd32_le(p + 4), type = rd32_le(p + 8);
            const uint8_t *desc = p + 12 + ((namesz + 7U) & ~7U);
            const uint8_t *next = desc + ((descsz + 7U) & ~7U);
            if (next > end) break;
            if (type == 5U && namesz == 4U &&
                p[12] == 'G' && p[13] == 'N' && p[14] == 'U' && p[15] == '\0') {
                const uint8_t *q = desc;
                while (q + 12 <= desc + descsz) {
                    uint32_t pr_type = rd32_le(q), pr_datasz = rd32_le(q + 4);
                    if (pr_type == 0xc0000000U && pr_datasz >= 4U && (rd32_le(q + 8) & 1U))
                        return 1;
                    q += 8 + ((pr_datasz + 7U) & ~7U);
                }
            }
            p = next;
        }
    }
    return 0;
}

/* Splits & unions overlapping page spans so shared .rodata/.data 16KB boundaries never clobber */
static int add_merged_interval(page_iv_t *ivs, uint32_t *niv, uintptr_t lo, uintptr_t hi, uint8_t prot) {
    for (uint32_t i = 0; i < *niv && lo < hi; i++) {
        if (hi <= ivs[i].lo || lo >= ivs[i].hi) continue;
        if (lo < ivs[i].lo) {
            if (add_merged_interval(ivs, niv, lo, ivs[i].lo, prot) < 0) return -1;
            lo = ivs[i].lo;
        }
        if (lo > ivs[i].lo) {
            if (*niv >= MAX_INTERVALS) return -1;
            ivs[(*niv)++] = (page_iv_t){ .lo = ivs[i].lo, .hi = lo, .prot = ivs[i].prot };
            ivs[i].lo = lo;
        }
        if (hi < ivs[i].hi) {
            if (*niv >= MAX_INTERVALS) return -1;
            ivs[(*niv)++] = (page_iv_t){ .lo = hi, .hi = ivs[i].hi, .prot = ivs[i].prot };
            ivs[i].hi = hi;
        }
        ivs[i].prot |= prot;
        lo = ivs[i].hi;
    }
    if (lo < hi) {
        if (*niv >= MAX_INTERVALS) return -1;
        ivs[(*niv)++] = (page_iv_t){ .lo = lo, .hi = hi, .prot = prot };
    }
    return 0;
}

uintptr_t symbiote_map_elf(const uint8_t *elf, uint64_t page_sz, int host_supports_bti,
                           uintptr_t *out_load_base, Elf64_Addr *out_phdr,
                           int *out_needs_4k_uml_fallback)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    const uint64_t pmask = page_sz - 1ULL;
    const uint8_t bti_flag = (host_supports_bti && elf_has_bti(elf, eh, ph)) ? PROT_BTI : 0;

    page_iv_t ivs[MAX_INTERVALS];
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
        if (add_merged_interval(ivs, &niv, lo, hi, pf) < 0)
            sys6(SYS_exit_group, 124, 0, 0, 0, 0, 0);
    }
    if (min_va >= max_va || (max_va - min_va) >= ANDROID_VA39_HI)
        sys6(SYS_exit_group, 125, 0, 0, 0, 0, 0);

    for (uint32_t i = 0; i < niv; i++) {
        if ((ivs[i].prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
            return 0; /* Clean W^X refusal -> transparent 4KB UML execution */
        }
    }

    uint64_t span = max_va - min_va;
    int rflags = MAP_PRIVATE | MAP_ANONYMOUS | ((eh->e_type == ET_EXEC) ? MAP_FIXED : 0);
    long base_res = sys6(SYS_mmap, (eh->e_type == ET_EXEC) ? (long)min_va : 0,
                         (long)span, PROT_NONE, rflags, -1, 0);
    if (base_res < 0 || (uint64_t)base_res + span >= ANDROID_VA39_HI)
        sys6(SYS_exit_group, 127, 0, 0, 0, 0, 0);

    uintptr_t bias = (eh->e_type == ET_EXEC) ? 0 : ((uintptr_t)base_res - min_va);

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t va = bias + ph[i].p_vaddr;
        uintptr_t lo = va & ~pmask;
        uintptr_t hi = (va + ph[i].p_memsz + pmask) & ~pmask;

        if (sys6(SYS_mprotect, (long)lo, (long)(hi - lo), PROT_READ | PROT_WRITE, 0, 0, 0) < 0)
            sys6(SYS_exit_group, 126, 0, 0, 0, 0, 0);
        copy_bytes((uint8_t *)va, elf + ph[i].p_offset, ph[i].p_filesz);

        if (ph[i].p_offset <= eh->e_phoff &&
            eh->e_phoff < ph[i].p_offset + ph[i].p_filesz && out_phdr)
            *out_phdr = (Elf64_Addr)(va + (eh->e_phoff - ph[i].p_offset));
    }

    for (uint32_t i = 0; i < niv; i++) {
        uintptr_t lo = bias + ivs[i].lo;
        uintptr_t hi = bias + ivs[i].hi;
        if (ivs[i].prot & PROT_EXEC) sync_icache_arm64_ctr(lo, hi);
        if (sys6(SYS_mprotect, (long)lo, (long)(hi - lo), ivs[i].prot, 0, 0, 0) < 0) {
            sys6(SYS_munmap, (long)base_res, (long)span, 0, 0, 0);
            if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
            return 0;
        }
    }

    if (out_load_base) *out_load_base = min_va + bias;
    return bias + eh->e_entry;
}
```

### TLS-Safe VFS & Syscall Translation (`libguest_vfs.c` + `seccomp_unotify`)

Because bare-metal Debian binaries execute on the host Android kernel, they reference Debian paths (`/usr/...`, `/etc/...`) and invoke newer `glibc 2.41` system calls blocked by Android's app `seccomp-bpf` filter:

1. **Dynamic Binaries (`guest/runner/libguest_vfs.c`):** Loaded via `LD_PRELOAD=/usr/lib/substrate/libguest_vfs.so`, intercepting pathname syscalls cleanly with TLS-safe state before syscall entry.
2. **Static Binaries (Go, Rust, Static C):** Supervised out-of-process by `native_runner_hostd.c` using **`SECCOMP_RET_USER_NOTIF`** + **`SECCOMP_IOCTL_NOTIF_ADDFD`**, which injects translated file descriptors without ever delivering `SIGSYS` to Go's signal-sensitive runtime. On Linux `4.9–5.4` or Zygote-trapped calls, it falls back cleanly to a `64 KB` `sigaltstack` **`SECCOMP_RET_TRAP`** handler.

| Syscall / Path Pattern | Translation / Action | Rationale |
| :--- | :--- | :--- |
| `/etc/*`, `/usr/*`, `/var/*`, `/tmp/*`, `/home/*` | Rewritten to guest sysroot / `/persist` mapped tree | Preserves Debian filesystem view on bare-metal host execution. |
| `rseq` | Returns `-ENOSYS` | Prevents `SIGSYS` on `glibc 2.41` startup under Android Zygote `seccomp`. |
| `faccessat2` | Translated to `faccessat` | Android `seccomp` blocks `faccessat2` on pre-Linux `5.8` / app filters. |
| `openat2` | Translated to `openat` | Prevents `SIGSYS` in modern `coreutils` / Rust stdlib. |
| `futex_waitv`, `close_range`, `io_uring_setup` | Returns `-ENOSYS` | Forces clean userland fallback (`close` loop, `epoll`) without `SIGSYS`. |
| Capability probes (`setresuid`) | Strictly avoids `setresuid(-1, 0, 0)` | Prevents false root-tampering alarms on OEM ColorOS / OxygenOS kernels. |

---

## `apk-run` Windowed Hosting & Bridged STDIO (`ApkStdioMux.java`)

`guest/cli/apk_run.c` talks to `/android/apk/packages/<pkg>/*` and `guest/desktop/android_window_host.c` to embed Android apps cleanly into `Phoc`:

1. **Display Modes:**
   * **Windowed (`VirtualDisplay`):** Allocates a host `VirtualDisplay` at `WxH@DPI` streamed into a resizable `[APK]` GTK4 window (`android-window-host`), forwarding resize gestures live to `/android/apk/packages/<pkg>/resize`.
   * **Automatic `LockTask` Fallback:** Automatically transitions to temporary fullscreen `LockTask` handoff if the package sets `FLAG_SECURE`, runs on API `28–29` without ADB, or executes on Android 15 builds lacking `ADD_TRUSTED_DISPLAY`.
2. **3-Mode `STDIN` (`--stdin=`):**
   * `--stdin=pipe` (with optional `--mime=<type>`): Reads Debian `stdin` into a zero-write RAM `ContentProvider` URI and passes it as an Android `Intent` stream/clip (ideal for feeding PDFs or media straight into Android readers like KOReader or VLC).
   * `--stdin=input`: Forwards text lines as synthetic `InputConnection` / key events.
   * `--stdin=raw`: Exposes a local socketpair bridged into compatible Android CLI/Termux-style apps.
3. **`STDOUT` / `STDERR` Multiplexing (`ApkStdioMux.java`):**
   * When `UID 2000` is active, `Uid2000Server` runs per-PID `logd` demux directly to stream `I/System.out` (`stdout`) and `W/System.err`, `AndroidRuntime` crashes, and tombstones (`stderr`) continuously over `FUSE_POLL`—completely avoiding Android 13–17's `60 s` `LogcatManagerService` user consent modal.
   * When No-ADB, falls back to `ApplicationExitInfo` crash tombstones and `ContentProvider` streaming.

---

## Everyday CLI Examples

```bash
# 1. Bare-metal aarch64 native execution pinned to performance cores with full binary pipe
tar -cf - ./dataset | native-run --cores=big /usr/bin/zstd -19 -T0 > /tmp/dataset.tar.zst

# 2. Launch an Android APK inside a resizable GTK4 [APK] window while streaming a PDF from Debian RAM
cat report.pdf | apk-run --stdin=pipe --mime=application/pdf org.koreader.launcher 2>/tmp/koreader.err

# 3. Instantly terminate a stubborn or memory-hungry desktop application tree (<1 ms kernel cgroup.kill)
app-kill focused
```

---

> **Navigation:** [Index](./README.md) | **Previous:** [08 — The `/android` `io_uring` FUSE3 Filesystem](./08-android-fuse3-synthetic-filesystem.md) | **Next:** [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](./10-networking-dns-and-settings-sync.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
