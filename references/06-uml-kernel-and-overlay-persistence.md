# 06 — Multi-Core Linux 7.3.8 ARM64 UML & Two-Lowerdir Zero-Wear Storage

> **Navigation:** [Index](./README.md) | **Previous:** [05 — Boot Splash, Two-Tier Graphics & Lock-Free Audio](./05-boot-splash-graphics-and-audio.md) | **Next:** [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Multi-Core Linux `7.3.8` ARM64 UML Kernel (`patches/linux-7.3.8-um-arm64/`)

`build-kernel.sh` compiles Linux `7.3.8` (`ARCH=um SUBARCH=arm64`) into a position-independent shared executable **`libuml_kernel.so`** stored inside `lib/arm64-v8a/` so `BootOrchestrator` can `execve()` it straight from `nativeLibraryDir`. Four curated patch sets adapt mainline UML to heterogeneous, locked-bootloader Android `aarch64` hardware:

### Patch Series Specifications

| Patch File | Kernel Subsystem | Design & Hardware Rationale |
| :--- | :--- | :--- |
| `0001-arm64-um-core-smp.patch` | `SUBARCH=arm64` + `CONFIG_SMP=y` + `CONFIG_UML_SUBARCH_SUPPORTS_SMP=y` | Enables multi-core UML SMP: **2 vCPUs** (`2–3 GB` RAM profile) or **4 vCPUs** (`4+ GB` RAM profile). **vCPU 0** is shielded for `Phoc`, `PipeWire`, `android-bridge-fs`, and `substrate-initd`; vCPUs `1..N` run elastic user apps and `batch.slice` compiles. Exposes vCPU 0's host Linux TID alongside the `ANativeWindow` render thread and `AAudio` callback thread for **ADPF `APerformanceHintSession`** interactive frequency boosting. |
| `0002-3tier-seccomp-ptrace.patch` | Guest syscall interception engine (`< 10 ms` boot probe) | Automatically probes host kernel capabilities at startup and picks the fastest legal interception tier: **Tier 1 (`CONFIG_UML_SECCOMP=y`)** in-stub `seccomp` fast path (Android 10–17 / Linux `5.x+`, eliminating external ptrace context switches); **Tier 2 (`PTRACE_SYSEMU`)** single-stop emulation (Linux `5.3+` if nested `seccomp` is blocked by OEM policy); **Tier 3 (`PTRACE_SYSCALL` + `NT_ARM_SYSTEM_CALL(-1)`)** two-stop cancellation (legacy Android 9–11 vendor Linux `4.9–5.2` kernels). |
| `0003-armv9-pac-sve-signal.patch` | ARMv9 `PAC`, `SVE` & `AT_HWCAP` sanitization | Dynamically allocates UML `sigframe` buffers sized to the SoC's active Scalable Vector Extension (SVE) vector length, preserves Pointer Authentication (`PAC`) modifier keys across `seccomp`/`ptrace` transitions, and filters `AT_HWCAP`/`AT_HWCAP2` accurately so unmodified Debian `13.8` branch-protected (`ROP`/`COP`/`JOP`) ELFs execute natively on ARMv9 flagships. |
| `0004-page-report-odirect.patch` | `ubd` block driver + `mm/page_reporting.c` | Opens `base-debian.sqsh` and `/persist` LUKS2 container with **`O_DIRECT`** (falling back to post-I/O `POSIX_FADV_DONTNEED` on host FBE filesystems rejecting `O_DIRECT`) to prevent Android + UML double page caching. Translates guest `REQ_OP_DISCARD` (`fstrim`) into host `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`. Wires `CONFIG_PAGE_REPORTING=y` to punch freed guest buddy blocks (`>= 128 KB`) out of UML's backing `memfd` every **`2 s`**, continuously returning physical RAM to Android. |

### Three-Tier Syscall Engine Selection Flow

```mermaid
flowchart TD
    Start["UML Startup Syscall Probe (< 10 ms)"] --> T1{"Host allows nested CONFIG_UML_SECCOMP?"}
    T1 -->|"Yes (Android 10-17, Linux 5.x+)"| Tier1["Tier 1: In-Stub SECCOMP (Zero External Tracer Overhead)"]
    T1 -->|"No (OEM Seccomp Restriction)"| T2{"Host kernel >= 5.3 with PTRACE_SYSEMU?"}
    T2 -->|"Yes"| Tier2["Tier 2: PTRACE_SYSEMU (Single-Stop Emulation)"]
    T2 -->|"No (Vendor Linux 4.9 - 5.2)"| Tier3["Tier 3: PTRACE_SYSCALL + NT_ARM_SYSTEM_CALL(-1) (Two-Stop Legacy)"]
```

---

## Stage 1 & Stage 2 Zero-Wear Storage Lifecycle

Traditional chroot/disk-image setups suffer from `ext4`-on-`zram` double caching, leaked `initramfs` rootfs pages in `ramfs`, mutable pre-login environments, or `dpkg` corruption on sudden phone reboots. `SUBSTRATE-MD-1.0` solves all four issues with a deterministic two-stage boot and two-lowerdir persistence design:

### Stage 1: `initramfs` Verification, `zram0` Swap & RAM Reclaim (`guest/initramfs/init.c`)

1. **Mount Kernel Virtual Trees:** Mounts `/proc`, `/sys`, and `/dev` (`devtmpfs`) and emits `SUBSTRATE_STAGE=2`.
2. **Kernel `dm-verity` Verification:** Reads `substrate.verity_root=` and `substrate.verity_hash_off=` from `/proc/cmdline` and executes static `/sbin/veritysetup open /dev/ubda debian_ro /dev/ubda <root> --hash-offset=<off>`, then mounts `/dev/mapper/debian_ro` read-only at `/ro` (`squashfs`, `MS_RDONLY | MS_NOATIME`). If verification fails, `/init` logs `FATAL: dm-verity verification failed!` and halts permanently.
3. **Compressed Swap (`zram0`):** Configures `/dev/zram0` strictly as compressed **SWAP** (never an `ext4` filesystem):
   * `comp_algorithm`: `lz4` when guest RAM `<= 1600 MiB`, `zstd` above `1600 MiB`.
   * `disksize`: `75%` of `MemTotal`; `mem_limit`: `30%` of `MemTotal`.
   * Activates `swapon -p 100 /dev/zram0`, `vm.page-cluster = 0`, and `vm.swappiness = 180`.
4. **Swappable `tmpfs` & Pre-Greeter Overlay:** Mounts `/rw` as `tmpfs` (`size = clamp(MemTotal/4, 192M, 2048M)`, `nr_inodes=250k`) and creates `greeter_upper`/`greeter_work` plus `session_upper`/`session_work`. Mounts `/newroot` as `overlay` (`lowerdir=/ro,upperdir=/rw/greeter_upper,workdir=/rw/greeter_work,xino=on`), moves `/ro` and `/rw` under `/newroot/.substrate/{ro,rw}`, moves `/proc`, `/sys`, `/dev`, and mounts `cgroup2` (`nsdelegate,memory_recursiveprot`), `devpts`, `/run`, `/tmp`, and `/var/log`.
5. **100% `initramfs` RAM Reclamation:** `reclaim_initramfs_dir()` walks the original `ramfs`/`tmpfs` `/` root recursively and `unlinkat()`s every `initramfs` binary and directory before `MS_MOVE` + `chroot(".")` onto `/newroot`, reclaiming 100% of `initramfs` pages.
6. **Kernel Writeback Tuning & PID 2 Transition:** Sets `dirty_writeback_centisecs = 6000`, `laptop_mode = 5`, emits `SUBSTRATE_STAGE=3`, and `execv()`s `/sbin/substrate-initd`.

### Reference Implementation: `guest/initramfs/init.c`

```c
/* guest/initramfs/init.c — Static C11 PID 1: dm-verity, zram0 swap, xino tmpfs & ramfs reclaim */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6U
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994U
#endif

static void sysfs_put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) { (void)write(fd, v, strlen(v)); close(fd); }
}

static int run_sync(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) { execv(argv[0], argv); _exit(127); }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static unsigned long read_memtotal_mb(void) {
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return 768UL;
    char key[64];
    unsigned long kb = 786432UL;
    while (fscanf(f, "%63s %lu kB\n", key, &kb) == 2) {
        if (strcmp(key, "MemTotal:") == 0) break;
    }
    fclose(f);
    return (kb / 1024UL > 256UL) ? (kb / 1024UL) : 768UL;
}

static void parse_cmdline_param(const char *cmd, const char *key, char *out, size_t cap) {
    const char *p = strstr(cmd, key);
    if (!p) return;
    p += strlen(key);
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\n' && i + 1 < cap) { out[i] = p[i]; i++; }
    out[i] = '\0';
}

static void reclaim_initramfs_dir(int dir_fd, dev_t root_dev) {
    DIR *d = fdopendir(dir_fd);
    if (!d) { close(dir_fd); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (st.st_dev != root_dev) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dir_fd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (sub >= 0) reclaim_initramfs_dir(sub, root_dev);
            unlinkat(dir_fd, de->d_name, AT_REMOVEDIR);
        } else {
            unlinkat(dir_fd, de->d_name, 0);
        }
    }
    closedir(d);
}

int main(void) {
    mkdir("/proc", 0555); mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/sys",  0555); mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/dev",  0755); mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=2\n");

    char cmdline[1024] = {0}, verity_root[128] = {0}, verity_off[32] = {0};
    int cfd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) { (void)read(cfd, cmdline, sizeof(cmdline) - 1); close(cfd); }
    parse_cmdline_param(cmdline, "substrate.verity_root=", verity_root, sizeof(verity_root));
    parse_cmdline_param(cmdline, "substrate.verity_hash_off=", verity_off, sizeof(verity_off));

    /* 1. Enforce kernel dm-verity on base-debian.sqsh */
    char off_arg[48];
    snprintf(off_arg, sizeof(off_arg), "--hash-offset=%s", verity_off);
    if (verity_root[0] == '\0' || verity_off[0] == '\0' ||
        run_sync((char *[]){ "/sbin/veritysetup", "open", "/dev/ubda",
                             "debian_ro", "/dev/ubda", verity_root, off_arg, NULL }) != 0) {
        sysfs_put("/dev/console", "FATAL: dm-verity verification failed!\n");
        for (;;) pause();
    }

    mkdir("/ro", 0555);
    if (mount("/dev/mapper/debian_ro", "/ro", "squashfs", MS_RDONLY | MS_NOATIME, NULL) != 0)
        for (;;) pause();

    /* 2. Configure /dev/zram0 as mem_limit-bounded compressed SWAP */
    unsigned long mem_mb       = read_memtotal_mb();
    unsigned long zram_disk_mb = (mem_mb * 75UL) / 100UL;
    unsigned long zram_cap_mb  = (mem_mb * 30UL) / 100UL;
    unsigned long ovl_mb       = (mem_mb / 4UL < 192UL) ? 192UL :
                                 ((mem_mb / 4UL > 2048UL) ? 2048UL : (mem_mb / 4UL));
    unsigned long tmp_mb       = (mem_mb / 6UL < 96UL) ? 96UL :
                                 ((mem_mb / 6UL > 512UL) ? 512UL : (mem_mb / 6UL));
    unsigned long run_mb       = (mem_mb <= 1024UL) ? 32UL : 64UL;

    char buf[64];
    sysfs_put("/sys/block/zram0/comp_algorithm", (mem_mb <= 1600UL) ? "lz4" : "zstd");
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_disk_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/disksize", buf);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_cap_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/mem_limit", buf);

    run_sync((char *[]){ "/bin/mkswap", "-q", "/dev/zram0", NULL });
    run_sync((char *[]){ "/bin/swapon", "-p", "100", "/dev/zram0", NULL });
    sysfs_put("/proc/sys/vm/page-cluster", "0");
    sysfs_put("/proc/sys/vm/swappiness", "180");

    /* 3. Mount swappable tmpfs backing pre-auth & post-auth OverlayFS upperdirs */
    char opts[128];
    snprintf(opts, sizeof(opts), "mode=0755,size=%luM,nr_inodes=250k", ovl_mb);
    mkdir("/rw", 0755);
    mount("tmpfs", "/rw", "tmpfs", MS_NOATIME, opts);
    mkdir("/rw/greeter_upper", 0755); mkdir("/rw/greeter_work", 0755);
    mkdir("/rw/session_upper", 0755); mkdir("/rw/session_work", 0755);

    mkdir("/newroot", 0755);
    if (mount("overlay", "/newroot", "overlay", MS_NOATIME,
              "lowerdir=/ro,upperdir=/rw/greeter_upper,workdir=/rw/greeter_work,xino=on") != 0)
        for (;;) pause();

    mkdir("/newroot/.substrate", 0700);
    mkdir("/newroot/.substrate/ro", 0555);
    mkdir("/newroot/.substrate/rw", 0700);
    mount("/ro", "/newroot/.substrate/ro", NULL, MS_MOVE, NULL);
    mount("/rw", "/newroot/.substrate/rw", NULL, MS_MOVE, NULL);

    /* 4. Move virtual kernel trees & cgroup v2 hierarchy into /newroot */
    mkdir("/newroot/proc", 0555); mount("/proc", "/newroot/proc", NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys",  0555); mount("/sys",  "/newroot/sys",  NULL, MS_MOVE, NULL);
    mkdir("/newroot/dev",  0755); mount("/dev",  "/newroot/dev",  NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys/fs/cgroup", 0555);
    mount("cgroup2", "/newroot/sys/fs/cgroup", "cgroup2",
          MS_NOSUID | MS_NODEV | MS_NOEXEC, "nsdelegate,memory_recursiveprot");
    mkdir("/newroot/dev/pts", 0755);
    mount("devpts", "/newroot/dev/pts", "devpts", 0, "gid=5,mode=620,ptmxmode=666");

    snprintf(opts, sizeof(opts), "mode=0755,size=%luM", run_mb);
    mkdir("/newroot/run", 0755); mount("tmpfs", "/newroot/run", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    snprintf(opts, sizeof(opts), "mode=1777,size=%luM", tmp_mb);
    mkdir("/newroot/tmp", 01777); mount("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    mkdir("/newroot/var/log", 0755);
    mount("tmpfs", "/newroot/var/log", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16M");
    mkdir("/newroot/android", 0755);
    mkdir("/newroot/persist", 0700);

    /* 5. Reclaim 100% of uncompressed initramfs rootfs pages prior to MS_MOVE */
    struct stat st_root;
    struct statfs sfs_root;
    if (stat("/", &st_root) == 0 && statfs("/", &sfs_root) == 0 &&
        ((unsigned)sfs_root.f_type == RAMFS_MAGIC || (unsigned)sfs_root.f_type == TMPFS_MAGIC)) {
        int rfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (rfd >= 0) reclaim_initramfs_dir(rfd, st_root.st_dev);
    }

    chdir("/newroot");
    mount(".", "/", NULL, MS_MOVE, NULL);
    chroot(".");
    chdir("/");

    sysfs_put("/proc/sys/vm/dirty_writeback_centisecs", "6000");
    sysfs_put("/proc/sys/vm/laptop_mode", "5");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=3\n");

    char *const next[] = { "/sbin/substrate-initd", NULL };
    execv(next[0], next);
    return 1;
}
```

### Stage 2: Post-Greeter LUKS2 Unlock, Two-Lowerdir OverlayFS & Atomic `sysdelta`

During login, `debian-greeter` runs atop the ephemeral `greeter_upper` overlay—`/persist` stays completely locked and untouched prior to user authentication. Once the user authenticates:

1. **LUKS2 Open (`/dev/ubdb` -> `/persist`):**
   * Unseals the 64-byte key via `/android/security/luks_seal` (`memfd`) and opens `/dev/ubdb` using:
     `cryptsetup open --allow-discards --persistent --perf-no_read_workqueue --perf-no_write_workqueue`
   * Auto-repairs any unclean shutdown metadata via `fsck.f2fs -a` and mounts **`F2FS`** with `noatime,lazytime,nodiscard` onto `/persist`.
   * Re-enables host physical USB data signaling (`setLockedUsbProtection(false)`).
2. **Two-Lowerdir Session Pivot:**
   `debian-greeter` signals `substrate-initd` to assemble the authenticated root namespace:

   $$
   \text{OverlayFS}\left(\texttt{lowerdir=/persist/sysdelta.current:/ro},\ \texttt{upperdir=/rw/session\_upper},\ \texttt{workdir=/rw/session\_work},\ \texttt{xino=on}\right)
   $$

   followed by bind-mounting `/persist/home` -> `/home` and `/persist/apt-cache` -> `/var/cache/apt`.

```mermaid
stateDiagram-v2
    [*] --> Idle: Trigger (15m / DPkg Post-Invoke / Stage 1 / <10% Batt / Shutdown)
    Idle --> CheckLock: Acquire flock(LOCK_SH | LOCK_NB) on /var/lib/dpkg/lock*
    CheckLock --> Idle: Locked (dpkg active -> defer)
    CheckLock --> Staging: Locks free (Copy /rw/session_upper /usr, /etc, /var -> sysdelta.staging)
    Staging --> Staging: Pace batch.slice io.max=16 MB/s (Pause if IO PSI avg10 > 10.0)
    Staging --> Seal: Compute & seal BLAKE3-256 manifest
    Seal --> AtomicSwap: Atomically swap /persist/sysdelta.current A/B symlink
    AtomicSwap --> Trim: Execute batched fstrim /persist -> ubd fallocate PUNCH_HOLE
    Trim --> Idle: Clean state persisted (Crash-safe)
```

### Atomic `sysdelta` Checkpoint Rules

* **Triggers:** Periodic timer (`15 min` default, configurable via `/android/settings/storage/sync_policy.json`), automatic `DPkg::Post-Invoke` (`/usr/bin/app-kill --notify-apt-sync`), PSI Stage 1 memory trim, battery `< 10%`, or clean shutdown.
* **`dpkg` Consistency Guarantee:** Before copying `/usr`, `/etc`, and `/var` out of `/rw/session_upper`, `substrate-initd`'s sync worker acquires **non-blocking shared locks (`flock(LOCK_SH | LOCK_NB)`)** on both `/var/lib/dpkg/lock-frontend` and `/var/lib/dpkg/lock`. If `apt`/`dpkg` is mid-transaction, checkpointing defers cleanly—so a hard host crash mid-`apt` automatically falls back to the previous intact `BLAKE3` `sysdelta` A/B slot with **zero `dpkg --audit` errors**.
* **Flash-Wear & IO-Stall Pacing:** Staging executes inside `batch.slice` under `io.max = 16 MB/s`, automatically yielding whenever `/proc/pressure/io` reports `some avg10 > 10.0`, and concludes with batched `fstrim /persist` (`nodiscard` during runtime prevents continuous tiny F2FS discard wear).

---

> **Navigation:** [Index](./README.md) | **Previous:** [05 — Boot Splash, Two-Tier Graphics & Lock-Free Audio](./05-boot-splash-graphics-and-audio.md) | **Next:** [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
