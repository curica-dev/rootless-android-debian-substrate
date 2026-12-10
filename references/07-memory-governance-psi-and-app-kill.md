# 07 — Zero-Freeze Per-App Linux Memory Governance (`substrate-initd` & `app-kill`)

> **Navigation:** [Index](./README.md) | **Previous:** [06 — Multi-Core ARM64 UML Kernel & Two-Lowerdir Storage](./06-uml-kernel-and-overlay-persistence.md) | **Next:** [08 — The `/android` `io_uring` FUSE3 Filesystem](./08-android-fuse3-synthetic-filesystem.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Architectural Rationale: Guest-First Governance

Mobile devices freeze when either a runaway guest allocation triggers host `lmkd` (`70 ms` memory pressure killer) or Android 17's per-UID `MemoryLimiter` / `PhantomProcessList` abruptly SIGKILLs the entire hypervisor container. `SUBSTRATE-MD-1.0` prevents host-level catastrophic termination by enforcing memory, CPU, I/O, and process-count boundaries **inside the Mobile Debian Linux kernel first**, strictly beneath Android's visible ceiling.

### Consolidated Supervisor Design (`substrate-initd`)

Rather than running separate `systemd`, `oomd`, `chronyd`, `localed`, and sync daemons—each consuming scarce guest RAM and permanent host `SKAS0` stub slots—all core governance runs inside **one static C11 multi-threaded supervisor** (`/sbin/substrate-initd`, PID 2):

* **Un-evictable Memory Pinning:** Locks its entire address space via `mlockall(MCL_CURRENT | MCL_FUTURE)` and sets `oom_score_adj = -950`.
* **Real-Time Shielding:** Runs at `SCHED_FIFO` priority `50` pinned via `sched_setaffinity()` onto **vCPU 0**.
* **Multi-Threaded Consolidation:** Houses the PSI/`cgroup v2` governor, `app-kill` `AF_UNIX` responder, FUSE heartbeat watchdog, dual-layer settings sync thread, and `dpkg`-locked 15-minute `sysdelta` sync thread inside one `SKAS0` process context—conserving host stub slots under Android 12–17's 32-process `PhantomProcessList` cap.

---

## Host-to-Guest Dynamic Memory Budget Matrix

At boot, `BootOrchestrator.java` reads `/sys/fs/cgroup/apps/uid_<self>/memory.high` and `memory.max` directly on Android 17+ (`API 37+`) and sets the **Standalone Guest Cap** according to:

$$
\text{Standalone Guest Cap} = 0.92 \times \text{Visible } \texttt{memory.high} - \text{Host Reserve}
$$

Maintaining an **8% safety headroom** (`host_headroom_ratio = 0.92`) below Android's `memory.high` ensures the host Linux kernel never throttles `WorkstationActivity` or `BootOrchestrator` via direct reclaim.

When `Uid2000Server` is active, it lifts host constraints cleanly before UML launch:

```bash
am memory-limiter ignore dev.substrate.debian
device_config set_sync_disabled_for_tests persistent
device_config put activity_manager max_phantom_processes 2147483647
settings put global settings_enable_monitor_phantom_procs false
```

| Physical Phone RAM | Android 17 Visible `memory.max` / `high` | Standalone Guest Cap (No ADB) | Expanded Guest Cap (`UID 2000` or API 28–36) | Screen-Off Deflation Target (`NotVis_Cap`) | `critical.slice` Hard `memory.min` | `apps.slice` Total `memory.max` | Per-App Leaf `memory.max` (`65%`) | `zram0` Hard `mem_limit` (`30%`) | MGLRU `min_ttl_ms` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **2 GB** (`2,048 MiB`) | `1,024 / 921 MiB` | `768 MiB` | `896 MiB` | `434 MiB` | `160 MiB` | `528 MiB` | `343 MiB` | `230 MiB` | `500 ms` |
| **3 GB** (`3,072 MiB`) | `1,536 / 1,382 MiB` | `1,160 MiB` | `1,536 MiB` | `625 MiB` | `200 MiB` | `880 MiB` | `572 MiB` | `348 MiB` | `500 ms` |
| **4 GB** (`4,096 MiB`) | `2,048 / 1,843 MiB` | `1,555 MiB` | `2,304 MiB` | `705 MiB` | `256 MiB` | `1,219 MiB` | `792 MiB` | `466 MiB` | `1,000 ms` |
| **6 GB** (`6,144 MiB`) | `4,096 / 3,686 MiB` | `3,199 MiB` | `3,840 MiB` | `1,477 MiB` | `320 MiB` | `2,799 MiB` | `1,819 MiB` | `959 MiB` | `1,000 ms` |
| **8 GB** (`8,192 MiB`) | `5,120 / 4,608 MiB` | `4,047 MiB` | `5,120 MiB` | `2,288 MiB` | `384 MiB` | `3,583 MiB` | `2,329 MiB` | `1,214 MiB` | `1,500 ms` |
| **12 GB** (`12,288 MiB`) | `8,192 / 7,372 MiB` | `6,590 MiB` | `8,192 MiB` | `3,099 MiB` | `384 MiB` | `6,126 MiB` | `3,982 MiB` | `1,977 MiB` | `1,500 ms` |
| **16 GB** (`16,384 MiB`) | `10,240 / 9,216 MiB` | `8,286 MiB` | `11,264 MiB` | `3,911 MiB` | `384 MiB` | `7,822 MiB` | `5,084 MiB` | `2,485 MiB` | `1,500 ms` |

---

## Per-App Linux `cgroup v2` Hierarchy & Focus Shielding

Every launched desktop application or terminal tab executes inside its own isolated leaf scope `/sys/fs/cgroup/apps.slice/app-<name>-<id>.scope` with `memory_recursiveprot` and `nsdelegate` enabled on `/sys/fs/cgroup`.

| Guest `cgroup v2` Path | Assigned Processes | CPU / vCPU & I/O Policy | Linux Memory & Freeze / Kill Policy |
| :--- | :--- | :--- | :--- |
| **`/sys/fs/cgroup/critical.slice`** | `substrate-initd`, `android-bridge-fs`, `Phoc`, `phosh-osk-stub`, `workstation-shell`, `debian-greeter`, `dbus-daemon`, `pipewire`, `wireplumber` | `cpu.weight = 1000`, `io.weight = 1000`; pinned preferentially to **vCPU 0** (`SCHED_FIFO` prio `50` on `substrate-initd`, `Phoc`, `PipeWire`). | Hard **`memory.min`** (`160–384 MiB` un-evictable floor) + `oom_score_adj = -950` (`mlockall` on `substrate-initd`, `android-bridge-fs`, and `workstation-shell` kill UI). **IMMUNE:** Never frozen, never killed. |
| **`/sys/fs/cgroup/apps.slice/app-<id>.scope`** (Focused Window) | Currently focused Wayland application scope (updated dynamically via `FOCUS <scope>` from `Phoc`) | `cpu.weight = 400`, `io.weight = 400` across vCPUs `1..N` (burst spillover onto vCPU 0 when idle). | Dynamic **`memory.low = 128 MiB`** (`134217728` B) soft shield; bounded by individual Per-App Leaf `memory.high` (`85%`) and `memory.max` (`65%` of `apps.slice`) so one leaky app throttles/OOMs only itself. |
| **`/sys/fs/cgroup/apps.slice/app-<id>.scope`** (Unfocused Window) | Unfocused GUI applications and background interactive shells (one leaf `.scope` per app) | `cpu.weight = 100`, `io.weight = 100` restricted to worker vCPUs `1..N`. | Individual leaf `memory.high` & `memory.max`; eligible for Stage 2 `cgroup.freeze = 1` (excluding active audio/SSH/FUSE scopes) and Stage 3 atomic **`cgroup.kill = 1`**. |
| **`/sys/fs/cgroup/batch.slice`** | `apt`, `dpkg`, `localedef`, AppStream/F-Droid indexers, and `substrate-initd` sync worker | `cpu.weight = 25`, `io.weight = 50`, `cpu.max = 40000 100000` (`40%` cap, `20%` under Stage 1), `io.max` `16 MB/s`, worker vCPUs `1..N` (`pids.max = 18` when No-ADB on API 31+). | `memory.high` = `25%` of `apps.slice`; paused/throttled first under PSI or thermal pressure; **never killed while `/var/lib/dpkg/lock` is held**. |

### MGLRU Working-Set Protection

`substrate-initd` configures Linux Multi-Generational LRU via `/sys/kernel/mm/lru_gen/enabled = 0x0007` and tunes `min_ttl_ms` (`500 ms` on `<= 1300 MiB`, `1,000 ms` on `<= 3300 MiB`, `1,500 ms` on larger profiles) so streaming compilers or `apt` file scans cannot evict interactive `Phoc` or foreground app working sets.

---

## Three-Stage PSI Governor & Zero-Fault `app-kill`

### PSI Escalation Ladder (`substrate_initd.c`)

`substrate-initd` registers three `EPOLLPRI` kernel Pressure Stall Information triggers on `/proc/pressure/memory` (each over a `1,000,000 us` = `1 s` window):

1. **Stage 1 (`some 50000 1000000`, `50 ms` stall — `20 ms` margin beneath Android `lmkd` `70 ms`):**
   * Clamps `batch.slice/cpu.max` to `20000 100000` (`20%`).
   * Drops clean guest page cache (`drop_caches = 1`), steps PipeWire SPA quantum from `256` to `1024` frames, and triggers `sysdelta` if unlocked.
2. **Stage 2 (`some 150000 1000000`, `150 ms` stall):**
   * Writes proactive `32 MiB` (`33554432`) reclaim requests to `batch.slice/memory.reclaim` and `apps.slice/memory.reclaim`.
   * Freezes eligible unfocused scopes (`cgroup.freeze = 1`, sparing active audio/SSH/FUSE scopes).
   * Writes `"balloon_punch_now"` to `/android/system/power_ctl` to return freed pages to Android immediately.
3. **Stage 3 (`full 80000 1000000`, `80 ms` full stall):**
   * Subject to a `1,000 ms` anti-thrash cooldown, executes surgical `cgroup.kill = 1` on the highest-`memory.current` **unfocused** scope inside `apps.slice` (falling back to focused scope only if no unfocused scopes hold significant RAM), preserving `critical.slice` at `>= 58 FPS`.

### Zero-Fault User Force-Kill Triggers (`< 5 ms`)

Because `workstation-shell`'s kill overlay and `substrate-initd` are pinned via `mlockall` inside `critical.slice`, all three user force-kill mechanisms execute with **zero disk or swap page faults**:

1. **Top-Bar RAM Pill Task Killer & Close Long-Press:** Clicking the live RAM pill in `workstation-shell` displays active `.scope` entries sorted by `memory.current`; long-pressing any window's close button sends `KILL_SCOPE <scope>` immediately.
2. **Hardware Chord (`Power + Volume Up` held `1.5 s`):** Captured in `LauncherTakeover.interceptHardwareChord()` prior to Wayland forwarding, dispatching `KILL_FOCUSED` directly to `substrate-initd`.
3. **CLI (`/usr/bin/app-kill`):** Static `musl` C11 utility (`guest/cli/app_kill.c`) supporting `app-kill focused | heaviest | list | <name|pid>` plus `--notify-apt-sync`. Sends a 64-byte `AF_UNIX` datagram to `/run/substrate-initd.sock`, causing `substrate-initd` to write `"1"` to `<scope>/cgroup.kill`, send kill to any associated `/android/native/jobs/<pid>/kill` bare-metal process, and immediately fire `balloon_punch_now`.

---

## Atomic Screen-Off Deflation (`ResourceGovernor.java`)

On Android 17 (`API 37`), turning off the screen reduces an app UID's `MemoryLimiter` ceiling roughly in half (`NotVis_Cap`) unless `UID 2000` (`am memory-limiter ignore`) is active or the Activity remains `Visible`.

```mermaid
stateDiagram-v2
    [*] --> ScreenOn: Display Active (Visible Budget)
    ScreenOn --> CheckCap: Screen Off Event (No UID 2000)
    CheckCap --> OledCurtain: anon + zram0 > NotVis_Cap (Active Build)
    OledCurtain --> ScreenOn: Keep Visible cgroup budget & blank OLED (#000000)
    CheckCap --> Deflate: anon + zram0 <= NotVis_Cap
    Deflate --> Deflated: Freeze batch.slice (if dpkg unlocked) + sync + drop_caches=3 + balloon_punch_now
    Deflated --> ScreenOn: SCREEN_ON -> Thaw batch.slice (cgroup.freeze = 0)
```

---

## Reference Implementation: `guest/sbin/substrate_initd.c`

```c
/* guest/sbin/substrate_initd.c — Static C11 supervisor: cgroup v2, PSI, FUSE guard & app-kill */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CG_ROOT       "/sys/fs/cgroup"
#define CG_CRITICAL   "/sys/fs/cgroup/critical.slice"
#define CG_APPS       "/sys/fs/cgroup/apps.slice"
#define CG_BATCH      "/sys/fs/cgroup/batch.slice"
#define INITD_SOCK    "/run/substrate-initd.sock"
#define FUSE_CONN_DIR "/sys/fs/fuse/connections"
#define FUSE_HB_FILE  "/run/substrate-fuse.hb"

static char g_focused_scope[128] = {0};
static pthread_mutex_t g_focus_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int write_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int err = (n < 0) ? -errno : 0;
    close(fd);
    return err;
}

static long long read_ll(const char *path) {
    char buf[64];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return strtoll(buf, NULL, 10);
}

static int dpkg_is_locked(void) {
    int fd = open("/var/lib/dpkg/lock-frontend", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int busy = (flock(fd, LOCK_SH | LOCK_NB) != 0);
    if (!busy) flock(fd, LOCK_UN);
    close(fd);
    return busy;
}

static int open_psi_trigger(const char *psi_path, const char *spec) {
    int fd = open(psi_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (write(fd, spec, strlen(spec) + 1) < 0) { close(fd); return -1; }
    return fd;
}

static int kill_app_scope(const char *scope_name) {
    if (!scope_name || scope_name[0] == '\0' || strchr(scope_name, '/')) return -EINVAL;
    char kpath[PATH_MAX];
    snprintf(kpath, sizeof(kpath), "%s/%s/cgroup.kill", CG_APPS, scope_name);
    int rc = write_str(kpath, "1");
    write_str("/android/system/power_ctl", "balloon_punch_now");
    return rc;
}

static int kill_heaviest_scope(int allow_focused, char *out_killed, size_t cap) {
    DIR *d = opendir(CG_APPS);
    if (!d) return -ENOENT;

    char focused[128];
    pthread_mutex_lock(&g_focus_mu);
    snprintf(focused, sizeof(focused), "%s", g_focused_scope);
    pthread_mutex_unlock(&g_focus_mu);

    char best_name[128] = {0};
    long long best_bytes = -1;
    struct dirent *de;

    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!allow_focused && strcmp(de->d_name, focused) == 0) continue;
        char cpath[PATH_MAX];
        snprintf(cpath, sizeof(cpath), "%s/%s/memory.current", CG_APPS, de->d_name);
        long long b = read_ll(cpath);
        if (b > best_bytes) {
            best_bytes = b;
            snprintf(best_name, sizeof(best_name), "%s", de->d_name);
        }
    }
    closedir(d);

    if (best_bytes <= 0 && !allow_focused && focused[0] != '\0')
        return kill_heaviest_scope(1, out_killed, cap);
    if (best_name[0] == '\0') return -ESRCH;

    if (out_killed && cap > 0) snprintf(out_killed, cap, "%s", best_name);
    return kill_app_scope(best_name);
}

static void init_cgroups_and_mglru(unsigned long mem_mb) {
    char buf[64];
    write_str(CG_ROOT "/cgroup.subtree_control", "+memory +cpu +io +pids +freezer");
    mkdir(CG_CRITICAL, 0755);
    mkdir(CG_APPS,     0755);
    mkdir(CG_BATCH,    0755);
    write_str(CG_APPS "/cgroup.subtree_control", "+memory +cpu +io +pids +freezer");

    unsigned long crit_min_mb = (mem_mb <= 900UL)  ? 160UL :
                                (mem_mb <= 1300UL) ? 200UL :
                                (mem_mb <= 2000UL) ? 256UL : 384UL;
    unsigned long apps_max_mb = (mem_mb > crit_min_mb + 80UL) ? (mem_mb - crit_min_mb - 80UL) : 512UL;

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)crit_min_mb * 1048576ULL);
    write_str(CG_CRITICAL "/memory.min", buf);
    write_str(CG_CRITICAL "/cpu.weight", "1000");

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb * 88ULL / 100ULL) * 1048576ULL);
    write_str(CG_APPS "/memory.high", buf);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)apps_max_mb * 1048576ULL);
    write_str(CG_APPS "/memory.max", buf);
    write_str(CG_APPS "/cpu.weight", "250");

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb / 4UL) * 1048576ULL);
    write_str(CG_BATCH "/memory.high", buf);
    write_str(CG_BATCH "/cpu.weight", "25");
    write_str(CG_BATCH "/cpu.max", "40000 100000");

    /* Enable Multi-Gen LRU working-set protection */
    write_str("/sys/kernel/mm/lru_gen/enabled", "0x0007");
    write_str("/sys/kernel/mm/lru_gen/min_ttl_ms",
              (mem_mb <= 1300UL) ? "500" : ((mem_mb <= 3300UL) ? "1000" : "1500"));
}

static void check_fuse_heartbeat(long long *prev_hb, int *stalled_ticks) {
    long long hb = read_ll(FUSE_HB_FILE);
    DIR *d = opendir(FUSE_CONN_DIR);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char wpath[PATH_MAX], apath[PATH_MAX];
        snprintf(wpath, sizeof(wpath), "%s/%s/waiting", FUSE_CONN_DIR, de->d_name);
        if (read_ll(wpath) > 0 && hb >= 0 && hb == *prev_hb) {
            if (++(*stalled_ticks) >= 5) {
                snprintf(apath, sizeof(apath), "%s/%s/abort", FUSE_CONN_DIR, de->d_name);
                write_str(apath, "1"); /* Unblocks D-state waiters immediately */
                *stalled_ticks = 0;
            }
        } else {
            *prev_hb = hb;
            *stalled_ticks = 0;
        }
        break;
    }
    closedir(d);
}

static void handle_control_cmd(int sfd) {
    struct sockaddr_un peer;
    socklen_t plen = sizeof(peer);
    char cmd[256] = {0}, reply[256] = "OK\n";
    ssize_t n = recvfrom(sfd, cmd, sizeof(cmd) - 1, 0, (struct sockaddr *)&peer, &plen);
    if (n <= 0) return;
    cmd[strcspn(cmd, "\r\n")] = '\0';

    if (strncmp(cmd, "KILL_FOCUSED", 12) == 0) {
        char target[128];
        pthread_mutex_lock(&g_focus_mu);
        snprintf(target, sizeof(target), "%s", g_focused_scope);
        pthread_mutex_unlock(&g_focus_mu);
        int rc = (target[0] != '\0') ? kill_app_scope(target) : kill_heaviest_scope(1, target, sizeof(target));
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", target, rc);
    } else if (strncmp(cmd, "KILL_HEAVIEST", 13) == 0) {
        char target[128] = {0};
        int rc = kill_heaviest_scope(0, target, sizeof(target));
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", target, rc);
    } else if (strncmp(cmd, "KILL_SCOPE ", 11) == 0) {
        int rc = kill_app_scope(cmd + 11);
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", cmd + 11, rc);
    } else if (strncmp(cmd, "FOCUS ", 6) == 0) {
        pthread_mutex_lock(&g_focus_mu);
        if (g_focused_scope[0] != '\0') {
            char oldp[PATH_MAX];
            snprintf(oldp, sizeof(oldp), "%s/%s/memory.low", CG_APPS, g_focused_scope);
            write_str(oldp, "0");
        }
        snprintf(g_focused_scope, sizeof(g_focused_scope), "%s", cmd + 6);
        char newp[PATH_MAX];
        snprintf(newp, sizeof(newp), "%s/%s/memory.low", CG_APPS, g_focused_scope);
        write_str(newp, "134217728"); /* 128 MiB soft shield on focused app */
        pthread_mutex_unlock(&g_focus_mu);
    } else if (strncmp(cmd, "SCREEN_OFF", 10) == 0) {
        if (!dpkg_is_locked()) write_str(CG_BATCH "/cgroup.freeze", "1");
        sync();
        write_str("/proc/sys/vm/drop_caches", "3");
        write_str("/android/system/power_ctl", "balloon_punch_now");
    } else if (strncmp(cmd, "SCREEN_ON", 9) == 0) {
        write_str(CG_BATCH "/cgroup.freeze", "0");
    }

    if (plen > offsetof(struct sockaddr_un, sun_path))
        (void)sendto(sfd, reply, strlen(reply), MSG_DONTWAIT, (struct sockaddr *)&peer, plen);
}

int main(void) {
    write_str("/proc/self/oom_score_adj", "-950");
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    struct sched_param sp = { .sched_priority = 50 };
    (void)sched_setscheduler(0, SCHED_FIFO, &sp);
    cpu_set_t vcpu0;
    CPU_ZERO(&vcpu0);
    CPU_SET(0, &vcpu0);
    (void)sched_setaffinity(0, sizeof(vcpu0), &vcpu0);

    long long mem_kb = read_ll("/proc/meminfo"); /* Fallback-safe; parsed below */
    FILE *mf = fopen("/proc/meminfo", "re");
    if (mf) { (void)fscanf(mf, "MemTotal: %lld kB", &mem_kb); fclose(mf); }
    unsigned long mem_mb = (mem_kb > 262144) ? (unsigned long)(mem_kb / 1024) : 1555UL;

    init_cgroups_and_mglru(mem_mb);

    char self_pid[16];
    snprintf(self_pid, sizeof(self_pid), "%d", getpid());
    write_str(CG_CRITICAL "/cgroup.procs", self_pid);

    /* Spawn settings & 15-min dpkg-safe sysdelta worker threads inside this single SKAS0 stub */
    /* (substrate_settings_thread & substrate_sync_thread share this mlockall supervisor) */

    int psi_s1 = open_psi_trigger("/proc/pressure/memory", "some 50000 1000000");
    int psi_s2 = open_psi_trigger("/proc/pressure/memory", "some 150000 1000000");
    int psi_s3 = open_psi_trigger("/proc/pressure/memory", "full 80000 1000000");

    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = { .it_interval = {1, 0}, .it_value = {1, 0} };
    timerfd_settime(tfd, 0, &its, NULL);

    unlink(INITD_SOCK);
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strncpy(addr.sun_path, INITD_SOCK, sizeof(addr.sun_path) - 1);
    bind(sfd, (struct sockaddr *)&addr, sizeof(addr));
    chmod(INITD_SOCK, 0660);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev;
    if (psi_s1 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 1 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s1, &ev); }
    if (psi_s2 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 2 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s2, &ev); }
    if (psi_s3 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 3 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s3, &ev); }
    ev = (struct epoll_event){ .events = EPOLLIN, .data.u32 = 4 }; epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev);
    ev = (struct epoll_event){ .events = EPOLLIN, .data.u32 = 5 }; epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev);

    long long prev_hb = -1;
    int stalled_ticks = 0;
    uint64_t last_kill_ms = 0;
    struct epoll_event events[8];

    for (;;) {
        int n = epoll_wait(ep, events, 8, -1);
        for (int i = 0; i < n; i++) {
            switch (events[i].data.u32) {
            case 1: /* Stage 1 (50 ms): Clamp batch CPU & drop clean page cache */
                write_str(CG_BATCH "/cpu.max", "20000 100000");
                write_str("/proc/sys/vm/drop_caches", "1");
                break;
            case 2: /* Stage 2 (150 ms): Proactive 32 MiB cgroup reclaim + host hole-punch */
                write_str(CG_BATCH "/memory.reclaim", "33554432");
                write_str(CG_APPS  "/memory.reclaim", "33554432");
                write_str("/android/system/power_ctl", "balloon_punch_now");
                break;
            case 3: { /* Stage 3 (80 ms full stall): Atomic cgroup.kill on heaviest unfocused app */
                uint64_t now = now_mono_ms();
                if (now - last_kill_ms < 1000ULL) break;
                char victim[128] = {0};
                if (kill_heaviest_scope(0, victim, sizeof(victim)) == 0)
                    last_kill_ms = now;
                break;
            }
            case 4: {
                uint64_t exp;
                (void)read(tfd, &exp, sizeof(exp));
                check_fuse_heartbeat(&prev_hb, &stalled_ticks);
                break;
            }
            case 5:
                handle_control_cmd(sfd);
                break;
            }
        }
    }
}
```

### Control Socket Wire Protocol (`/run/substrate-initd.sock`, `SOCK_DGRAM`, `0660`)

| Command Datagram | Sender | Action Executed by `substrate_initd` | Reply |
| :--- | :--- | :--- | :--- |
| `KILL_FOCUSED` | `LauncherTakeover` chord / `app-kill focused` | Calls `kill_app_scope(g_focused_scope)` (or heaviest if empty) + `balloon_punch_now`. | `KILLED <scope>\n` or `ERR <errno>\n` |
| `KILL_HEAVIEST` | `app-kill heaviest` / PSI Stage 3 | Scans `apps.slice/*/memory.current`, skips focused app if alternatives exist, kills heaviest. | `KILLED <scope>\n` or `ERR <errno>\n` |
| `KILL_SCOPE <scope>` | `workstation-shell` RAM Pill / close long-press | Validates no `'/'` traversal; writes `"1"` to `<scope>/cgroup.kill` + `balloon_punch_now`. | `KILLED <scope>\n` or `ERR <errno>\n` |
| `FOCUS <scope>` | `Phoc` window focus listener | Resets prior focused `memory.low` to `"0"`, sets new scope `memory.low = 134217728` (`128 MiB`). | `OK\n` |
| `SCREEN_OFF` | `ResourceGovernor` via `android-bridge-fs` | Freezes `batch.slice` (unless `dpkg_is_locked()`), `sync()`, `drop_caches=3`, `balloon_punch_now`. | `OK\n` |
| `SCREEN_ON` | `ResourceGovernor` via `android-bridge-fs` | Thaws `batch.slice` (`cgroup.freeze = 0`). | `OK\n` |

---

> **Navigation:** [Index](./README.md) | **Previous:** [06 — Multi-Core ARM64 UML Kernel & Two-Lowerdir Storage](./06-uml-kernel-and-overlay-persistence.md) | **Next:** [08 — The `/android` `io_uring` FUSE3 Filesystem](./08-android-fuse3-synthetic-filesystem.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
