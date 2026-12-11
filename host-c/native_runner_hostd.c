#define _GNU_SOURCE
#include "crypto/substrate_crypto.h"
#include "substrate_jni_compat.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <ucontext.h>
#include <unistd.h>

/* Linux 5.0+ seccomp user-notification ABI guards (for older NDK API 28 headers) */
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_GET_ACTION_AVAIL
#define SECCOMP_GET_ACTION_AVAIL 2
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_ADDFD_FLAG_SETFD
#define SECCOMP_ADDFD_FLAG_SETFD (1UL << 0)
#endif

#ifndef SECCOMP_IOCTL_NOTIF_RECV
struct substrate_seccomp_notif {
    uint64_t id;
    uint32_t pid;
    uint32_t flags;
    struct seccomp_data data;
};
struct substrate_seccomp_notif_resp {
    uint64_t id;
    int64_t  val;
    int32_t  error;
    uint32_t flags;
};
struct substrate_seccomp_notif_addfd {
    uint64_t id;
    uint32_t flags;
    uint32_t srcfd;
    uint32_t newfd;
    uint32_t newfd_flags;
};
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_RECV     _IOWR('!', 0, struct substrate_seccomp_notif)
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND     _IOWR('!', 1, struct substrate_seccomp_notif_resp)
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_ID_VALID _IOW('!', 2, uint64_t)
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_ADDFD    _IOW('!', 3, struct substrate_seccomp_notif_addfd)
#else
#define substrate_seccomp_notif       seccomp_notif
#define substrate_seccomp_notif_resp  seccomp_notif_resp
#define substrate_seccomp_notif_addfd seccomp_notif_addfd
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_RECV     SECCOMP_IOCTL_NOTIF_RECV
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND     SECCOMP_IOCTL_NOTIF_SEND
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_ID_VALID SECCOMP_IOCTL_NOTIF_ID_VALID
#define SUBSTRATE_SECCOMP_IOCTL_NOTIF_ADDFD    SECCOMP_IOCTL_NOTIF_ADDFD
#endif

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif

/* Cross-arch syscall constants for ARM64 & x86_64 host unit tests */
#if defined(__aarch64__)
#define SUB_AUDIT_ARCH         AUDIT_ARCH_AARCH64
#define SUB_NR_openat          56L
#define SUB_NR_faccessat       48L
#define SUB_NR_readlinkat      78L
#define SUB_NR_newfstatat      79L
#define SUB_NR_statx           291L
#define SUB_NR_faccessat2      439L
#define SUB_NR_openat2         437L
#define SUB_NR_rseq            293L
#define SUB_NR_futex_waitv     449L
#define SUB_NR_close_range     436L
#define SUB_NR_io_uring_setup  425L
#else
#define SUB_AUDIT_ARCH         AUDIT_ARCH_X86_64
#define SUB_NR_openat          257L
#define SUB_NR_newfstatat      262L
#define SUB_NR_readlinkat      267L
#define SUB_NR_faccessat       269L
#define SUB_NR_statx           332L
#define SUB_NR_faccessat2      439L
#define SUB_NR_openat2         437L
#define SUB_NR_rseq            334L
#define SUB_NR_futex_waitv     449L
#define SUB_NR_close_range     436L
#define SUB_NR_io_uring_setup  425L
#endif

#define RUNNER_TRAP_ALTSTACK_BYTES (65536U) /* 64 KB sigaltstack */
#define RUNNER_MAX_SOCK_PATH       256U
#define RUNNER_MAX_CACHE_PATH      512U

typedef struct {
    uint32_t magic;       /* 0x534E524E "SNRN" */
    uint32_t cmd;         /* 1 = EXEC, 2 = WINCH, 3 = KILL */
    int32_t  target_pid;  /* for WINCH / KILL */
    int32_t  sig_or_cols; /* signal or cols */
    int32_t  rows;        /* winsize rows */
    uint32_t affinity_mask;
    char     exe[512];
    char     sysroot[512];
    char     arg_str[1024]; /* NUL-separated args */
    uint32_t arg_bytes;
} substrate_runner_msg_t;

typedef struct {
    char            sock_path[RUNNER_MAX_SOCK_PATH];
    char            cache_dir[RUNNER_MAX_CACHE_PATH];
    char            default_sysroot[512];
    int             max_concurrency;
    sem_t           slots_sem;
    int             listen_fd;
    pthread_t       accept_thread;
    pthread_mutex_t mu;
    int             running;
} runner_daemon_t;

static runner_daemon_t g_daemon = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .listen_fd = -1,
    .max_concurrency = 20
};

/* ==================== VFS Path Rewriter & Blocked-Syscall Translator ==================== */

static int has_prefix_dir(const char *path, const char *dir) {
    size_t len = strlen(dir);
    return (strncmp(path, dir, len) == 0 && (path[len] == '/' || path[len] == '\0'));
}

int substrate_rewrite_guest_path(
    const char *sysroot,
    const char *guest_path,
    char *out_buf,
    size_t out_cap)
{
    if (!guest_path || !out_buf || out_cap == 0U) return -EINVAL;

    if (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        if (strlen(guest_path) >= out_cap) return -ENAMETOOLONG;
        snprintf(out_buf, out_cap, "%s", guest_path);
        return 0;
    }

    /* Leave host/virtual mounts and already-sysroot-prefixed paths untouched */
    size_t sr_len = strlen(sysroot);
    while (sr_len > 1U && sysroot[sr_len - 1U] == '/') sr_len--;

    if ((strncmp(guest_path, sysroot, sr_len) == 0 &&
         (guest_path[sr_len] == '/' || guest_path[sr_len] == '\0')) ||
        has_prefix_dir(guest_path, "/android") ||
        has_prefix_dir(guest_path, "/proc") ||
        has_prefix_dir(guest_path, "/sys") ||
        has_prefix_dir(guest_path, "/dev") ||
        has_prefix_dir(guest_path, "/data")) {
        if (strlen(guest_path) >= out_cap) return -ENAMETOOLONG;
        snprintf(out_buf, out_cap, "%s", guest_path);
        return 0;
    }

    if (has_prefix_dir(guest_path, "/etc") ||
        has_prefix_dir(guest_path, "/usr") ||
        has_prefix_dir(guest_path, "/var") ||
        has_prefix_dir(guest_path, "/tmp") ||
        has_prefix_dir(guest_path, "/home") ||
        has_prefix_dir(guest_path, "/opt") ||
        has_prefix_dir(guest_path, "/lib") ||
        has_prefix_dir(guest_path, "/bin") ||
        has_prefix_dir(guest_path, "/sbin")) {
        int n = snprintf(out_buf, out_cap, "%.*s%s", (int)sr_len, sysroot, guest_path);
        if (n < 0 || (size_t)n >= out_cap) return -ENAMETOOLONG;
        return 1; /* Rewritten */
    }

    if (strlen(guest_path) >= out_cap) return -ENAMETOOLONG;
    snprintf(out_buf, out_cap, "%s", guest_path);
    return 0;
}

/* Returns: 0 = pass-through, 1 = return -*out_errno (e.g. ENOSYS), 2 = translate to *out_nr */
int substrate_translate_blocked_syscall(long nr, long *out_nr, int *out_errno) {
    if (out_nr) *out_nr = nr;
    if (out_errno) *out_errno = 0;

    switch (nr) {
    case SUB_NR_rseq:
    case SUB_NR_futex_waitv:
    case SUB_NR_close_range:
    case SUB_NR_io_uring_setup:
        if (out_errno) *out_errno = ENOSYS;
        return 1;
    case SUB_NR_faccessat2:
        if (out_nr) *out_nr = SUB_NR_faccessat;
        return 2;
    case SUB_NR_openat2:
        if (out_nr) *out_nr = SUB_NR_openat;
        return 2;
    default:
        return 0;
    }
}

/* ==================== BLAKE3-256 0555 .text ELF Cache ==================== */

int substrate_cache_elf_blake3(
    const char *src_path,
    const char *cache_dir,
    char *out_cached_path,
    size_t out_cap)
{
    if (!src_path || !cache_dir || !out_cached_path || out_cap == 0U) return -EINVAL;

    uint8_t digest[32];
    int rc = substrate_blake3_file(src_path, UINT64_MAX, digest);
    if (rc != 0) return rc;

    char hex[65];
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < 32U; i++) {
        hex[2U * i] = hd[(digest[i] >> 4) & 0xFU];
        hex[2U * i + 1U] = hd[digest[i] & 0xFU];
    }
    hex[64] = '\0';

    int n = snprintf(out_cached_path, out_cap, "%s/%s.elf", cache_dir, hex);
    if (n < 0 || (size_t)n >= out_cap) return -ENAMETOOLONG;

    if (access(out_cached_path, R_OK | X_OK) == 0) {
        (void)chmod(out_cached_path, 0555);
        return 0; /* Cache hit */
    }

    char tmp_path[RUNNER_MAX_CACHE_PATH + 128];
    snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp.%ld.%s",
             cache_dir, (long)syscall(SYS_gettid), hex);

    int in_fd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return -errno;
    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        int err = -errno;
        close(in_fd);
        return err;
    }

    uint8_t buf[65536];
    ssize_t r;
    while ((r = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out_fd, buf + off, (size_t)(r - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                int err = -errno;
                close(in_fd);
                close(out_fd);
                unlink(tmp_path);
                return err;
            }
            off += w;
        }
    }
    if (r < 0) {
        int err = -errno;
        close(in_fd);
        close(out_fd);
        unlink(tmp_path);
        return err;
    }

    (void)fchmod(out_fd, 0555);
    close(in_fd);
    close(out_fd);

    if (rename(tmp_path, out_cached_path) != 0) {
        unlink(tmp_path);
        if (access(out_cached_path, R_OK | X_OK) == 0) return 0;
        return -errno;
    }
    return 0;
}

/* ==================== 64 KB sigaltstack SECCOMP_RET_TRAP Fallback ==================== */

static char g_trap_sysroot[512] = {0};
static stack_t g_trap_stack = {0};

typedef struct {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
} substrate_open_how_t;

static void seccomp_trap_sigsys(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    if (!info || !ucontext) return;
#if defined(__aarch64__)
    ucontext_t *uc = (ucontext_t *)ucontext;
    long nr = (long)uc->uc_mcontext.regs[8];
    long translated = nr;
    int err = 0;
    int kind = substrate_translate_blocked_syscall(nr, &translated, &err);
    if (kind == 1) {
        uc->uc_mcontext.regs[0] = (uint64_t)(-(long)err);
        return;
    }
    if (kind == 2 && translated == SUB_NR_faccessat) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.regs[1];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(SUB_NR_faccessat,
                           (long)uc->uc_mcontext.regs[0],
                           orig,
                           (long)uc->uc_mcontext.regs[2],
                           (long)uc->uc_mcontext.regs[3]);
        uc->uc_mcontext.regs[0] = (res < 0) ? (uint64_t)(-(long)errno) : (uint64_t)res;
        return;
    }
    if (kind == 2 && translated == SUB_NR_openat) {
        const substrate_open_how_t *how =
            (const substrate_open_how_t *)(uintptr_t)uc->uc_mcontext.regs[2];
        size_t how_sz = (size_t)uc->uc_mcontext.regs[3];
        if (!how || how_sz < sizeof(substrate_open_how_t)) {
            uc->uc_mcontext.regs[0] = (uint64_t)(-(long)EINVAL);
            return;
        }
        int flags = (int)how->flags;
        mode_t mode = (mode_t)how->mode;
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.regs[1];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(SUB_NR_openat, (long)uc->uc_mcontext.regs[0], orig, flags, mode);
        uc->uc_mcontext.regs[0] = (res < 0) ? (uint64_t)(-(long)errno) : (uint64_t)res;
        return;
    }
    if (nr == SUB_NR_openat || nr == SUB_NR_faccessat ||
        nr == SUB_NR_newfstatat || nr == SUB_NR_readlinkat) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.regs[1];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(nr, (long)uc->uc_mcontext.regs[0], orig,
                           (long)uc->uc_mcontext.regs[2], (long)uc->uc_mcontext.regs[3]);
        uc->uc_mcontext.regs[0] = (res < 0) ? (uint64_t)(-(long)errno) : (uint64_t)res;
        return;
    }
    if (nr == SUB_NR_statx) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.regs[1];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(nr, (long)uc->uc_mcontext.regs[0], orig,
                           (long)uc->uc_mcontext.regs[2], (long)uc->uc_mcontext.regs[3],
                           (long)uc->uc_mcontext.regs[4]);
        uc->uc_mcontext.regs[0] = (res < 0) ? (uint64_t)(-(long)errno) : (uint64_t)res;
        return;
    }
    uc->uc_mcontext.regs[0] = (uint64_t)(-(long)ENOSYS);
#elif defined(__x86_64__)
    ucontext_t *uc = (ucontext_t *)ucontext;
    long nr = (long)uc->uc_mcontext.gregs[REG_RAX];
    long translated = nr;
    int err = 0;
    int kind = substrate_translate_blocked_syscall(nr, &translated, &err);
    if (kind == 1) {
        uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(-(long)err);
        return;
    }
    if (kind == 2 && translated == SUB_NR_faccessat) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSI];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(SUB_NR_faccessat,
                           (long)uc->uc_mcontext.gregs[REG_RDI],
                           orig,
                           (long)uc->uc_mcontext.gregs[REG_RDX],
                           (long)uc->uc_mcontext.gregs[REG_R10]);
        uc->uc_mcontext.gregs[REG_RAX] = (res < 0) ? (greg_t)(-(long)errno) : (greg_t)res;
        return;
    }
    if (kind == 2 && translated == SUB_NR_openat) {
        const substrate_open_how_t *how =
            (const substrate_open_how_t *)(uintptr_t)uc->uc_mcontext.gregs[REG_RDX];
        size_t how_sz = (size_t)uc->uc_mcontext.gregs[REG_R10];
        if (!how || how_sz < sizeof(substrate_open_how_t)) {
            uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(-(long)EINVAL);
            return;
        }
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSI];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(SUB_NR_openat, (long)uc->uc_mcontext.gregs[REG_RDI],
                           orig, (int)how->flags, (mode_t)how->mode);
        uc->uc_mcontext.gregs[REG_RAX] = (res < 0) ? (greg_t)(-(long)errno) : (greg_t)res;
        return;
    }
    if (nr == SUB_NR_openat || nr == SUB_NR_faccessat ||
        nr == SUB_NR_newfstatat || nr == SUB_NR_readlinkat) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSI];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(nr, (long)uc->uc_mcontext.gregs[REG_RDI], orig,
                           (long)uc->uc_mcontext.gregs[REG_RDX],
                           (long)uc->uc_mcontext.gregs[REG_R10]);
        uc->uc_mcontext.gregs[REG_RAX] = (res < 0) ? (greg_t)(-(long)errno) : (greg_t)res;
        return;
    }
    if (nr == SUB_NR_statx) {
        char rw[512];
        const char *orig = (const char *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSI];
        if (orig && substrate_rewrite_guest_path(g_trap_sysroot, orig, rw, sizeof(rw)) >= 0) {
            orig = rw;
        }
        long res = syscall(nr, (long)uc->uc_mcontext.gregs[REG_RDI], orig,
                           (long)uc->uc_mcontext.gregs[REG_RDX],
                           (long)uc->uc_mcontext.gregs[REG_R10],
                           (long)uc->uc_mcontext.gregs[REG_R8]);
        uc->uc_mcontext.gregs[REG_RAX] = (res < 0) ? (greg_t)(-(long)errno) : (greg_t)res;
        return;
    }
    uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(-(long)ENOSYS);
#endif
}

int substrate_install_trap_altstack(const char *sysroot) {
    if (sysroot) {
        snprintf(g_trap_sysroot, sizeof(g_trap_sysroot), "%s", sysroot);
    }
    if (!g_trap_stack.ss_sp) {
        g_trap_stack.ss_sp = malloc(RUNNER_TRAP_ALTSTACK_BYTES);
        if (!g_trap_stack.ss_sp) return -ENOMEM;
        g_trap_stack.ss_size = RUNNER_TRAP_ALTSTACK_BYTES;
        g_trap_stack.ss_flags = 0;
        if (sigaltstack(&g_trap_stack, NULL) != 0) {
            return -errno;
        }
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = seccomp_trap_sigsys;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGSYS, &sa, NULL) != 0) {
        return -errno;
    }
    return 0;
}

/* ==================== Out-of-Process SECCOMP_RET_USER_NOTIF Supervisor ==================== */

static int read_child_mem(pid_t pid, uint64_t remote_addr, void *buf, size_t len) {
    if (pid <= 0 || remote_addr == 0ULL || !buf || len == 0U) return -EINVAL;
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int fd = open(mem_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0U;
    uint8_t *dst = (uint8_t *)buf;
    while (off < len) {
        ssize_t n = pread(fd, dst + off, len - off, (off_t)(remote_addr + off));
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            close(fd);
            return -EFAULT;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static int write_child_mem(pid_t pid, uint64_t remote_addr, const void *buf, size_t len) {
    if (pid <= 0 || remote_addr == 0ULL || !buf || len == 0U) return -EINVAL;
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int fd = open(mem_path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0U;
    const uint8_t *src = (const uint8_t *)buf;
    while (off < len) {
        ssize_t n = pwrite(fd, src + off, len - off, (off_t)(remote_addr + off));
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            close(fd);
            return -EFAULT;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static int open_child_dirfd(pid_t pid, int dirfd) {
    if (dirfd == AT_FDCWD || dirfd < 0) return AT_FDCWD;
    char fdp[64];
    snprintf(fdp, sizeof(fdp), "/proc/%d/fd/%d", (int)pid, dirfd);
    int fd = open(fdp, O_PATH | O_CLOEXEC);
    return fd;
}

static int read_child_cstring(pid_t pid, uint64_t remote_addr, char *buf, size_t cap) {
    if (pid <= 0 || remote_addr == 0ULL || !buf || cap == 0U) return -EINVAL;
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int fd = open(mem_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = pread(fd, buf, cap - 1U, (off_t)remote_addr);
    close(fd);
    if (n <= 0) return -EIO;
    buf[n] = '\0';
    return 0;
}

typedef struct {
    int  notify_fd;
    char sysroot[512];
} unotif_args_t;

static void *unotif_supervisor_thread(void *arg) {
    unotif_args_t *ua = (unotif_args_t *)arg;
    int nfd = ua->notify_fd;
    char sysroot[512];
    snprintf(sysroot, sizeof(sysroot), "%s", ua->sysroot);
    free(ua);

    for (;;) {
        struct substrate_seccomp_notif req;
        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) < 0) {
            continue;
        }

        struct substrate_seccomp_notif_resp resp;
        memset(&resp, 0, sizeof(resp));
        resp.id = req.id;

        long nr = (long)req.data.nr;
        long translated = nr;
        int err = 0;
        int kind = substrate_translate_blocked_syscall(nr, &translated, &err);
        if (kind == 1) {
            resp.error = -err;
            resp.val = 0;
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        if (nr == SUB_NR_openat || nr == SUB_NR_openat2) {
            char gpath[512], hpath[512];
            int path_rc = read_child_cstring((pid_t)req.pid, req.data.args[1], gpath, sizeof(gpath));
            if (path_rc < 0) {
                resp.error = -EFAULT;
                (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
                continue;
            }
            int rw_rc = substrate_rewrite_guest_path(sysroot, gpath, hpath, sizeof(hpath));
            if (rw_rc < 0) {
                resp.error = rw_rc;
                (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
                continue;
            }

            if (nr == SUB_NR_openat2 || rw_rc > 0) {
                int flags = 0;
                mode_t mode = 0;
                if (nr == SUB_NR_openat2) {
                    uint64_t how_size = req.data.args[3];
                    if (how_size < sizeof(substrate_open_how_t)) {
                        resp.error = -EINVAL;
                        (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
                        continue;
                    }
                    substrate_open_how_t how;
                    memset(&how, 0, sizeof(how));
                    if (read_child_mem((pid_t)req.pid, req.data.args[2], &how, sizeof(how)) != 0) {
                        resp.error = -EFAULT;
                        (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
                        continue;
                    }
                    flags = (int)how.flags;
                    mode = (mode_t)how.mode;
                } else {
                    flags = (int)req.data.args[2];
                    mode = (mode_t)req.data.args[3];
                }

                const char *open_path = (rw_rc > 0) ? hpath : gpath;
                int dfd = AT_FDCWD;
                int close_dfd = 0;
                if (open_path[0] != '/' && (int)req.data.args[0] != AT_FDCWD) {
                    dfd = open_child_dirfd((pid_t)req.pid, (int)req.data.args[0]);
                    if (dfd >= 0) close_dfd = 1;
                }
                if (open_path[0] != '/' && dfd < 0 && dfd != AT_FDCWD) {
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                } else {
                    int target_fd = openat(dfd, open_path, flags | O_CLOEXEC, mode);
                    if (close_dfd) close(dfd);
                    if (target_fd < 0) {
                        resp.error = -errno;
                    } else {
                        struct substrate_seccomp_notif_addfd addfd;
                        memset(&addfd, 0, sizeof(addfd));
                        addfd.id = req.id;
                        addfd.flags = 0;
                        addfd.srcfd = (uint32_t)target_fd;
                        addfd.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0U;
                        int child_fd = ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
                        close(target_fd);
                        if (child_fd < 0) {
                            resp.error = -errno;
                        } else {
                            resp.val = (int64_t)child_fd;
                            resp.error = 0;
                        }
                    }
                }
            } else {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            }
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        if (nr == SUB_NR_faccessat2 || nr == SUB_NR_faccessat) {
            char gpath[512], hpath[512];
            if (read_child_cstring((pid_t)req.pid, req.data.args[1], gpath, sizeof(gpath)) == 0) {
                int rw_rc = substrate_rewrite_guest_path(sysroot, gpath, hpath, sizeof(hpath));
                if (rw_rc < 0) {
                    resp.error = rw_rc;
                } else if (rw_rc == 0 && nr == SUB_NR_faccessat) {
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                } else {
                    const char *acc_path = (rw_rc > 0) ? hpath : gpath;
                    int dfd = AT_FDCWD;
                    int close_dfd = 0;
                    if (acc_path[0] != '/' && (int)req.data.args[0] != AT_FDCWD) {
                        dfd = open_child_dirfd((pid_t)req.pid, (int)req.data.args[0]);
                        if (dfd >= 0) close_dfd = 1;
                    }
                    int mode = (int)req.data.args[2];
                    int at_flags = (nr == SUB_NR_faccessat2) ? (int)req.data.args[3] : 0;
                    int rc = faccessat(dfd, acc_path, mode, at_flags);
                    if (close_dfd) close(dfd);
                    resp.val = (rc == 0) ? 0 : -1;
                    resp.error = (rc == 0) ? 0 : -errno;
                }
            } else {
                resp.error = -EFAULT;
            }
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        if (nr == SUB_NR_newfstatat) {
            char gpath[512], hpath[512];
            if (read_child_cstring((pid_t)req.pid, req.data.args[1], gpath, sizeof(gpath)) == 0) {
                int rw_rc = substrate_rewrite_guest_path(sysroot, gpath, hpath, sizeof(hpath));
                if (rw_rc < 0) {
                    resp.error = rw_rc;
                } else if (rw_rc > 0) {
                    struct stat st;
                    memset(&st, 0, sizeof(st));
                    long rc = syscall(SUB_NR_newfstatat, AT_FDCWD, hpath, &st, (int)req.data.args[3]);
                    if (rc < 0) {
                        resp.error = -errno;
                    } else if (write_child_mem((pid_t)req.pid, req.data.args[2], &st, sizeof(st)) != 0) {
                        resp.error = -EFAULT;
                    } else {
                        resp.val = 0;
                        resp.error = 0;
                    }
                } else {
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                }
            } else {
                resp.error = -EFAULT;
            }
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        if (nr == SUB_NR_statx) {
            char gpath[512], hpath[512];
            if (read_child_cstring((pid_t)req.pid, req.data.args[1], gpath, sizeof(gpath)) == 0) {
                int rw_rc = substrate_rewrite_guest_path(sysroot, gpath, hpath, sizeof(hpath));
                if (rw_rc < 0) {
                    resp.error = rw_rc;
                } else if (rw_rc > 0) {
                    uint8_t sx[256];
                    memset(sx, 0, sizeof(sx));
                    long rc = syscall(SUB_NR_statx, AT_FDCWD, hpath,
                                      (int)req.data.args[2], (unsigned int)req.data.args[3], sx);
                    if (rc < 0) {
                        resp.error = -errno;
                    } else if (write_child_mem((pid_t)req.pid, req.data.args[4], sx, sizeof(sx)) != 0) {
                        resp.error = -EFAULT;
                    } else {
                        resp.val = 0;
                        resp.error = 0;
                    }
                } else {
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                }
            } else {
                resp.error = -EFAULT;
            }
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        if (nr == SUB_NR_readlinkat) {
            char gpath[512], hpath[512];
            if (read_child_cstring((pid_t)req.pid, req.data.args[1], gpath, sizeof(gpath)) == 0) {
                int rw_rc = substrate_rewrite_guest_path(sysroot, gpath, hpath, sizeof(hpath));
                if (rw_rc < 0) {
                    resp.error = rw_rc;
                } else if (rw_rc > 0) {
                    char lbuf[4096];
                    size_t cap = (size_t)req.data.args[3];
                    if (cap > sizeof(lbuf)) cap = sizeof(lbuf);
                    ssize_t rn = readlinkat(AT_FDCWD, hpath, lbuf, cap);
                    if (rn < 0) {
                        resp.error = -errno;
                    } else if (rn > 0 && write_child_mem((pid_t)req.pid, req.data.args[2], lbuf, (size_t)rn) != 0) {
                        resp.error = -EFAULT;
                    } else {
                        resp.val = (int64_t)rn;
                        resp.error = 0;
                    }
                } else {
                    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                }
            } else {
                resp.error = -EFAULT;
            }
            (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        (void)ioctl(nfd, SUBSTRATE_SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }

    close(nfd);
    return NULL;
}

static int install_seccomp_filter(uint32_t action_vfs, unsigned long flags) {
    struct sock_filter filter[] = {
        /* Load architecture */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SUB_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        /* Load syscall nr */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        /* Blocked syscalls -> immediate -ENOSYS (no SIGSYS) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_rseq, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_futex_waitv, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_close_range, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_io_uring_setup, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)ENOSYS),
        /* Translated / VFS syscalls -> USER_NOTIF or TRAP */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_openat, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_openat2, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_faccessat, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_faccessat2, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_newfstatat, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_statx, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SUB_NR_readlinkat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, action_vfs),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        return -errno;
    }
    long rc = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
    if (rc < 0) return -errno;
    return (int)rc;
}

/* ==================== SCM_RIGHTS Client Handler & Launch ==================== */

#define RUNNER_MAX_TRACKED_JOBS 64
typedef struct {
    int pid;
    int alive;
    int exit_code;
} runner_job_track_t;

static pthread_mutex_t g_jobs_mu = PTHREAD_MUTEX_INITIALIZER;
static runner_job_track_t g_jobs[RUNNER_MAX_TRACKED_JOBS];

static void runner_job_record_start(pid_t pid) {
    pthread_mutex_lock(&g_jobs_mu);
    int slot = 0;
    for (int i = 0; i < RUNNER_MAX_TRACKED_JOBS; i++) {
        if (g_jobs[i].pid == 0 || !g_jobs[i].alive) {
            slot = i;
            if (g_jobs[i].pid == 0) break;
        }
    }
    g_jobs[slot].pid = (int)pid;
    g_jobs[slot].alive = 1;
    g_jobs[slot].exit_code = 0;
    pthread_mutex_unlock(&g_jobs_mu);
}

static void runner_job_record_exit(pid_t pid, int code) {
    pthread_mutex_lock(&g_jobs_mu);
    for (int i = 0; i < RUNNER_MAX_TRACKED_JOBS; i++) {
        if (g_jobs[i].pid == (int)pid) {
            g_jobs[i].alive = 0;
            g_jobs[i].exit_code = code;
            break;
        }
    }
    pthread_mutex_unlock(&g_jobs_mu);
}

static void runner_read_job_info(int pid, int *out_alive, int *out_exit,
                                 uint64_t *out_pss, uint64_t *out_cpu_ns, uint64_t *out_io) {
    *out_alive = 0;
    *out_exit = 0;
    *out_pss = 0;
    *out_cpu_ns = 0;
    *out_io = 0;

    pthread_mutex_lock(&g_jobs_mu);
    for (int i = 0; i < RUNNER_MAX_TRACKED_JOBS; i++) {
        if (g_jobs[i].pid == pid) {
            *out_alive = g_jobs[i].alive;
            *out_exit = g_jobs[i].exit_code;
            break;
        }
    }
    pthread_mutex_unlock(&g_jobs_mu);

    char pbuf[128], txt[1024];
    snprintf(pbuf, sizeof(pbuf), "/proc/%d/statm", pid);
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, txt, sizeof(txt) - 1);
        close(fd);
        if (n > 0) {
            txt[n] = '\0';
            unsigned long sz = 0, rss = 0;
            if (sscanf(txt, "%lu %lu", &sz, &rss) == 2) {
                *out_pss = (uint64_t)rss * (uint64_t)sysconf(_SC_PAGESIZE);
            }
        }
    }
    snprintf(pbuf, sizeof(pbuf), "/proc/%d/stat", pid);
    fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, txt, sizeof(txt) - 1);
        close(fd);
        if (n > 0) {
            txt[n] = '\0';
            const char *rp = strrchr(txt, ')');
            if (rp && rp[1] == ' ') {
                unsigned long ut = 0, st = 0;
                char state_ch = 'R';
                if (sscanf(rp + 2, "%c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu",
                           &state_ch, &ut, &st) >= 3) {
                    long hz = sysconf(_SC_CLK_TCK);
                    if (hz <= 0) hz = 100;
                    *out_cpu_ns = ((uint64_t)(ut + st) * 1000000000ULL) / (uint64_t)hz;
                    if (state_ch != 'Z') *out_alive = 1;
                }
            }
        }
    }
    snprintf(pbuf, sizeof(pbuf), "/proc/%d/io", pid);
    fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, txt, sizeof(txt) - 1);
        close(fd);
        if (n > 0) {
            txt[n] = '\0';
            unsigned long long rb = 0, wb = 0;
            const char *rline = strstr(txt, "read_bytes:");
            const char *wline = strstr(txt, "write_bytes:");
            if (rline) (void)sscanf(rline, "read_bytes: %llu", &rb);
            if (wline) (void)sscanf(wline, "write_bytes: %llu", &wb);
            *out_io = (uint64_t)(rb + wb);
        }
    }
}

static int recv_scm_rights(int sock_fd, substrate_runner_msg_t *msg, int out_fds[3], int *out_nfds) {
    char cbuf[CMSG_SPACE(sizeof(int) * 3)];
    struct iovec iov = { .iov_base = msg, .iov_len = sizeof(*msg) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);

    ssize_t n = recvmsg(sock_fd, &mh, 0);
    if (n <= 0) return -1;

    *out_nfds = 0;
    out_fds[0] = out_fds[1] = out_fds[2] = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t data_len = cm->cmsg_len - CMSG_LEN(0);
            int count = (int)(data_len / sizeof(int));
            if (count > 3) count = 3;
            memcpy(out_fds, CMSG_DATA(cm), (size_t)count * sizeof(int));
            *out_nfds = count;
            break;
        }
    }
    return 0;
}

typedef struct {
    int client_fd;
} client_job_t;

static void *handle_client_thread(void *arg) {
    client_job_t *cj = (client_job_t *)arg;
    int cfd = cj->client_fd;
    free(cj);

    substrate_runner_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    int fds[3] = { -1, -1, -1 };
    int nfds = 0;

    if (recv_scm_rights(cfd, &msg, fds, &nfds) != 0 || msg.magic != 0x534E524EU) {
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(cfd);
        return NULL;
    }

    if (msg.cmd == 2U && msg.target_pid > 0) {
        /* SIGWINCH + TIOCSWINSZ forwarding */
        if (nfds > 0 && fds[0] >= 0) {
            struct winsize ws = {
                .ws_row = (unsigned short)msg.rows,
                .ws_col = (unsigned short)msg.sig_or_cols,
                .ws_xpixel = 0,
                .ws_ypixel = 0
            };
            (void)ioctl(fds[0], TIOCSWINSZ, &ws);
        }
        (void)kill((pid_t)msg.target_pid, SIGWINCH);
        int ack = 0;
        ssize_t wr = write(cfd, &ack, sizeof(ack));
        (void)wr;
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(cfd);
        return NULL;
    }

    if (msg.cmd == 3U && msg.target_pid > 0) {
        int sig = (msg.sig_or_cols > 0) ? msg.sig_or_cols : SIGKILL;
        int rc = kill((pid_t)msg.target_pid, sig);
        int ack = (rc == 0) ? 0 : -errno;
        ssize_t wr = write(cfd, &ack, sizeof(ack));
        (void)wr;
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(cfd);
        return NULL;
    }

    if (msg.cmd == 5U && msg.target_pid > 0) {
        int alive = 0, exit_code = 0;
        uint64_t pss = 0, cpu_ns = 0, io_b = 0;
        runner_read_job_info(msg.target_pid, &alive, &exit_code, &pss, &cpu_ns, &io_b);
        char json[256];
        int jn = snprintf(json, sizeof(json),
                          "{\"running\":%s,\"exit_code\":%d,\"pss_bytes\":%llu,\"cpu_ns\":%llu,\"io_bytes\":%llu}\n",
                          alive ? "true" : "false", exit_code,
                          (unsigned long long)pss, (unsigned long long)cpu_ns, (unsigned long long)io_b);
        if (jn > 0) {
            ssize_t wr = write(cfd, json, (size_t)jn);
            (void)wr;
        }
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(cfd);
        return NULL;
    }

    if (msg.cmd == 6U && msg.target_pid > 0) {
        int rc = -EINVAL;
        if (msg.affinity_mask != 0U) {
            cpu_set_t set;
            CPU_ZERO(&set);
            for (int c = 0; c < 32; c++) {
                if (msg.affinity_mask & (1U << c)) CPU_SET(c, &set);
            }
            rc = (sched_setaffinity((pid_t)msg.target_pid, sizeof(set), &set) == 0) ? 0 : -errno;
        }
        ssize_t wr = write(cfd, &rc, sizeof(rc));
        (void)wr;
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(cfd);
        return NULL;
    }

    int is_async = (msg.cmd == 4U);

    /* Enforce max_native_no_adb semaphore */
    while (sem_wait(&g_daemon.slots_sem) != 0) {
        if (errno != EINTR) break;
    }

    msg.exe[sizeof(msg.exe) - 1U] = '\0';
    msg.sysroot[sizeof(msg.sysroot) - 1U] = '\0';
    msg.arg_str[sizeof(msg.arg_str) - 1U] = '\0';

    char resolved_exe[1024];
    const char *sysroot = (msg.sysroot[0] != '\0') ? msg.sysroot : g_daemon.default_sysroot;
    if (substrate_rewrite_guest_path(sysroot, msg.exe, resolved_exe, sizeof(resolved_exe)) < 0) {
        snprintf(resolved_exe, sizeof(resolved_exe), "%s", msg.exe);
    }

    char cached_exe[1024];
    if (g_daemon.cache_dir[0] != '\0' &&
        substrate_cache_elf_blake3(resolved_exe, g_daemon.cache_dir, cached_exe, sizeof(cached_exe)) == 0) {
        snprintf(resolved_exe, sizeof(resolved_exe), "%s", cached_exe);
    }

    int nfd_sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, nfd_sv) != 0) {
        nfd_sv[0] = nfd_sv[1] = -1;
    }

    pid_t pid = fork();
    if (pid == 0) {
        close(cfd);
        if (nfd_sv[0] >= 0) close(nfd_sv[0]);

        for (int i = 0; i < nfds && i < 3; i++) {
            if (fds[i] >= 0) {
                dup2(fds[i], i);
                if (fds[i] > 2) close(fds[i]);
            }
        }
        if (msg.affinity_mask != 0U) {
            cpu_set_t set;
            CPU_ZERO(&set);
            for (int c = 0; c < 32; c++) {
                if (msg.affinity_mask & (1U << c)) CPU_SET(c, &set);
            }
            (void)sched_setaffinity(0, sizeof(set), &set);
        }

        /* Try SECCOMP_RET_USER_NOTIF first; fallback to 64 KB sigaltstack SECCOMP_RET_TRAP */
        int nfd = install_seccomp_filter(SECCOMP_RET_USER_NOTIF, SECCOMP_FILTER_FLAG_NEW_LISTENER);
        if (nfd >= 0 && nfd_sv[1] >= 0) {
            char dummy = 'N';
            char cbuf[CMSG_SPACE(sizeof(int))];
            struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            mh.msg_control = cbuf;
            mh.msg_controllen = sizeof(cbuf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &nfd, sizeof(int));
            (void)sendmsg(nfd_sv[1], &mh, 0);
            close(nfd);
            /* Wait for supervisor thread ack before execv */
            char ack_b = 0;
            ssize_t ar = read(nfd_sv[1], &ack_b, 1);
            (void)ar;
            close(nfd_sv[1]);
        } else {
            if (nfd >= 0) close(nfd);
            if (nfd_sv[1] >= 0) close(nfd_sv[1]);
            (void)substrate_install_trap_altstack(sysroot);
            (void)install_seccomp_filter(SECCOMP_RET_TRAP, 0UL);
        }

        char *argv_exec[64];
        int argc_exec = 0;
        argv_exec[argc_exec++] = resolved_exe;
        size_t arg_limit = msg.arg_bytes;
        if (arg_limit == 0U && msg.arg_str[0] != '\0') {
            arg_limit = strnlen(msg.arg_str, sizeof(msg.arg_str));
        }
        if (arg_limit > sizeof(msg.arg_str)) {
            arg_limit = sizeof(msg.arg_str);
        }
        size_t pos = 0;
        while (pos < arg_limit && argc_exec < 63) {
            if (msg.arg_str[pos] != '\0') {
                argv_exec[argc_exec++] = &msg.arg_str[pos];
            }
            size_t slen = strnlen(&msg.arg_str[pos], arg_limit - pos);
            pos += slen + 1U;
        }
        argv_exec[argc_exec] = NULL;

        execv(resolved_exe, argv_exec);
        _exit(127);
    }

    for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
    if (nfd_sv[1] >= 0) close(nfd_sv[1]);

    int status = -1;
    if (pid > 0) {
        runner_job_record_start(pid);
        if (nfd_sv[0] >= 0) {
            char dummy = 0;
            char cbuf[CMSG_SPACE(sizeof(int))];
            struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            mh.msg_control = cbuf;
            mh.msg_controllen = sizeof(cbuf);
            ssize_t nr = recvmsg(nfd_sv[0], &mh, MSG_CMSG_CLOEXEC);
            int child_nfd = -1;
            if (nr > 0) {
                for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
                    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                        cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                        memcpy(&child_nfd, CMSG_DATA(cm), sizeof(int));
                        break;
                    }
                }
            }
            if (child_nfd >= 0) {
                unotif_args_t *ua = malloc(sizeof(unotif_args_t));
                if (ua) {
                    ua->notify_fd = child_nfd;
                    snprintf(ua->sysroot, sizeof(ua->sysroot), "%s", sysroot);
                    pthread_t ut;
                    if (pthread_create(&ut, NULL, unotif_supervisor_thread, ua) == 0) {
                        pthread_detach(ut);
                    } else {
                        free(ua);
                        close(child_nfd);
                    }
                } else {
                    close(child_nfd);
                }
            }
            char ack_b = 'A';
            ssize_t aw = write(nfd_sv[0], &ack_b, 1);
            (void)aw;
            close(nfd_sv[0]);
        }

        if (is_async) {
            int32_t child_pid = (int32_t)pid;
            ssize_t wr = write(cfd, &child_pid, sizeof(child_pid));
            (void)wr;
            close(cfd);
            cfd = -1;
        }

        int wstatus = 0;
        while (waitpid(pid, &wstatus, 0) < 0) {
            if (errno != EINTR) break;
        }
        status = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) :
                 WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : 1;
        runner_job_record_exit(pid, status);
    } else {
        if (nfd_sv[0] >= 0) close(nfd_sv[0]);
    }

    sem_post(&g_daemon.slots_sem);
    if (cfd >= 0) {
        ssize_t wr = write(cfd, &status, sizeof(status));
        (void)wr;
        close(cfd);
    }
    return NULL;
}

static void *runner_accept_thread(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_daemon.mu);
        int running = g_daemon.running;
        int lfd = g_daemon.listen_fd;
        pthread_mutex_unlock(&g_daemon.mu);
        if (!running || lfd < 0) break;

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EBADF || errno == EINVAL) break;
            usleep(10000);
            continue;
        }

        client_job_t *cj = malloc(sizeof(client_job_t));
        if (!cj) {
            close(cfd);
            continue;
        }
        cj->client_fd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, handle_client_thread, cj) == 0) {
            pthread_detach(th);
        } else {
            free(cj);
            close(cfd);
        }
    }
    return NULL;
}

static void derive_runner_sock_path(const char *control_sock, char *out, size_t cap) {
    if (!control_sock || control_sock[0] == '\0') {
        snprintf(out, cap, "/run/substrate-native-runner.sock");
        return;
    }
    const char *base = strrchr(control_sock, '/');
    const char *bname = base ? (base + 1) : control_sock;
    /* Keep explicit native-runner test paths verbatim; avoid clobbering ControlBus substrate-control.sock */
    if (strstr(bname, "native") != NULL) {
        snprintf(out, cap, "%s", control_sock);
        return;
    }
    if (base) {
        size_t dir_len = (size_t)(base - control_sock);
        snprintf(out, cap, "%.*s/substrate-native-runner.sock", (int)dir_len, control_sock);
    } else {
        snprintf(out, cap, "substrate-native-runner.sock");
    }
}

int substrate_runner_start_daemon(
    const char *control_sock_path,
    const char *cache_dir_path,
    int max_concurrency_no_adb)
{
    pthread_mutex_lock(&g_daemon.mu);
    if (g_daemon.running) {
        pthread_mutex_unlock(&g_daemon.mu);
        return 0;
    }

    derive_runner_sock_path(control_sock_path, g_daemon.sock_path, sizeof(g_daemon.sock_path));
    if (cache_dir_path && cache_dir_path[0] != '\0') {
        snprintf(g_daemon.cache_dir, sizeof(g_daemon.cache_dir), "%s", cache_dir_path);
        (void)mkdir(g_daemon.cache_dir, 0755);
    }
    g_daemon.max_concurrency = (max_concurrency_no_adb > 0) ? max_concurrency_no_adb : 20;
    sem_init(&g_daemon.slots_sem, 0, (unsigned int)g_daemon.max_concurrency);

    unlink(g_daemon.sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&g_daemon.mu);
        return err;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(g_daemon.sock_path) >= sizeof(addr.sun_path)) {
        close(lfd);
        pthread_mutex_unlock(&g_daemon.mu);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_daemon.sock_path);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(lfd, 32) != 0) {
        int err = -errno;
        close(lfd);
        pthread_mutex_unlock(&g_daemon.mu);
        return err;
    }
    (void)chmod(g_daemon.sock_path, 0660);

    g_daemon.listen_fd = lfd;
    g_daemon.running = 1;
    if (pthread_create(&g_daemon.accept_thread, NULL, runner_accept_thread, NULL) != 0) {
        int err = -errno;
        close(lfd);
        g_daemon.listen_fd = -1;
        g_daemon.running = 0;
        pthread_mutex_unlock(&g_daemon.mu);
        return err;
    }

    pthread_mutex_unlock(&g_daemon.mu);
    return 0;
}

void substrate_runner_stop_daemon(void) {
    pthread_mutex_lock(&g_daemon.mu);
    if (!g_daemon.running) {
        pthread_mutex_unlock(&g_daemon.mu);
        return;
    }
    g_daemon.running = 0;
    int lfd = g_daemon.listen_fd;
    g_daemon.listen_fd = -1;
    pthread_mutex_unlock(&g_daemon.mu);

    if (lfd >= 0) {
        shutdown(lfd, SHUT_RDWR);
        close(lfd);
    }
    pthread_join(g_daemon.accept_thread, NULL);
    unlink(g_daemon.sock_path);
    sem_destroy(&g_daemon.slots_sem);
}

const char *substrate_runner_get_sock_path(void) {
    return g_daemon.sock_path;
}

int substrate_runner_get_max_concurrency(void) {
    return g_daemon.max_concurrency;
}

/* ==================== JNI Export (dev.substrate.debian.SubstrateApp) ==================== */

JNIEXPORT jint JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeRunnerStartDaemon(
    JNIEnv *env, jclass cls,
    jstring controlSockPath,
    jstring cacheDirPath,
    jint maxConcurrencyNoAdb)
{
    (void)cls;
    const char *sock = (env && controlSockPath)
        ? (*env)->GetStringUTFChars(env, controlSockPath, NULL) : NULL;
    const char *cache = (env && cacheDirPath)
        ? (*env)->GetStringUTFChars(env, cacheDirPath, NULL) : NULL;

    int rc = substrate_runner_start_daemon(sock, cache, (int)maxConcurrencyNoAdb);

    if (sock && env && controlSockPath) (*env)->ReleaseStringUTFChars(env, controlSockPath, sock);
    if (cache && env && cacheDirPath) (*env)->ReleaseStringUTFChars(env, cacheDirPath, cache);
    return (jint)rc;
}
