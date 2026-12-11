/*
 * guest/runner/libguest_vfs.c — glibc 2.41 aarch64 LD_PRELOAD DSO
 *
 * Provides TLS-safe guest sysroot path rewriting and Android seccomp/OEM
 * blocked-syscall translation for bare-metal Debian binaries (native-run):
 *  - Rewrites /etc/..., /usr/..., /var/..., /tmp/..., /home/..., /lib*, /bin*, /sbin*, /opt*
 *    to configured guest sysroot / persist / session_upper trees
 *  - Blocked syscalls:
 *      rseq           -> -ENOSYS (prevents glibc 2.41 startup SIGSYS)
 *      faccessat2     -> translated to faccessat / fstatat
 *      openat2        -> translated to openat
 *      futex_waitv    -> -ENOSYS
 *      close_range    -> -ENOSYS
 *      io_uring_setup -> -ENOSYS (plus io_uring_enter/register)
 *      setresuid      -> ColorOS/OxygenOS-safe guard (avoids setresuid(-1, 0, 0))
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/* Architecture-independent fallback syscall numbers for aarch64 & x86_64 */
#ifndef __NR_rseq
#ifdef __aarch64__
#define __NR_rseq 293
#else
#define __NR_rseq 334
#endif
#endif

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_futex_waitv
#define __NR_futex_waitv 449
#endif

#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif

typedef struct {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
} gv_open_how_t;

typedef struct {
    char sysroot[PATH_MAX];
    char persist_root[PATH_MAX];
    char upper_root[PATH_MAX];
    int  initialized;
} gv_config_t;

static gv_config_t g_gv_cfg;
static __thread int tls_gv_depth = 0;

static void gv_init_config(gv_config_t *cfg) {
    if (!cfg || cfg->initialized) return;
    const char *sr = getenv("SUBSTRATE_GUEST_SYSROOT");
    snprintf(cfg->sysroot, sizeof(cfg->sysroot), "%s",
             (sr && sr[0]) ? sr : "/data/data/dev.substrate.debian/files/sysroot");
    const char *pr = getenv("SUBSTRATE_PERSIST_ROOT");
    snprintf(cfg->persist_root, sizeof(cfg->persist_root), "%s",
             (pr && pr[0]) ? pr : "");
    const char *ur = getenv("SUBSTRATE_SESSION_UPPER");
    snprintf(cfg->upper_root, sizeof(cfg->upper_root), "%s",
             (ur && ur[0]) ? ur : "");

    /* Strip trailing slashes */
    size_t n = strlen(cfg->sysroot);
    while (n > 1 && cfg->sysroot[n - 1] == '/') cfg->sysroot[--n] = '\0';
    n = strlen(cfg->persist_root);
    while (n > 1 && cfg->persist_root[n - 1] == '/') cfg->persist_root[--n] = '\0';
    n = strlen(cfg->upper_root);
    while (n > 1 && cfg->upper_root[n - 1] == '/') cfg->upper_root[--n] = '\0';

    cfg->initialized = 1;
}

static int path_matches_prefix(const char *path, const char *prefix) {
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return 0;
    return (path[plen] == '\0' || path[plen] == '/');
}

/*
 * TLS-safe guest path rewriter:
 * Returns 1 if rewritten into out, 0 if path should pass through verbatim.
 */
static int gv_rewrite_path_with_cfg(const gv_config_t *cfg, const char *path,
                                    char *out, size_t cap, int for_write) {
    if (!cfg || !path || !out || cap == 0) return 0;
    if (path[0] != '/') return 0;

    /* Never double-prefix already translated paths or host system mounts */
    if (cfg->sysroot[0] && path_matches_prefix(path, cfg->sysroot)) return 0;
    if (cfg->persist_root[0] && path_matches_prefix(path, cfg->persist_root)) return 0;
    if (cfg->upper_root[0] && path_matches_prefix(path, cfg->upper_root)) return 0;
    if (path_matches_prefix(path, "/proc") || path_matches_prefix(path, "/sys") ||
        path_matches_prefix(path, "/dev") || path_matches_prefix(path, "/data") ||
        path_matches_prefix(path, "/system") || path_matches_prefix(path, "/vendor") ||
        path_matches_prefix(path, "/apex") || path_matches_prefix(path, "/storage") ||
        path_matches_prefix(path, "/android")) {
        return 0;
    }

    /* /home/... -> persist_root/home/... when configured, else sysroot/home/... */
    if (path_matches_prefix(path, "/home")) {
        const char *base = cfg->persist_root[0] ? cfg->persist_root : cfg->sysroot;
        snprintf(out, cap, "%s%s", base, path);
        return 1;
    }

    static const char *guest_prefixes[] = {
        "/etc", "/usr", "/var", "/tmp", "/lib", "/lib64", "/bin", "/sbin", "/opt", NULL
    };
    int is_guest = 0;
    for (int i = 0; guest_prefixes[i]; i++) {
        if (path_matches_prefix(path, guest_prefixes[i])) {
            is_guest = 1;
            break;
        }
    }
    if (!is_guest) return 0;

    /* Check session_upper overlay if configured */
    if (cfg->upper_root[0]) {
        char up[PATH_MAX];
        snprintf(up, sizeof(up), "%s%s", cfg->upper_root, path);
        if (for_write || syscall(SYS_faccessat, AT_FDCWD, up, F_OK, 0) == 0) {
            snprintf(out, cap, "%s", up);
            return 1;
        }
    }

    snprintf(out, cap, "%s%s", cfg->sysroot, path);
    return 1;
}

static const char *gv_rewrite_tls(const char *path, char *buf, size_t cap, int for_write) {
    if (!g_gv_cfg.initialized) gv_init_config(&g_gv_cfg);
    if (gv_rewrite_path_with_cfg(&g_gv_cfg, path, buf, cap, for_write))
        return buf;
    return path;
}

/* ColorOS / OxygenOS security probe guard: never invoke kernel setresuid(*, 0, *) unprivileged */
static int gv_check_setresuid_safe(uid_t ruid, uid_t euid, uid_t suid,
                                   uid_t cur_euid, int *out_rc, int *out_errno) {
    if (ruid == (uid_t)-1 && euid == (uid_t)-1 && suid == (uid_t)-1) {
        *out_rc = 0;
        *out_errno = 0;
        return 1; /* handled safely as no-op */
    }
    if (cur_euid != 0 && (ruid == 0 || euid == 0 || suid == 0)) {
        *out_rc = -1;
        *out_errno = EPERM;
        return 1; /* blocked before touching ColorOS/OxygenOS kernel hook */
    }
    return 0; /* safe to pass to kernel */
}

static int gv_check_setresgid_safe(gid_t rgid, gid_t egid, gid_t sgid,
                                   gid_t cur_egid, int *out_rc, int *out_errno) {
    if (rgid == (gid_t)-1 && egid == (gid_t)-1 && sgid == (gid_t)-1) {
        *out_rc = 0;
        *out_errno = 0;
        return 1;
    }
    if (cur_egid != 0 && (rgid == 0 || egid == 0 || sgid == 0)) {
        *out_rc = -1;
        *out_errno = EPERM;
        return 1;
    }
    return 0;
}

/* Blocked-syscall classifier & translator used by both syscall() and unit tests */
typedef enum {
    GV_SYS_PASSTHROUGH = 0,
    GV_SYS_ENOSYS,
    GV_SYS_FACCESSAT2_TO_FACCESSAT,
    GV_SYS_OPENAT2_TO_OPENAT,
    GV_SYS_SETRESUID_BLOCKED,
    GV_SYS_SETRESUID_NOOP
} gv_syscall_action_t;

static gv_syscall_action_t gv_classify_syscall(long num, long a0, long a1, long a2,
                                               uid_t cur_euid) {
    switch (num) {
    case __NR_rseq:
    case __NR_futex_waitv:
    case __NR_close_range:
    case __NR_io_uring_setup:
    case __NR_io_uring_enter:
    case __NR_io_uring_register:
        return GV_SYS_ENOSYS;
    case __NR_faccessat2:
        return GV_SYS_FACCESSAT2_TO_FACCESSAT;
    case __NR_openat2:
        return GV_SYS_OPENAT2_TO_OPENAT;
    case SYS_setresuid: {
        int rc = 0, err = 0;
        if (gv_check_setresuid_safe((uid_t)a0, (uid_t)a1, (uid_t)a2, cur_euid, &rc, &err))
            return (rc == 0) ? GV_SYS_SETRESUID_NOOP : GV_SYS_SETRESUID_BLOCKED;
        return GV_SYS_PASSTHROUGH;
    }
    case SYS_setuid: {
        int rc = 0, err = 0;
        if (gv_check_setresuid_safe((uid_t)a0, (uid_t)a0, (uid_t)a0, cur_euid, &rc, &err))
            return (rc == 0) ? GV_SYS_SETRESUID_NOOP : GV_SYS_SETRESUID_BLOCKED;
        return GV_SYS_PASSTHROUGH;
    }
    case SYS_setreuid: {
        int rc = 0, err = 0;
        if (gv_check_setresuid_safe((uid_t)a0, (uid_t)a1, (uid_t)-1, cur_euid, &rc, &err))
            return (rc == 0) ? GV_SYS_SETRESUID_NOOP : GV_SYS_SETRESUID_BLOCKED;
        return GV_SYS_PASSTHROUGH;
    }
    default:
        return GV_SYS_PASSTHROUGH;
    }
}

static long gv_translate_openat2_flags(const gv_open_how_t *how, size_t size, int *out_flags,
                                       mode_t *out_mode) {
    if (!how || size < sizeof(gv_open_how_t)) return -EINVAL;
    int fl = (int)how->flags;
    if (how->resolve & RESOLVE_NO_SYMLINKS) fl |= O_NOFOLLOW;
    *out_flags = fl;
    *out_mode = (mode_t)how->mode;
    return 0;
}

#ifndef SUBSTRATE_UNIT_TEST

__attribute__((constructor))
static void gv_ctor(void) {
    gv_init_config(&g_gv_cfg);
}

static int gv_do_faccessat_compat(int dirfd, const char *path, int mode, int flags) {
    char buf[PATH_MAX];
    const char *rp = gv_rewrite_tls(path, buf, sizeof(buf), 0);
    if (flags == 0) {
        return (int)syscall(SYS_faccessat, dirfd, rp, mode, 0);
    }
    struct stat sb;
    int st_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0;
    if (syscall(SYS_newfstatat, dirfd, rp, &sb, st_flags) != 0) return -1;
    if (mode == F_OK) return 0;
    uid_t uid = (flags & AT_EACCESS) ? geteuid() : getuid();
    gid_t gid = (flags & AT_EACCESS) ? getegid() : getgid();
    if (uid == 0) {
        if ((mode & X_OK) && !(sb.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH))) {
            errno = EACCES;
            return -1;
        }
        return 0;
    }
    int shift = (uid == sb.st_uid) ? 6 : ((gid == sb.st_gid) ? 3 : 0);
    int perms = (int)((sb.st_mode >> shift) & 7);
    if ((perms & mode) == mode) return 0;
    errno = EACCES;
    return -1;
}

long syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a0 = va_arg(ap, long);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    va_end(ap);

    gv_syscall_action_t act = gv_classify_syscall(number, a0, a1, a2, geteuid());
    switch (act) {
    case GV_SYS_ENOSYS:
        errno = ENOSYS;
        return -1;
    case GV_SYS_SETRESUID_NOOP:
        return 0;
    case GV_SYS_SETRESUID_BLOCKED:
        errno = EPERM;
        return -1;
    case GV_SYS_FACCESSAT2_TO_FACCESSAT:
        return (long)gv_do_faccessat_compat((int)a0, (const char *)a1, (int)a2, (int)a3);
    case GV_SYS_OPENAT2_TO_OPENAT: {
        int fl = 0;
        mode_t mode = 0;
        long tr = gv_translate_openat2_flags((const gv_open_how_t *)a2, (size_t)a3, &fl, &mode);
        if (tr < 0) { errno = (int)(-tr); return -1; }
        char buf[PATH_MAX];
        const char *rp = gv_rewrite_tls((const char *)a1, buf, sizeof(buf),
                                        (fl & (O_CREAT | O_WRONLY | O_RDWR)) != 0);
        return (long)openat((int)a0, rp, fl, mode);
    }
    case GV_SYS_PASSTHROUGH:
    default:
        break;
    }

    if (number == SYS_setresgid || number == SYS_setgid || number == SYS_setregid) {
        gid_t rg = (gid_t)a0;
        gid_t eg = (number == SYS_setgid) ? (gid_t)a0 : (gid_t)a1;
        gid_t sg = (number == SYS_setgid) ? (gid_t)a0 : ((number == SYS_setregid) ? (gid_t)-1 : (gid_t)a2);
        int rc = 0, err = 0;
        if (gv_check_setresgid_safe(rg, eg, sg, getegid(), &rc, &err)) {
            if (rc < 0) errno = err;
            return rc;
        }
    }

    /* Call real glibc syscall via dlsym only when not recursing */
    typedef long (*real_syscall_fn)(long, ...);
    static real_syscall_fn real_sc = NULL;
    if (!real_sc) real_sc = (real_syscall_fn)dlsym(RTLD_NEXT, "syscall");
    if (real_sc) return real_sc(number, a0, a1, a2, a3, a4, a5);
    errno = ENOSYS;
    return -1;
}

int setresuid(uid_t ruid, uid_t euid, uid_t suid) {
    int rc = 0, err = 0;
    if (gv_check_setresuid_safe(ruid, euid, suid, geteuid(), &rc, &err)) {
        if (rc < 0) errno = err;
        return rc;
    }
    typedef int (*fn_t)(uid_t, uid_t, uid_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "setresuid");
    return real_fn ? real_fn(ruid, euid, suid) : (errno = EPERM, -1);
}

int setuid(uid_t uid) {
    int rc = 0, err = 0;
    if (gv_check_setresuid_safe(uid, uid, uid, geteuid(), &rc, &err)) {
        if (rc < 0) errno = err;
        return rc;
    }
    typedef int (*fn_t)(uid_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "setuid");
    return real_fn ? real_fn(uid) : (errno = EPERM, -1);
}

int setreuid(uid_t ruid, uid_t euid) {
    int rc = 0, err = 0;
    if (gv_check_setresuid_safe(ruid, euid, (uid_t)-1, geteuid(), &rc, &err)) {
        if (rc < 0) errno = err;
        return rc;
    }
    typedef int (*fn_t)(uid_t, uid_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "setreuid");
    return real_fn ? real_fn(ruid, euid) : (errno = EPERM, -1);
}

int setresgid(gid_t rgid, gid_t egid, gid_t sgid) {
    int rc = 0, err = 0;
    if (gv_check_setresgid_safe(rgid, egid, sgid, getegid(), &rc, &err)) {
        if (rc < 0) errno = err;
        return rc;
    }
    typedef int (*fn_t)(gid_t, gid_t, gid_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "setresgid");
    return real_fn ? real_fn(rgid, egid, sgid) : (errno = EPERM, -1);
}

int close_range(unsigned int first, unsigned int last, unsigned int flags) {
    (void)first; (void)last; (void)flags;
    errno = ENOSYS;
    return -1;
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    typedef int (*fn_t)(int, const char *, int, ...);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "openat");
    if (!real_fn) { errno = ENOSYS; return -1; }
    if (tls_gv_depth > 0) return real_fn(dirfd, pathname, flags, mode);

    tls_gv_depth++;
    char buf[PATH_MAX];
    const char *rp = ((uintptr_t)pathname != 0 && (dirfd == AT_FDCWD || pathname[0] == '/'))
                     ? gv_rewrite_tls(pathname, buf, sizeof(buf),
                                      (flags & (O_CREAT | O_WRONLY | O_RDWR)) != 0)
                     : pathname;
    int rc = real_fn(dirfd, rp, flags, mode);
    tls_gv_depth--;
    return rc;
}

int open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return openat(AT_FDCWD, pathname, flags, mode);
}

int open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return openat(AT_FDCWD, pathname, flags, mode);
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return openat(dirfd, pathname, flags, mode);
}

FILE *fopen(const char *pathname, const char *mode) {
    typedef FILE *(*fn_t)(const char *, const char *);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "fopen");
    if (!real_fn) return NULL;
    if (tls_gv_depth > 0) return real_fn(pathname, mode);

    tls_gv_depth++;
    int wr = (mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'))) ? 1 : 0;
    char buf[PATH_MAX];
    const char *rp = gv_rewrite_tls(pathname, buf, sizeof(buf), wr);
    FILE *f = real_fn(rp, mode);
    tls_gv_depth--;
    return f;
}

FILE *fopen64(const char *pathname, const char *mode) {
    return fopen(pathname, mode);
}

DIR *opendir(const char *name) {
    typedef DIR *(*fn_t)(const char *);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "opendir");
    if (!real_fn) return NULL;
    if (tls_gv_depth > 0) return real_fn(name);
    tls_gv_depth++;
    char buf[PATH_MAX];
    DIR *d = real_fn(gv_rewrite_tls(name, buf, sizeof(buf), 0));
    tls_gv_depth--;
    return d;
}

int access(const char *pathname, int mode) {
    return gv_do_faccessat_compat(AT_FDCWD, pathname, mode, 0);
}

int faccessat(int dirfd, const char *pathname, int mode, int flags) {
    return gv_do_faccessat_compat(dirfd, pathname, mode, flags);
}

int stat(const char *pathname, struct stat *statbuf) {
    typedef int (*fn_t)(int, const char *, struct stat *, int);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "fstatat");
    char buf[PATH_MAX];
    return real_fn ? real_fn(AT_FDCWD, gv_rewrite_tls(pathname, buf, sizeof(buf), 0), statbuf, 0) : -1;
}

int lstat(const char *pathname, struct stat *statbuf) {
    typedef int (*fn_t)(int, const char *, struct stat *, int);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "fstatat");
    char buf[PATH_MAX];
    return real_fn ? real_fn(AT_FDCWD, gv_rewrite_tls(pathname, buf, sizeof(buf), 0),
                             statbuf, AT_SYMLINK_NOFOLLOW) : -1;
}

int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    typedef int (*fn_t)(int, const char *, struct stat *, int);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "fstatat");
    if (!real_fn) return -1;
    if (tls_gv_depth > 0) return real_fn(dirfd, pathname, statbuf, flags);
    tls_gv_depth++;
    char buf[PATH_MAX];
    const char *rp = ((uintptr_t)pathname != 0 && (dirfd == AT_FDCWD || pathname[0] == '/'))
                     ? gv_rewrite_tls(pathname, buf, sizeof(buf), 0) : pathname;
    int rc = real_fn(dirfd, rp, statbuf, flags);
    tls_gv_depth--;
    return rc;
}

int mkdirat(int dirfd, const char *pathname, mode_t mode) {
    typedef int (*fn_t)(int, const char *, mode_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "mkdirat");
    char buf[PATH_MAX];
    const char *rp = gv_rewrite_tls(pathname, buf, sizeof(buf), 1);
    return real_fn ? real_fn(dirfd, rp, mode) : -1;
}

int mkdir(const char *pathname, mode_t mode) {
    return mkdirat(AT_FDCWD, pathname, mode);
}

int unlinkat(int dirfd, const char *pathname, int flags) {
    typedef int (*fn_t)(int, const char *, int);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "unlinkat");
    char buf[PATH_MAX];
    const char *rp = gv_rewrite_tls(pathname, buf, sizeof(buf), 1);
    return real_fn ? real_fn(dirfd, rp, flags) : -1;
}

int unlink(const char *pathname) {
    return unlinkat(AT_FDCWD, pathname, 0);
}

int rmdir(const char *pathname) {
    return unlinkat(AT_FDCWD, pathname, AT_REMOVEDIR);
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    typedef int (*fn_t)(int, const char *, int, const char *);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "renameat");
    char b1[PATH_MAX], b2[PATH_MAX];
    return real_fn ? real_fn(olddirfd, gv_rewrite_tls(oldpath, b1, sizeof(b1), 1),
                             newdirfd, gv_rewrite_tls(newpath, b2, sizeof(b2), 1)) : -1;
}

int rename(const char *oldpath, const char *newpath) {
    return renameat(AT_FDCWD, oldpath, AT_FDCWD, newpath);
}

ssize_t readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    typedef ssize_t (*fn_t)(int, const char *, char *, size_t);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "readlinkat");
    char pbuf[PATH_MAX];
    return real_fn ? real_fn(dirfd, gv_rewrite_tls(pathname, pbuf, sizeof(pbuf), 0), buf, bufsiz) : -1;
}

ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) {
    return readlinkat(AT_FDCWD, pathname, buf, bufsiz);
}

int chdir(const char *path) {
    typedef int (*fn_t)(const char *);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "chdir");
    char pbuf[PATH_MAX];
    return real_fn ? real_fn(gv_rewrite_tls(path, pbuf, sizeof(pbuf), 0)) : -1;
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    typedef int (*fn_t)(const char *, char *const [], char *const []);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "execve");
    char pbuf[PATH_MAX];
    return real_fn ? real_fn(gv_rewrite_tls(pathname, pbuf, sizeof(pbuf), 0), argv, envp) : -1;
}

void *dlopen(const char *filename, int flags) {
    typedef void *(*fn_t)(const char *, int);
    static fn_t real_fn = NULL;
    if (!real_fn) real_fn = (fn_t)dlsym(RTLD_NEXT, "dlopen");
    if (!real_fn) return NULL;
    if (!filename || tls_gv_depth > 0) return real_fn(filename, flags);
    tls_gv_depth++;
    char pbuf[PATH_MAX];
    void *h = real_fn(gv_rewrite_tls(filename, pbuf, sizeof(pbuf), 0), flags);
    tls_gv_depth--;
    return h;
}
#endif /* SUBSTRATE_UNIT_TEST */
