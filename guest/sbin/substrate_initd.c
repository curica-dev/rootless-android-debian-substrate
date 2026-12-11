/*
 * guest/sbin/substrate_initd.c — Static C11 PID-2 Consolidated Supervisor
 *
 * Consolidates into a single mlockall'd SKAS0 process pinned on vCPU 0 (SCHED_FIFO 50):
 *  - cgroup v2 hierarchy (critical.slice, apps.slice, batch.slice, 65% leaf .scopes)
 *  - MGLRU working-set protection (0x0007, 500/1000/1500 ms)
 *  - 3-stage epoll(EPOLLPRI) PSI governor (50ms/150ms/80ms)
 *  - /run/substrate-initd.sock AF_UNIX SOCK_DGRAM protocol:
 *    KILL_FOCUSED, KILL_HEAVIEST, KILL_SCOPE, LIST_SCOPES, FOCUS,
 *    SCREEN_OFF, SCREEN_ON, APT_SYNC, PIVOT_SESSION, ENSURE_SCOPE
 *  - 1 Hz /run/substrate-fuse.hb watchdog (5s stall abort + <200ms android-bridge-fs respawn)
 *  - Dual-layer settings sync thread (/android/settings/<key> + CLOCK_BOOTTIME resync)
 *  - 15-min flock(LOCK_SH|LOCK_NB) dpkg-safe 16 MB/s IO-PSI-aware BLAKE3-256 A/B sysdelta + fstrim
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef FITRIM
struct fstrim_range {
    uint64_t start;
    uint64_t len;
    uint64_t minlen;
};
#define FITRIM _IOWR('X', 121, struct fstrim_range)
#endif

#define SUBSTRATE_DEFAULT_CG_ROOT      "/sys/fs/cgroup"
#define SUBSTRATE_DEFAULT_LRU_ROOT     "/sys/kernel/mm/lru_gen"
#define SUBSTRATE_DEFAULT_FUSE_CONN    "/sys/fs/fuse/connections"
#define SUBSTRATE_DEFAULT_FUSE_HB      "/run/substrate-fuse.hb"
#define SUBSTRATE_DEFAULT_INITD_SOCK   "/run/substrate-initd.sock"
#define SUBSTRATE_DEFAULT_ANDROID_ROOT "/android"
#define SUBSTRATE_DEFAULT_PERSIST_ROOT "/persist"
#define SUBSTRATE_DEFAULT_RW_ROOT      "/.substrate/rw"
#define SUBSTRATE_DEFAULT_RO_ROOT      "/.substrate/ro"
#define SUBSTRATE_DEFAULT_DPKG_DIR     "/var/lib/dpkg"
#define SUBSTRATE_DEFAULT_ETC_DIR      "/etc"
#define SUBSTRATE_DEFAULT_PROC_ROOT    "/proc"
#define SUBSTRATE_DEFAULT_AUDIO_Q_FILE "/run/substrate-audio.quantum"
#define SUBSTRATE_SYSDELTA_PACE_BPS    (16ULL * 1024ULL * 1024ULL)

/* =========================================================================
 * Compact Self-Contained BLAKE3-256 Implementation (Official Spec)
 * ========================================================================= */

#define B3_OUT_LEN   32
#define B3_KEY_LEN   32
#define B3_BLOCK_LEN 64
#define B3_CHUNK_LEN 1024
#define B3_MAX_DEPTH 54

enum {
    B3_CHUNK_START = 1U << 0,
    B3_CHUNK_END   = 1U << 1,
    B3_PARENT      = 1U << 2,
    B3_ROOT        = 1U << 3
};

static const uint32_t B3_IV[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

static const uint8_t B3_MSG_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static inline uint32_t b3_rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t b3_load32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void b3_store32(uint8_t *p, uint32_t w) {
    p[0] = (uint8_t)(w & 0xFFU);
    p[1] = (uint8_t)((w >> 8) & 0xFFU);
    p[2] = (uint8_t)((w >> 16) & 0xFFU);
    p[3] = (uint8_t)((w >> 24) & 0xFFU);
}

static void b3_g(uint32_t s[16], size_t a, size_t b, size_t c, size_t d,
                 uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx;
    s[d] = b3_rotr32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr32(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my;
    s[d] = b3_rotr32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr32(s[b] ^ s[c], 7);
}

static void b3_round(uint32_t s[16], const uint32_t m[16]) {
    b3_g(s, 0, 4,  8, 12, m[0],  m[1]);
    b3_g(s, 1, 5,  9, 13, m[2],  m[3]);
    b3_g(s, 2, 6, 10, 14, m[4],  m[5]);
    b3_g(s, 3, 7, 11, 15, m[6],  m[7]);
    b3_g(s, 0, 5, 10, 15, m[8],  m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7,  8, 13, m[12], m[13]);
    b3_g(s, 3, 4,  9, 14, m[14], m[15]);
}

static void b3_compress(const uint32_t cv[8], const uint8_t block[B3_BLOCK_LEN],
                        uint8_t block_len, uint64_t counter, uint8_t flags,
                        uint32_t out[16]) {
    uint32_t m[16];
    for (size_t i = 0; i < 16; i++) m[i] = b3_load32(block + i * 4);

    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        (uint32_t)counter, (uint32_t)(counter >> 32),
        (uint32_t)block_len, (uint32_t)flags
    };

    for (int r = 0; r < 7; r++) {
        b3_round(s, m);
        if (r < 6) {
            uint32_t perm[16];
            for (size_t i = 0; i < 16; i++) perm[i] = m[B3_MSG_PERM[i]];
            memcpy(m, perm, sizeof(m));
        }
    }

    for (size_t i = 0; i < 8; i++) {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    memcpy(out, s, sizeof(s));
}

typedef struct {
    uint32_t cv[8];
    uint64_t chunk_counter;
    uint8_t  buf[B3_BLOCK_LEN];
    uint8_t  buf_len;
    uint8_t  blocks_compressed;
    uint8_t  flags;
} b3_chunk_state_t;

typedef struct {
    uint32_t key[8];
    b3_chunk_state_t chunk;
    uint8_t  cv_stack_len;
    uint8_t  cv_stack[B3_MAX_DEPTH * B3_OUT_LEN];
} b3_hasher_t;

typedef struct {
    uint32_t input_cv[8];
    uint64_t counter;
    uint8_t  block[B3_BLOCK_LEN];
    uint8_t  block_len;
    uint8_t  flags;
} b3_output_t;

static void b3_chunk_init(b3_chunk_state_t *cs, const uint32_t key[8], uint64_t ctr) {
    memcpy(cs->cv, key, 32);
    cs->chunk_counter = ctr;
    memset(cs->buf, 0, sizeof(cs->buf));
    cs->buf_len = 0;
    cs->blocks_compressed = 0;
    cs->flags = 0;
}

static size_t b3_chunk_len(const b3_chunk_state_t *cs) {
    return (size_t)B3_BLOCK_LEN * cs->blocks_compressed + cs->buf_len;
}

static void b3_chunk_update(b3_chunk_state_t *cs, const uint8_t *in, size_t len) {
    while (len > 0) {
        if (cs->buf_len == B3_BLOCK_LEN) {
            uint32_t out[16];
            uint8_t fl = cs->flags | (cs->blocks_compressed == 0 ? B3_CHUNK_START : 0);
            b3_compress(cs->cv, cs->buf, B3_BLOCK_LEN, cs->chunk_counter, fl, out);
            memcpy(cs->cv, out, 32);
            cs->blocks_compressed++;
            memset(cs->buf, 0, sizeof(cs->buf));
            cs->buf_len = 0;
        }
        size_t take = B3_BLOCK_LEN - cs->buf_len;
        if (take > len) take = len;
        memcpy(cs->buf + cs->buf_len, in, take);
        cs->buf_len += (uint8_t)take;
        in += take;
        len -= take;
    }
}

static b3_output_t b3_chunk_output(const b3_chunk_state_t *cs) {
    b3_output_t o;
    memcpy(o.input_cv, cs->cv, 32);
    memcpy(o.block, cs->buf, B3_BLOCK_LEN);
    o.block_len = cs->buf_len;
    o.counter = cs->chunk_counter;
    o.flags = cs->flags | (cs->blocks_compressed == 0 ? B3_CHUNK_START : 0) | B3_CHUNK_END;
    return o;
}

static b3_output_t b3_parent_output(const uint8_t left[32], const uint8_t right[32],
                                    const uint32_t key[8], uint8_t flags) {
    b3_output_t o;
    memcpy(o.input_cv, key, 32);
    memcpy(o.block, left, 32);
    memcpy(o.block + 32, right, 32);
    o.block_len = B3_BLOCK_LEN;
    o.counter = 0;
    o.flags = flags | B3_PARENT;
    return o;
}

static void b3_output_chaining_val(const b3_output_t *o, uint8_t cv_out[32]) {
    uint32_t words[16];
    b3_compress(o->input_cv, o->block, o->block_len, o->counter, o->flags, words);
    for (size_t i = 0; i < 8; i++) b3_store32(cv_out + i * 4, words[i]);
}

static void b3_output_root(const b3_output_t *o, uint8_t out[32]) {
    uint32_t words[16];
    b3_compress(o->input_cv, o->block, o->block_len, 0, o->flags | B3_ROOT, words);
    for (size_t i = 0; i < 8; i++) b3_store32(out + i * 4, words[i]);
}

static void b3_push_cv(b3_hasher_t *h, const uint8_t new_cv[32], uint64_t total_chunks) {
    uint8_t cur[32];
    memcpy(cur, new_cv, 32);
    while ((total_chunks & 1ULL) == 0 && h->cv_stack_len > 0) {
        h->cv_stack_len--;
        const uint8_t *left = h->cv_stack + (size_t)h->cv_stack_len * 32;
        b3_output_t po = b3_parent_output(left, cur, h->key, 0);
        b3_output_chaining_val(&po, cur);
        total_chunks >>= 1;
    }
    if (h->cv_stack_len < B3_MAX_DEPTH) {
        memcpy(h->cv_stack + (size_t)h->cv_stack_len * 32, cur, 32);
        h->cv_stack_len++;
    }
}

static void b3_hasher_init(b3_hasher_t *h) {
    memcpy(h->key, B3_IV, sizeof(h->key));
    b3_chunk_init(&h->chunk, h->key, 0);
    h->cv_stack_len = 0;
}

static void b3_hasher_update(b3_hasher_t *h, const void *input, size_t len) {
    const uint8_t *in = (const uint8_t *)input;
    while (len > 0) {
        if (b3_chunk_len(&h->chunk) == B3_CHUNK_LEN) {
            b3_output_t co = b3_chunk_output(&h->chunk);
            uint8_t cv[32];
            b3_output_chaining_val(&co, cv);
            uint64_t total = h->chunk.chunk_counter + 1ULL;
            b3_push_cv(h, cv, total);
            b3_chunk_init(&h->chunk, h->key, total);
        }
        size_t want = B3_CHUNK_LEN - b3_chunk_len(&h->chunk);
        if (want > len) want = len;
        b3_chunk_update(&h->chunk, in, want);
        in += want;
        len -= want;
    }
}

static void b3_hasher_final(const b3_hasher_t *h, uint8_t out[32]) {
    b3_output_t cur = b3_chunk_output(&h->chunk);
    size_t remaining = h->cv_stack_len;
    while (remaining > 0) {
        remaining--;
        uint8_t right_cv[32];
        b3_output_chaining_val(&cur, right_cv);
        const uint8_t *left = h->cv_stack + remaining * 32;
        cur = b3_parent_output(left, right_cv, h->key, 0);
    }
    b3_output_root(&cur, out);
}

static void blake3_hash_bytes(const void *data, size_t len, uint8_t out[32]) {
    b3_hasher_t h;
    b3_hasher_init(&h);
    b3_hasher_update(&h, data, len);
    b3_hasher_final(&h, out);
}

static int blake3_hash_file(const char *path, uint8_t out[32]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    b3_hasher_t h;
    b3_hasher_init(&h);
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        b3_hasher_update(&h, buf, (size_t)n);
    }
    close(fd);
    b3_hasher_final(&h, out);
    return 0;
}

static void hex_encode_32(const uint8_t in[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2]     = hx[(in[i] >> 4) & 0xFU];
        out[i * 2 + 1] = hx[in[i] & 0xFU];
    }
    out[64] = '\0';
}

/* =========================================================================
 * Supervisor Runtime Context (Testable + Production)
 * ========================================================================= */

typedef struct {
    char cg_root[PATH_MAX];
    char cg_critical[PATH_MAX];
    char cg_apps[PATH_MAX];
    char cg_batch[PATH_MAX];
    char lru_root[PATH_MAX];
    char fuse_conn_dir[PATH_MAX];
    char fuse_hb_file[PATH_MAX];
    char initd_sock[PATH_MAX];
    char android_root[PATH_MAX];
    char persist_root[PATH_MAX];
    char rw_root[PATH_MAX];
    char ro_root[PATH_MAX];
    char dpkg_dir[PATH_MAX];
    char etc_dir[PATH_MAX];
    char proc_root[PATH_MAX];
    char audio_q_file[PATH_MAX];
    char fuse_bin[PATH_MAX];

    unsigned long mem_mb;
    unsigned long crit_min_mb;
    unsigned long apps_max_mb;
    unsigned long leaf_max_bytes;
    unsigned long leaf_high_bytes;
    unsigned long mglru_min_ttl_ms;

    pthread_mutex_t mu;
    char focused_scope[128];
    uint64_t last_stage3_kill_ms;
    uint64_t last_psi_event_ms;
    int psi_stage1_active;
    int psi_stage2_active;
    int screen_off;
    int audio_quantum;

    /* Watchdog & child PID */
    pid_t fuse_pid;
    long long prev_fuse_hb;
    int fuse_stalled_ticks;
    uint64_t fuse_respawn_count;

    /* Settings & sysdelta sync state */
    pthread_mutex_t sync_mu;
    pthread_cond_t sync_cond;
    int sync_requested;
    int stop_threads;
    uint64_t sync_interval_sec;
    int sync_manual_only;
    uint64_t last_sync_epoch;
    uint64_t sync_completed_count;
    uint64_t sync_deferred_dpkg_count;
    char last_sync_slot[8];
    char last_sync_blake3[65];

    /* Dual-layer settings tracking */
    uint64_t settings_seq;
    char last_tz[128];
    char last_hostname[128];
    char last_locale[128];
    char last_proxy_hash[65];
    char last_ca_hash[65];
    char last_dns_hash[65];
    uint64_t last_boottime_delta_ns;

    /* Test/runtime hooks */
    int skip_mounts;
    int skip_fuse_spawn;
} substrate_initd_t;

static uint64_t initd_now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t initd_now_boottime_ns(void) {
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int initd_write_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        /* Try without O_CREAT for sysfs/cgroup pseudo-files */
        fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) return -errno;
    }
    size_t len = strlen(val);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, val + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static int initd_write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int err = (n < 0) ? -errno : 0;
    close(fd);
    return err;
}

static ssize_t initd_read_file(const char *path, char *buf, size_t cap) {
    if (!buf || cap == 0) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

static long long initd_read_ll(const char *path) {
    char buf[64];
    if (initd_read_file(path, buf, sizeof(buf)) <= 0) return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf) return -1;
    return v;
}

static void initd_mkdir_p(const char *dir, mode_t mode) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    size_t len = strlen(tmp);
    if (len == 0) return;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

static void substrate_initd_state_init(substrate_initd_t *st, unsigned long mem_mb) {
    memset(st, 0, sizeof(*st));
    snprintf(st->cg_root, sizeof(st->cg_root), "%s", SUBSTRATE_DEFAULT_CG_ROOT);
    snprintf(st->cg_critical, sizeof(st->cg_critical), "%s/critical.slice", SUBSTRATE_DEFAULT_CG_ROOT);
    snprintf(st->cg_apps, sizeof(st->cg_apps), "%s/apps.slice", SUBSTRATE_DEFAULT_CG_ROOT);
    snprintf(st->cg_batch, sizeof(st->cg_batch), "%s/batch.slice", SUBSTRATE_DEFAULT_CG_ROOT);
    snprintf(st->lru_root, sizeof(st->lru_root), "%s", SUBSTRATE_DEFAULT_LRU_ROOT);
    snprintf(st->fuse_conn_dir, sizeof(st->fuse_conn_dir), "%s", SUBSTRATE_DEFAULT_FUSE_CONN);
    snprintf(st->fuse_hb_file, sizeof(st->fuse_hb_file), "%s", SUBSTRATE_DEFAULT_FUSE_HB);
    snprintf(st->initd_sock, sizeof(st->initd_sock), "%s", SUBSTRATE_DEFAULT_INITD_SOCK);
    snprintf(st->android_root, sizeof(st->android_root), "%s", SUBSTRATE_DEFAULT_ANDROID_ROOT);
    snprintf(st->persist_root, sizeof(st->persist_root), "%s", SUBSTRATE_DEFAULT_PERSIST_ROOT);
    snprintf(st->rw_root, sizeof(st->rw_root), "%s", SUBSTRATE_DEFAULT_RW_ROOT);
    snprintf(st->ro_root, sizeof(st->ro_root), "%s", SUBSTRATE_DEFAULT_RO_ROOT);
    snprintf(st->dpkg_dir, sizeof(st->dpkg_dir), "%s", SUBSTRATE_DEFAULT_DPKG_DIR);
    snprintf(st->etc_dir, sizeof(st->etc_dir), "%s", SUBSTRATE_DEFAULT_ETC_DIR);
    snprintf(st->proc_root, sizeof(st->proc_root), "%s", SUBSTRATE_DEFAULT_PROC_ROOT);
    snprintf(st->audio_q_file, sizeof(st->audio_q_file), "%s", SUBSTRATE_DEFAULT_AUDIO_Q_FILE);
    snprintf(st->fuse_bin, sizeof(st->fuse_bin), "/usr/bin/android-bridge-fs");

    st->mem_mb = (mem_mb > 0) ? mem_mb : 1555UL;
    st->audio_quantum = 256;
    st->prev_fuse_hb = -1;
    st->fuse_pid = -1;
    st->sync_interval_sec = 900ULL; /* 15 minutes */
    pthread_mutex_init(&st->mu, NULL);
    pthread_mutex_init(&st->sync_mu, NULL);
    pthread_cond_init(&st->sync_cond, NULL);
}

static void substrate_initd_set_base_prefix(substrate_initd_t *st, const char *base) {
    snprintf(st->cg_root, sizeof(st->cg_root), "%s/sys/fs/cgroup", base);
    snprintf(st->cg_critical, sizeof(st->cg_critical), "%s/sys/fs/cgroup/critical.slice", base);
    snprintf(st->cg_apps, sizeof(st->cg_apps), "%s/sys/fs/cgroup/apps.slice", base);
    snprintf(st->cg_batch, sizeof(st->cg_batch), "%s/sys/fs/cgroup/batch.slice", base);
    snprintf(st->lru_root, sizeof(st->lru_root), "%s/sys/kernel/mm/lru_gen", base);
    snprintf(st->fuse_conn_dir, sizeof(st->fuse_conn_dir), "%s/sys/fs/fuse/connections", base);
    snprintf(st->fuse_hb_file, sizeof(st->fuse_hb_file), "%s/run/substrate-fuse.hb", base);
    snprintf(st->initd_sock, sizeof(st->initd_sock), "%s/run/substrate-initd.sock", base);
    snprintf(st->android_root, sizeof(st->android_root), "%s/android", base);
    snprintf(st->persist_root, sizeof(st->persist_root), "%s/persist", base);
    snprintf(st->rw_root, sizeof(st->rw_root), "%s/.substrate/rw", base);
    snprintf(st->ro_root, sizeof(st->ro_root), "%s/.substrate/ro", base);
    snprintf(st->dpkg_dir, sizeof(st->dpkg_dir), "%s/var/lib/dpkg", base);
    snprintf(st->etc_dir, sizeof(st->etc_dir), "%s/etc", base);
    snprintf(st->proc_root, sizeof(st->proc_root), "%s/proc", base);
    snprintf(st->audio_q_file, sizeof(st->audio_q_file), "%s/run/substrate-audio.quantum", base);
    st->skip_mounts = 1;
    st->skip_fuse_spawn = 1;
}

static int valid_scope_name(const char *s) {
    if (!s || s[0] == '\0' || strlen(s) >= 120) return 0;
    if (strchr(s, '/') != NULL || strstr(s, "..") != NULL) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && c != '.' && c != '-' && c != '_' && c != '@') return 0;
    }
    return 1;
}

static int substrate_dpkg_is_locked(const substrate_initd_t *st) {
    static const char *locks[2] = { "lock-frontend", "lock" };
    for (int i = 0; i < 2; i++) {
        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/%s", st->dpkg_dir, locks[i]);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int busy = (flock(fd, LOCK_SH | LOCK_NB) != 0);
        if (!busy) flock(fd, LOCK_UN);
        close(fd);
        if (busy) return 1;
    }
    return 0;
}

static void substrate_emit_power_ctl(const substrate_initd_t *st, const char *cmd) {
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/system/power_ctl", st->android_root);
    (void)initd_write_sysfs_str(p, cmd);
}

static void substrate_set_audio_quantum(substrate_initd_t *st, int quantum_frames) {
    int clamped = (quantum_frames > 256) ? 1024 : 256;
    st->audio_quantum = clamped;
    char qstr[16];
    snprintf(qstr, sizeof(qstr), "%d\n", clamped);
    (void)initd_write_str(st->audio_q_file, qstr);
}

static void substrate_init_cgroups_and_mglru(substrate_initd_t *st) {
    char path[PATH_MAX], buf[96];

    initd_mkdir_p(st->cg_root, 0755);
    initd_mkdir_p(st->cg_critical, 0755);
    initd_mkdir_p(st->cg_apps, 0755);
    initd_mkdir_p(st->cg_batch, 0755);
    initd_mkdir_p(st->lru_root, 0755);

    snprintf(path, sizeof(path), "%s/cgroup.subtree_control", st->cg_root);
    if (initd_write_str(path, "+memory +cpu +io +pids +freezer") < 0)
        (void)initd_write_str(path, "+memory +cpu +io +pids");

    snprintf(path, sizeof(path), "%s/cgroup.subtree_control", st->cg_apps);
    if (initd_write_str(path, "+memory +cpu +io +pids +freezer") < 0)
        (void)initd_write_str(path, "+memory +cpu +io +pids");

    unsigned long mem_mb = st->mem_mb;
    unsigned long crit_min_mb = (mem_mb <= 900UL)  ? 160UL :
                                (mem_mb <= 1300UL) ? 200UL :
                                (mem_mb <= 2000UL) ? 256UL :
                                (mem_mb <= 3300UL) ? 320UL : 384UL;
    unsigned long apps_max_mb = (mem_mb > crit_min_mb + 80UL) ? (mem_mb - crit_min_mb - 80UL) : 512UL;

    st->crit_min_mb = crit_min_mb;
    st->apps_max_mb = apps_max_mb;
    st->leaf_max_bytes = ((unsigned long long)apps_max_mb * 65ULL / 100ULL) * 1048576ULL;
    st->leaf_high_bytes = (st->leaf_max_bytes * 85ULL) / 100ULL;
    st->mglru_min_ttl_ms = (mem_mb <= 1300UL) ? 500UL : ((mem_mb <= 3300UL) ? 1000UL : 1500UL);

    snprintf(path, sizeof(path), "%s/memory.min", st->cg_critical);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)crit_min_mb * 1048576ULL);
    initd_write_str(path, buf);
    snprintf(path, sizeof(path), "%s/cpu.weight", st->cg_critical);
    initd_write_str(path, "1000");
    snprintf(path, sizeof(path), "%s/io.weight", st->cg_critical);
    initd_write_str(path, "1000");

    snprintf(path, sizeof(path), "%s/memory.high", st->cg_apps);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb * 88ULL / 100ULL) * 1048576ULL);
    initd_write_str(path, buf);
    snprintf(path, sizeof(path), "%s/memory.max", st->cg_apps);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)apps_max_mb * 1048576ULL);
    initd_write_str(path, buf);
    snprintf(path, sizeof(path), "%s/cpu.weight", st->cg_apps);
    initd_write_str(path, "250");

    snprintf(path, sizeof(path), "%s/memory.high", st->cg_batch);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb / 4UL) * 1048576ULL);
    initd_write_str(path, buf);
    snprintf(path, sizeof(path), "%s/cpu.weight", st->cg_batch);
    initd_write_str(path, "25");
    snprintf(path, sizeof(path), "%s/io.weight", st->cg_batch);
    initd_write_str(path, "50");
    snprintf(path, sizeof(path), "%s/cpu.max", st->cg_batch);
    initd_write_str(path, "40000 100000");
    snprintf(path, sizeof(path), "%s/io.max", st->cg_batch);
    {
        unsigned int maj = 254, min = 0;
        struct stat psb;
        if (stat(st->persist_root, &psb) == 0 && major(psb.st_dev) != 0) {
            maj = major(psb.st_dev);
            min = minor(psb.st_dev);
        } else if (stat("/", &psb) == 0 && major(psb.st_dev) != 0) {
            maj = major(psb.st_dev);
            min = minor(psb.st_dev);
        }
        snprintf(buf, sizeof(buf), "%u:%u rbps=16777216 wbps=16777216", maj, min);
        initd_write_str(path, buf);
    }

    /* Multi-Gen LRU working-set protection */
    snprintf(path, sizeof(path), "%s/enabled", st->lru_root);
    initd_write_str(path, "0x0007");
    snprintf(path, sizeof(path), "%s/min_ttl_ms", st->lru_root);
    snprintf(buf, sizeof(buf), "%lu", st->mglru_min_ttl_ms);
    initd_write_str(path, buf);
}

static int substrate_ensure_app_scope(const substrate_initd_t *st, const char *scope_name,
                                      int focused, pid_t attach_pid) {
    if (!valid_scope_name(scope_name)) return -EINVAL;
    char sdir[PATH_MAX], path[PATH_MAX], buf[64];
    snprintf(sdir, sizeof(sdir), "%s/%s", st->cg_apps, scope_name);
    mkdir(sdir, 0755);

    snprintf(path, sizeof(path), "%s/memory.max", sdir);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)st->leaf_max_bytes);
    initd_write_str(path, buf);

    snprintf(path, sizeof(path), "%s/memory.high", sdir);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)st->leaf_high_bytes);
    initd_write_str(path, buf);

    snprintf(path, sizeof(path), "%s/memory.low", sdir);
    initd_write_str(path, focused ? "134217728" : "0");

    snprintf(path, sizeof(path), "%s/cpu.weight", sdir);
    initd_write_str(path, focused ? "400" : "100");

    snprintf(path, sizeof(path), "%s/io.weight", sdir);
    initd_write_str(path, focused ? "400" : "100");

    snprintf(path, sizeof(path), "%s/cgroup.freeze", sdir);
    if (focused || access(path, F_OK) != 0) initd_write_str(path, "0");

    if (attach_pid > 0) {
        snprintf(path, sizeof(path), "%s/cgroup.procs", sdir);
        snprintf(buf, sizeof(buf), "%d", (int)attach_pid);
        initd_write_str(path, buf);
    }
    return 0;
}

static int scope_is_freeze_exempt(const char *scope_name, const char *focused) {
    if (focused && focused[0] && strcmp(scope_name, focused) == 0) return 1;
    if (strstr(scope_name, "audio") != NULL ||
        strstr(scope_name, "pipewire") != NULL ||
        strstr(scope_name, "ssh") != NULL ||
        strstr(scope_name, "fuse") != NULL)
        return 1;
    return 0;
}

static void substrate_kill_scope_native_pids(const substrate_initd_t *st, const char *sdir) {
    char ppath[PATH_MAX], buf[2048];
    snprintf(ppath, sizeof(ppath), "%s/cgroup.procs", sdir);
    if (initd_read_file(ppath, buf, sizeof(buf)) <= 0) return;
    char *save = NULL;
    for (char *tok = strtok_r(buf, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save)) {
        long pid = strtol(tok, NULL, 10);
        if (pid <= 0) continue;
        char nkill[PATH_MAX];
        snprintf(nkill, sizeof(nkill), "%s/native/jobs/%ld/kill", st->android_root, pid);
        if (access(nkill, F_OK) == 0) (void)initd_write_sysfs_str(nkill, "1");
    }
}

static int substrate_kill_app_scope(const substrate_initd_t *st, const char *scope_name) {
    if (!valid_scope_name(scope_name)) return -EINVAL;
    char sdir[PATH_MAX], kpath[PATH_MAX];
    snprintf(sdir, sizeof(sdir), "%s/%s", st->cg_apps, scope_name);
    struct stat sb;
    if (stat(sdir, &sb) != 0 || !S_ISDIR(sb.st_mode)) return -ENOENT;

    substrate_kill_scope_native_pids(st, sdir);
    snprintf(kpath, sizeof(kpath), "%s/cgroup.kill", sdir);
    int rc = initd_write_str(kpath, "1");
    substrate_emit_power_ctl(st, "balloon_punch_now");
    return rc;
}

static int substrate_kill_heaviest_scope(substrate_initd_t *st, int allow_focused,
                                         char *out_killed, size_t cap) {
    DIR *d = opendir(st->cg_apps);
    if (!d) return -ENOENT;

    char focused[128];
    pthread_mutex_lock(&st->mu);
    snprintf(focused, sizeof(focused), "%s", st->focused_scope);
    pthread_mutex_unlock(&st->mu);

    char best_name[128] = {0};
    long long best_bytes = -1;
    struct dirent *de;

    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char sdir[PATH_MAX];
        snprintf(sdir, sizeof(sdir), "%s/%s", st->cg_apps, de->d_name);
        struct stat sb;
        if (stat(sdir, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;
        if (!allow_focused && focused[0] != '\0' && strcmp(de->d_name, focused) == 0) continue;

        char cpath[PATH_MAX];
        snprintf(cpath, sizeof(cpath), "%s/memory.current", sdir);
        long long b = initd_read_ll(cpath);
        if (b < 0) b = 0;
        if (b > best_bytes) {
            best_bytes = b;
            snprintf(best_name, sizeof(best_name), "%s", de->d_name);
        }
    }
    closedir(d);

    if (best_name[0] == '\0' && !allow_focused && focused[0] != '\0')
        return substrate_kill_heaviest_scope(st, 1, out_killed, cap);
    if (best_name[0] == '\0') return -ESRCH;

    if (out_killed && cap > 0) snprintf(out_killed, cap, "%s", best_name);
    return substrate_kill_app_scope(st, best_name);
}

static int substrate_freeze_unfocused_scopes(substrate_initd_t *st, int freeze_val) {
    DIR *d = opendir(st->cg_apps);
    if (!d) return -ENOENT;

    char focused[128];
    pthread_mutex_lock(&st->mu);
    snprintf(focused, sizeof(focused), "%s", st->focused_scope);
    pthread_mutex_unlock(&st->mu);

    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char sdir[PATH_MAX];
        snprintf(sdir, sizeof(sdir), "%s/%s", st->cg_apps, de->d_name);
        struct stat sb;
        if (stat(sdir, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;
        if (freeze_val && scope_is_freeze_exempt(de->d_name, focused)) continue;
        char fpath[PATH_MAX];
        snprintf(fpath, sizeof(fpath), "%s/cgroup.freeze", sdir);
        if (initd_write_str(fpath, freeze_val ? "1" : "0") == 0) count++;
    }
    closedir(d);
    return count;
}

static int substrate_list_scopes_json(substrate_initd_t *st, char *out, size_t cap) {
    if (!out || cap < 4) return -EINVAL;
    DIR *d = opendir(st->cg_apps);
    if (!d) {
        snprintf(out, cap, "[]\n");
        return 0;
    }

    char focused[128];
    pthread_mutex_lock(&st->mu);
    snprintf(focused, sizeof(focused), "%s", st->focused_scope);
    pthread_mutex_unlock(&st->mu);

    size_t pos = 0;
    pos += (size_t)snprintf(out + pos, cap - pos, "[");
    int first = 1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char sdir[PATH_MAX];
        snprintf(sdir, sizeof(sdir), "%s/%s", st->cg_apps, de->d_name);
        struct stat sb;
        if (stat(sdir, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;

        char mpath[PATH_MAX], fpath[PATH_MAX];
        snprintf(mpath, sizeof(mpath), "%s/memory.current", sdir);
        snprintf(fpath, sizeof(fpath), "%s/cgroup.freeze", sdir);
        long long mem = initd_read_ll(mpath);
        if (mem < 0) mem = 0;
        long long frz = initd_read_ll(fpath);
        if (frz < 0) frz = 0;
        int is_foc = (focused[0] != '\0' && strcmp(de->d_name, focused) == 0) ? 1 : 0;

        char item[256];
        int ilen = snprintf(item, sizeof(item),
                            "%s{\"scope\":\"%s\",\"memory_bytes\":%lld,\"focused\":%s,\"frozen\":%s}",
                            first ? "" : ",", de->d_name, mem,
                            is_foc ? "true" : "false", frz ? "true" : "false");
        if (ilen > 0 && pos + (size_t)ilen + 4 < cap) {
            memcpy(out + pos, item, (size_t)ilen);
            pos += (size_t)ilen;
            first = 0;
        }
    }
    closedir(d);
    snprintf(out + pos, cap - pos, "]\n");
    return 0;
}

static void substrate_request_sysdelta_sync(substrate_initd_t *st) {
    pthread_mutex_lock(&st->sync_mu);
    st->sync_requested = 1;
    pthread_cond_signal(&st->sync_cond);
    pthread_mutex_unlock(&st->sync_mu);
}

static int substrate_handle_psi_stage(substrate_initd_t *st, int stage, uint64_t now_ms) {
    char path[PATH_MAX];
    st->last_psi_event_ms = now_ms;

    if (stage == 1) {
        st->psi_stage1_active = 1;
        snprintf(path, sizeof(path), "%s/cpu.max", st->cg_batch);
        initd_write_str(path, "20000 100000");

        snprintf(path, sizeof(path), "%s/sys/vm/drop_caches", st->proc_root);
        initd_write_str(path, "1");

        substrate_set_audio_quantum(st, 1024);
        if (!substrate_dpkg_is_locked(st)) substrate_request_sysdelta_sync(st);
        return 0;
    } else if (stage == 2) {
        st->psi_stage2_active = 1;
        snprintf(path, sizeof(path), "%s/memory.reclaim", st->cg_batch);
        initd_write_str(path, "33554432");
        snprintf(path, sizeof(path), "%s/memory.reclaim", st->cg_apps);
        initd_write_str(path, "33554432");
        (void)substrate_freeze_unfocused_scopes(st, 1);
        substrate_emit_power_ctl(st, "balloon_punch_now");
        return 0;
    } else if (stage == 3) {
        if (st->last_stage3_kill_ms != 0 && now_ms - st->last_stage3_kill_ms < 1000ULL)
            return -EAGAIN;
        char victim[128] = {0};
        int rc = substrate_kill_heaviest_scope(st, 0, victim, sizeof(victim));
        if (rc == 0) st->last_stage3_kill_ms = now_ms;
        return rc;
    }
    return -EINVAL;
}

static void substrate_psi_relax_if_idle(substrate_initd_t *st, uint64_t now_ms) {
    if (!st->psi_stage1_active && !st->psi_stage2_active) return;
    if (now_ms - st->last_psi_event_ms < 3000ULL) return;
    if (st->psi_stage1_active) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/cpu.max", st->cg_batch);
        initd_write_str(path, "40000 100000");
        substrate_set_audio_quantum(st, 256);
        st->psi_stage1_active = 0;
    }
    if (st->psi_stage2_active) {
        if (!st->screen_off) (void)substrate_freeze_unfocused_scopes(st, 0);
        st->psi_stage2_active = 0;
    }
}

static pid_t substrate_spawn_fuse_daemon(substrate_initd_t *st) {
    if (st->skip_fuse_spawn) {
        st->fuse_respawn_count++;
        return 0;
    }
    if (access(st->fuse_bin, X_OK) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char self_pid[16];
        snprintf(self_pid, sizeof(self_pid), "%d", getpid());
        char cg[PATH_MAX];
        snprintf(cg, sizeof(cg), "%s/cgroup.procs", st->cg_critical);
        initd_write_str(cg, self_pid);
        char *const argv[] = { st->fuse_bin, (char *)st->android_root, NULL };
        execv(st->fuse_bin, argv);
        _exit(127);
    }
    if (pid > 0) {
        st->fuse_pid = pid;
        st->fuse_respawn_count++;
    }
    return pid;
}

static int substrate_check_fuse_heartbeat(substrate_initd_t *st) {
    long long hb = initd_read_ll(st->fuse_hb_file);
    DIR *d = opendir(st->fuse_conn_dir);
    if (!d) return 0;

    int aborted = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char wpath[PATH_MAX], apath[PATH_MAX];
        snprintf(wpath, sizeof(wpath), "%s/%s/waiting", st->fuse_conn_dir, de->d_name);
        if (initd_read_ll(wpath) > 0 && hb >= 0 && hb == st->prev_fuse_hb) {
            if (++st->fuse_stalled_ticks >= 5) {
                snprintf(apath, sizeof(apath), "%s/%s/abort", st->fuse_conn_dir, de->d_name);
                initd_write_str(apath, "1");
                st->fuse_stalled_ticks = 0;
                aborted = 1;
                if (st->fuse_pid > 0) {
                    kill(st->fuse_pid, SIGKILL);
                    waitpid(st->fuse_pid, NULL, 0);
                    st->fuse_pid = -1;
                }
                (void)substrate_spawn_fuse_daemon(st);
            }
        } else {
            st->prev_fuse_hb = hb;
            st->fuse_stalled_ticks = 0;
        }
        break;
    }
    closedir(d);
    return aborted;
}

/* =========================================================================
 * Two-Lowerdir Authenticated Session Pivot (PIVOT_SESSION)
 * ========================================================================= */

static int substrate_pivot_session(substrate_initd_t *st) {
    char slot_a[PATH_MAX], cur_link[PATH_MAX], resolved_slot[PATH_MAX];
    char home_dir[PATH_MAX], apt_dir[PATH_MAX], apt_partial[PATH_MAX];
    char sess_upper[PATH_MAX], sess_work[PATH_MAX];
    snprintf(slot_a, sizeof(slot_a), "%s/sysdelta.a", st->persist_root);
    snprintf(cur_link, sizeof(cur_link), "%s/sysdelta.current", st->persist_root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", st->persist_root);
    snprintf(apt_dir, sizeof(apt_dir), "%s/apt-cache", st->persist_root);
    snprintf(apt_partial, sizeof(apt_partial), "%s/archives/partial", apt_dir);
    snprintf(sess_upper, sizeof(sess_upper), "%s/session_upper", st->rw_root);
    snprintf(sess_work, sizeof(sess_work), "%s/session_work", st->rw_root);

    initd_mkdir_p(slot_a, 0755);
    initd_mkdir_p(home_dir, 0755);
    initd_mkdir_p(apt_partial, 0755);
    initd_mkdir_p(sess_upper, 0755);
    initd_mkdir_p(sess_work, 0755);

    struct stat sb;
    if (lstat(cur_link, &sb) != 0) {
        if (symlink("sysdelta.a", cur_link) != 0 && errno != EEXIST) return -errno;
    }
    if (realpath(cur_link, resolved_slot) == NULL) {
        snprintf(resolved_slot, sizeof(resolved_slot), "%s", cur_link);
    }

    if (st->skip_mounts) {
        /* Test/sandbox validation mode: verify paths & overlay spec formation */
        return 0;
    }

    char newroot[PATH_MAX];
    snprintf(newroot, sizeof(newroot), "/.substrate/session_root");
    initd_mkdir_p(newroot, 0755);

    char ovl_opts[PATH_MAX * 2];
    snprintf(ovl_opts, sizeof(ovl_opts),
             "lowerdir=%s:%s,upperdir=%s,workdir=%s,xino=on",
             resolved_slot, st->ro_root, sess_upper, sess_work);
    if (mount("overlay", newroot, "overlay", MS_NOATIME, ovl_opts) != 0)
        return -errno;

    char dst[PATH_MAX];
    snprintf(dst, sizeof(dst), "%s/home", newroot);
    initd_mkdir_p(dst, 0755);
    (void)mount(home_dir, dst, NULL, MS_BIND, NULL);

    snprintf(dst, sizeof(dst), "%s/var/cache/apt", newroot);
    initd_mkdir_p(dst, 0755);
    (void)mount(apt_dir, dst, NULL, MS_BIND, NULL);

    snprintf(dst, sizeof(dst), "%s/.substrate/ro", newroot);
    initd_mkdir_p(dst, 0555);
    (void)mount(st->ro_root, dst, NULL, MS_MOVE, NULL);

    snprintf(dst, sizeof(dst), "%s/.substrate/rw", newroot);
    initd_mkdir_p(dst, 0700);
    (void)mount(st->rw_root, dst, NULL, MS_MOVE, NULL);

    snprintf(dst, sizeof(dst), "%s/var/log", newroot);
    initd_mkdir_p(dst, 0755);
    (void)mount("/var/log", dst, NULL, MS_MOVE, NULL);

    static const char *move_trees[] = { "proc", "sys", "dev", "run", "tmp", "android", "persist", NULL };
    for (int i = 0; move_trees[i]; i++) {
        char src[PATH_MAX];
        snprintf(src, sizeof(src), "/%s", move_trees[i]);
        snprintf(dst, sizeof(dst), "%s/%s", newroot, move_trees[i]);
        initd_mkdir_p(dst, 0755);
        (void)mount(src, dst, NULL, MS_MOVE, NULL);
    }

    if (chdir(newroot) == 0) {
        if (mount(".", "/", NULL, MS_MOVE, NULL) == 0) {
            if (chroot(".") == 0) (void)chdir("/");
        }
    }
    return 0;
}

/* =========================================================================
 * Control Socket Command Dispatcher
 * ========================================================================= */

static int substrate_process_control_cmd(substrate_initd_t *st, const char *raw_cmd,
                                         char *reply, size_t reply_cap) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s", raw_cmd ? raw_cmd : "");
    cmd[strcspn(cmd, "\r\n")] = '\0';
    snprintf(reply, reply_cap, "OK\n");

    if (strcmp(cmd, "KILL_FOCUSED") == 0) {
        char target[128] = {0};
        pthread_mutex_lock(&st->mu);
        snprintf(target, sizeof(target), "%s", st->focused_scope);
        pthread_mutex_unlock(&st->mu);
        int rc = (target[0] != '\0')
                 ? substrate_kill_app_scope(st, target)
                 : substrate_kill_heaviest_scope(st, 1, target, sizeof(target));
        if (rc == 0) snprintf(reply, reply_cap, "KILLED %s\n", target[0] ? target : "none");
        else snprintf(reply, reply_cap, "ERR %d\n", rc);
        return rc;
    } else if (strcmp(cmd, "KILL_HEAVIEST") == 0) {
        char target[128] = {0};
        int rc = substrate_kill_heaviest_scope(st, 0, target, sizeof(target));
        if (rc == 0) snprintf(reply, reply_cap, "KILLED %s\n", target[0] ? target : "none");
        else snprintf(reply, reply_cap, "ERR %d\n", rc);
        return rc;
    } else if (strncmp(cmd, "KILL_SCOPE ", 11) == 0) {
        const char *sc = cmd + 11;
        int rc = substrate_kill_app_scope(st, sc);
        if (rc == 0) snprintf(reply, reply_cap, "KILLED %s\n", sc);
        else snprintf(reply, reply_cap, "ERR %d\n", rc);
        return rc;
    } else if (strcmp(cmd, "LIST_SCOPES") == 0) {
        return substrate_list_scopes_json(st, reply, reply_cap);
    } else if (strncmp(cmd, "FOCUS ", 6) == 0) {
        const char *sc = cmd + 6;
        if (!valid_scope_name(sc)) {
            snprintf(reply, reply_cap, "ERR %d\n", -EINVAL);
            return -EINVAL;
        }
        pthread_mutex_lock(&st->mu);
        if (st->focused_scope[0] != '\0' && strcmp(st->focused_scope, sc) != 0)
            (void)substrate_ensure_app_scope(st, st->focused_scope, 0, 0);
        snprintf(st->focused_scope, sizeof(st->focused_scope), "%s", sc);
        pthread_mutex_unlock(&st->mu);
        (void)substrate_ensure_app_scope(st, sc, 1, 0);
        snprintf(reply, reply_cap, "OK\n");
        return 0;
    } else if (strncmp(cmd, "ENSURE_SCOPE ", 13) == 0) {
        char sc[128] = {0};
        long pid = 0;
        if (sscanf(cmd + 13, "%127s %ld", sc, &pid) < 1 || !valid_scope_name(sc)) {
            snprintf(reply, reply_cap, "ERR %d\n", -EINVAL);
            return -EINVAL;
        }
        int rc = substrate_ensure_app_scope(st, sc, 0, (pid_t)pid);
        snprintf(reply, reply_cap, (rc == 0) ? "OK\n" : "ERR %d\n", rc);
        return rc;
    } else if (strcmp(cmd, "SCREEN_OFF") == 0) {
        st->screen_off = 1;
        if (!substrate_dpkg_is_locked(st)) {
            char fpath[PATH_MAX];
            snprintf(fpath, sizeof(fpath), "%s/cgroup.freeze", st->cg_batch);
            initd_write_str(fpath, "1");
            (void)substrate_freeze_unfocused_scopes(st, 1);
        }
        if (!st->skip_mounts) sync();
        char dpath[PATH_MAX];
        snprintf(dpath, sizeof(dpath), "%s/sys/vm/drop_caches", st->proc_root);
        initd_write_str(dpath, "3");
        substrate_emit_power_ctl(st, "balloon_punch_now");
        snprintf(reply, reply_cap, "OK\n");
        return 0;
    } else if (strcmp(cmd, "SCREEN_ON") == 0) {
        st->screen_off = 0;
        char fpath[PATH_MAX];
        snprintf(fpath, sizeof(fpath), "%s/cgroup.freeze", st->cg_batch);
        initd_write_str(fpath, "0");
        if (!st->psi_stage2_active) (void)substrate_freeze_unfocused_scopes(st, 0);
        snprintf(reply, reply_cap, "OK\n");
        return 0;
    } else if (strcmp(cmd, "APT_SYNC") == 0) {
        int locked = substrate_dpkg_is_locked(st);
        substrate_request_sysdelta_sync(st);
        snprintf(reply, reply_cap, locked ? "OK DEFERRED\n" : "OK SYNC_QUEUED\n");
        return 0;
    } else if (strcmp(cmd, "PIVOT_SESSION") == 0) {
        int rc = substrate_pivot_session(st);
        if (rc == 0) {
            if (!st->skip_mounts && access("/usr/bin/workstation-shell", X_OK) == 0) {
                pid_t spid = fork();
                if (spid == 0) {
                    setenv("WAYLAND_DISPLAY", "wayland-0", 1);
                    setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
                    char *const wargv[] = { "/usr/bin/workstation-shell", NULL };
                    execv(wargv[0], wargv);
                    _exit(127);
                }
            }
            snprintf(reply, reply_cap, "OK\n");
        } else {
            snprintf(reply, reply_cap, "ERR %d\n", rc);
        }
        return rc;
    }

    snprintf(reply, reply_cap, "ERR %d\n", -EINVAL);
    return -EINVAL;
}

static void handle_control_dgram(substrate_initd_t *st, int sfd) {
    for (;;) {
        struct sockaddr_un peer;
        socklen_t plen = sizeof(peer);
        char cmd[256] = {0};
        char reply[4096] = {0};
        ssize_t n = recvfrom(sfd, cmd, sizeof(cmd) - 1, MSG_DONTWAIT,
                             (struct sockaddr *)&peer, &plen);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) continue;
        cmd[n] = '\0';
        (void)substrate_process_control_cmd(st, cmd, reply, sizeof(reply));
        if (plen > offsetof(struct sockaddr_un, sun_path)) {
            (void)sendto(sfd, reply, strlen(reply), MSG_DONTWAIT,
                         (struct sockaddr *)&peer, plen);
        }
    }
}

/* =========================================================================
 * 16 MB/s IO-PSI-Aware BLAKE3-256 A/B sysdelta + fstrim Engine
 * ========================================================================= */

static double read_io_psi_some_avg10(const substrate_initd_t *st) {
    char p[PATH_MAX], buf[512];
    snprintf(p, sizeof(p), "%s/pressure/io", st->proc_root);
    if (initd_read_file(p, buf, sizeof(buf)) <= 0) return 0.0;
    const char *hit = strstr(buf, "some ");
    if (!hit) return 0.0;
    const char *a10 = strstr(hit, "avg10=");
    if (!a10) return 0.0;
    return strtod(a10 + 6, NULL);
}

static int copy_file_paced(const substrate_initd_t *st, const char *src, const char *dst,
                           mode_t mode, uint64_t *bytes_window, uint64_t *window_start_ms) {
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return -errno;
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode & 07777);
    if (out_fd < 0) {
        int e = -errno;
        close(in_fd);
        return e;
    }

    uint8_t buf[65536];
    for (;;) {
        if (read_io_psi_some_avg10(st) > 10.0) {
            struct timespec pause_ts = { .tv_sec = 0, .tv_nsec = 100000000L }; /* 100 ms yield */
            nanosleep(&pause_ts, NULL);
        }
        ssize_t r = read(in_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(in_fd);
            close(out_fd);
            return e;
        }
        if (r == 0) break;

        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(out_fd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = -errno;
                close(in_fd);
                close(out_fd);
                return e;
            }
            off += (size_t)w;
        }

        *bytes_window += (uint64_t)r;
        uint64_t now = initd_now_mono_ms();
        uint64_t elapsed = (now >= *window_start_ms) ? (now - *window_start_ms) : 0ULL;
        uint64_t expected_ms = (*bytes_window * 1000ULL) / SUBSTRATE_SYSDELTA_PACE_BPS;
        if (expected_ms > elapsed && expected_ms - elapsed <= 2000ULL) {
            uint64_t wait_ms = expected_ms - elapsed;
            struct timespec ts = {
                .tv_sec = (time_t)(wait_ms / 1000ULL),
                .tv_nsec = (long)((wait_ms % 1000ULL) * 1000000ULL)
            };
            nanosleep(&ts, NULL);
        }
        if (elapsed >= 1000ULL) {
            *bytes_window = 0;
            *window_start_ms = initd_now_mono_ms();
        }
    }

    (void)fsync(out_fd);
    close(in_fd);
    close(out_fd);
    return 0;
}

static void rm_tree_recursive(const char *path) {
    struct stat sb;
    if (lstat(path, &sb) != 0) return;
    if (!S_ISDIR(sb.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char cp[PATH_MAX];
            snprintf(cp, sizeof(cp), "%s/%s", path, de->d_name);
            rm_tree_recursive(cp);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

static int stage_tree_recursive(const substrate_initd_t *st, const char *src_root,
                                const char *dst_root, const char *rel_prefix,
                                FILE *mf, b3_hasher_t *tree_hash,
                                uint64_t *bytes_window, uint64_t *window_start_ms) {
    DIR *d = opendir(src_root);
    if (!d) return (errno == ENOENT) ? 0 : -errno;
    initd_mkdir_p(dst_root, 0755);

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sp[PATH_MAX], dp[PATH_MAX], rp[PATH_MAX];
        snprintf(sp, sizeof(sp), "%s/%s", src_root, de->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst_root, de->d_name);
        snprintf(rp, sizeof(rp), "%s/%s", rel_prefix, de->d_name);

        struct stat sb;
        if (lstat(sp, &sb) != 0) continue;

        if (S_ISCHR(sb.st_mode) && major(sb.st_rdev) == 0 && minor(sb.st_rdev) == 0) {
            /* OverlayFS whiteout: delete shadowed file/directory from merged slot */
            rm_tree_recursive(dp);
            continue;
        }

        if (S_ISDIR(sb.st_mode)) {
            char opq[8] = {0};
            if (lgetxattr(sp, "trusted.overlay.opaque", opq, sizeof(opq)) > 0 && opq[0] == 'y') {
                rm_tree_recursive(dp);
            }
            stage_tree_recursive(st, sp, dp, rp, mf, tree_hash, bytes_window, window_start_ms);
        } else if (S_ISLNK(sb.st_mode)) {
            char target[PATH_MAX];
            ssize_t ln = readlink(sp, target, sizeof(target) - 1);
            if (ln >= 0) {
                target[ln] = '\0';
                unlink(dp);
                if (symlink(target, dp) == 0 && mf) {
                    uint8_t fh[32];
                    blake3_hash_bytes(target, (size_t)ln, fh);
                    char hx[65];
                    hex_encode_32(fh, hx);
                    fprintf(mf, "L %s %s\n", hx, rp);
                    b3_hasher_update(tree_hash, rp, strlen(rp));
                    b3_hasher_update(tree_hash, fh, 32);
                }
            }
        } else if (S_ISREG(sb.st_mode)) {
            if (copy_file_paced(st, sp, dp, sb.st_mode, bytes_window, window_start_ms) == 0 && mf) {
                uint8_t fh[32];
                if (blake3_hash_file(dp, fh) == 0) {
                    char hx[65];
                    hex_encode_32(fh, hx);
                    fprintf(mf, "F %s %llu %s\n", hx, (unsigned long long)sb.st_size, rp);
                    b3_hasher_update(tree_hash, rp, strlen(rp));
                    b3_hasher_update(tree_hash, fh, 32);
                }
            }
        }
    }
    closedir(d);
    return 0;
}

static void hash_merged_slot_tree(const char *root, const char *rel_prefix,
                                  FILE *mf, b3_hasher_t *tree_hash) {
    DIR *d = opendir(root);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[PATH_MAX], rp[PATH_MAX];
        snprintf(p, sizeof(p), "%s/%s", root, de->d_name);
        snprintf(rp, sizeof(rp), "%s/%s", rel_prefix, de->d_name);
        struct stat sb;
        if (lstat(p, &sb) != 0) continue;
        if (S_ISDIR(sb.st_mode)) {
            hash_merged_slot_tree(p, rp, mf, tree_hash);
        } else if (S_ISLNK(sb.st_mode)) {
            char target[PATH_MAX];
            ssize_t ln = readlink(p, target, sizeof(target) - 1);
            if (ln >= 0) {
                uint8_t fh[32];
                blake3_hash_bytes(target, (size_t)ln, fh);
                char hx[65];
                hex_encode_32(fh, hx);
                if (mf) fprintf(mf, "L %s %s\n", hx, rp);
                b3_hasher_update(tree_hash, rp, strlen(rp));
                b3_hasher_update(tree_hash, fh, 32);
            }
        } else if (S_ISREG(sb.st_mode)) {
            uint8_t fh[32];
            if (blake3_hash_file(p, fh) == 0) {
                char hx[65];
                hex_encode_32(fh, hx);
                if (mf) fprintf(mf, "F %s %llu %s\n", hx, (unsigned long long)sb.st_size, rp);
                b3_hasher_update(tree_hash, rp, strlen(rp));
                b3_hasher_update(tree_hash, fh, 32);
            }
        }
    }
    closedir(d);
}

static int substrate_run_sysdelta_sync(substrate_initd_t *st) {
    /* Step 1: Acquire non-blocking shared locks on both dpkg lock files */
    int lock_fds[2] = { -1, -1 };
    const char *lock_names[2] = { "lock-frontend", "lock" };
    for (int i = 0; i < 2; i++) {
        char lp[PATH_MAX];
        snprintf(lp, sizeof(lp), "%s/%s", st->dpkg_dir, lock_names[i]);
        int fd = open(lp, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
                close(fd);
                if (lock_fds[0] >= 0) { flock(lock_fds[0], LOCK_UN); close(lock_fds[0]); }
                st->sync_deferred_dpkg_count++;
                return -EWOULDBLOCK;
            }
            lock_fds[i] = fd;
        }
    }

    initd_mkdir_p(st->persist_root, 0755);

    /* Determine inactive A/B target slot and active previous slot */
    char cur_link[PATH_MAX], link_target[256] = {0};
    snprintf(cur_link, sizeof(cur_link), "%s/sysdelta.current", st->persist_root);
    ssize_t rl = readlink(cur_link, link_target, sizeof(link_target) - 1);
    int use_b = (rl > 0 && strstr(link_target, "sysdelta.a") != NULL) ? 1 : 0;
    const char *slot_name = use_b ? "sysdelta.b" : "sysdelta.a";
    const char *prev_name = use_b ? "sysdelta.a" : "sysdelta.b";

    char slot_dir[PATH_MAX], prev_dir[PATH_MAX], sess_upper[PATH_MAX], mf_path[PATH_MAX];
    snprintf(slot_dir, sizeof(slot_dir), "%s/%s", st->persist_root, slot_name);
    snprintf(prev_dir, sizeof(prev_dir), "%s/%s", st->persist_root, prev_name);
    snprintf(sess_upper, sizeof(sess_upper), "%s/session_upper", st->rw_root);
    snprintf(mf_path, sizeof(mf_path), "%s/.sysdelta.manifest.blake3", slot_dir);

    /* Reset inactive slot and clone previous active slot state first so prior layers never vanish */
    rm_tree_recursive(slot_dir);
    initd_mkdir_p(slot_dir, 0755);

    uint64_t bytes_window = 0;
    uint64_t window_start = initd_now_mono_ms();
    static const char *subdirs[3] = { "usr", "etc", "var" };
    struct stat psb;
    if (stat(prev_dir, &psb) == 0 && S_ISDIR(psb.st_mode)) {
        for (int i = 0; i < 3; i++) {
            char prev_sub[PATH_MAX], dst_sub[PATH_MAX], rel[32];
            snprintf(prev_sub, sizeof(prev_sub), "%s/%s", prev_dir, subdirs[i]);
            snprintf(dst_sub, sizeof(dst_sub), "%s/%s", slot_dir, subdirs[i]);
            snprintf(rel, sizeof(rel), "/%s", subdirs[i]);
            (void)stage_tree_recursive(st, prev_sub, dst_sub, rel, NULL, NULL,
                                       &bytes_window, &window_start);
        }
    }

    /* Overlay session_upper delta (including whiteouts & opaque directories) onto inactive slot */
    for (int i = 0; i < 3; i++) {
        char src_sub[PATH_MAX], dst_sub[PATH_MAX], rel[32];
        snprintf(src_sub, sizeof(src_sub), "%s/%s", sess_upper, subdirs[i]);
        snprintf(dst_sub, sizeof(dst_sub), "%s/%s", slot_dir, subdirs[i]);
        snprintf(rel, sizeof(rel), "/%s", subdirs[i]);
        (void)stage_tree_recursive(st, src_sub, dst_sub, rel, NULL, NULL,
                                   &bytes_window, &window_start);
    }

    FILE *mf = fopen(mf_path, "we");
    b3_hasher_t tree_hash;
    b3_hasher_init(&tree_hash);
    for (int i = 0; i < 3; i++) {
        char dst_sub[PATH_MAX], rel[32];
        snprintf(dst_sub, sizeof(dst_sub), "%s/%s", slot_dir, subdirs[i]);
        snprintf(rel, sizeof(rel), "/%s", subdirs[i]);
        hash_merged_slot_tree(dst_sub, rel, mf, &tree_hash);
    }

    uint8_t root_digest[32];
    b3_hasher_final(&tree_hash, root_digest);
    char root_hex[65];
    hex_encode_32(root_digest, root_hex);
    if (mf) {
        fprintf(mf, "ROOT %s\n", root_hex);
        fflush(mf);
        fsync(fileno(mf));
        fclose(mf);
    }

    /* Atomic A/B symlink swap */
    char next_link[PATH_MAX];
    snprintf(next_link, sizeof(next_link), "%s/sysdelta.current.next", st->persist_root);
    unlink(next_link);
    int swap_rc = 0;
    if (symlink(slot_name, next_link) == 0) {
        if (rename(next_link, cur_link) != 0) {
            swap_rc = -errno;
            unlink(next_link);
        }
    } else {
        swap_rc = -errno;
    }

    for (int i = 0; i < 2; i++) {
        if (lock_fds[i] >= 0) {
            flock(lock_fds[i], LOCK_UN);
            close(lock_fds[i]);
        }
    }

    if (swap_rc == 0) {
        snprintf(st->last_sync_slot, sizeof(st->last_sync_slot), "%s",
                 use_b ? "b" : "a");
        snprintf(st->last_sync_blake3, sizeof(st->last_sync_blake3), "%s", root_hex);
        st->last_sync_epoch = (uint64_t)time(NULL);
        st->sync_completed_count++;

        /* Batched fstrim -> ubd fallocate PUNCH_HOLE */
        if (!st->skip_mounts) {
            int pfd = open(st->persist_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pfd >= 0) {
                struct fstrim_range range = { .start = 0, .len = ~0ULL, .minlen = 4096 };
                (void)ioctl(pfd, FITRIM, &range);
                close(pfd);
            }
        }
    }
    return swap_rc;
}

static void *substrate_sync_thread(void *arg) {
    substrate_initd_t *st = (substrate_initd_t *)arg;
    char tpath[PATH_MAX], tidbuf[16];
    snprintf(tpath, sizeof(tpath), "%s/cgroup.threads", st->cg_batch);
    snprintf(tidbuf, sizeof(tidbuf), "%d", gettid());
    (void)initd_write_str(tpath, tidbuf);

    for (;;) {
        pthread_mutex_lock(&st->sync_mu);
        if (!st->sync_requested && !st->stop_threads) {
            if (st->sync_manual_only) {
                pthread_cond_wait(&st->sync_cond, &st->sync_mu);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += (time_t)(st->sync_interval_sec > 0 ? st->sync_interval_sec : 900ULL);
                pthread_cond_timedwait(&st->sync_cond, &st->sync_mu, &ts);
            }
        }
        int should_stop = st->stop_threads;
        st->sync_requested = 0;
        pthread_mutex_unlock(&st->sync_mu);

        if (should_stop) break;
        (void)substrate_run_sysdelta_sync(st);
    }
    return NULL;
}

/* =========================================================================
 * Dual-Layer Settings Worker Thread
 * ========================================================================= */

static int json_extract_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 0;
}

static int json_extract_int(const char *json, const char *key, int *out) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\r' || *p == '\n') p++;
    if (!isdigit((unsigned char)*p) && *p != '-') return -1;
    *out = (int)strtol(p, NULL, 10);
    return 0;
}

static void initd_run_cmd_quiet(const char *const argv[]) {
    if (!argv || !argv[0] || access(argv[0], X_OK) != 0) return;
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    if (p > 0) (void)waitpid(p, NULL, 0);
}

static void substrate_sync_settings_once(substrate_initd_t *st) {
    char p[PATH_MAX], buf[4096];

    /* 1. Hostname + /etc/hosts */
    snprintf(p, sizeof(p), "%s/settings/hostname", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        buf[strcspn(buf, "\r\n \t")] = '\0';
        if (buf[0] != '\0' && strcmp(buf, st->last_hostname) != 0) {
            snprintf(st->last_hostname, sizeof(st->last_hostname), "%s", buf);
            if (!st->skip_mounts) (void)sethostname(buf, strlen(buf));
            char hp[PATH_MAX], hostsp[PATH_MAX];
            snprintf(hp, sizeof(hp), "%s/hostname", st->etc_dir);
            snprintf(hostsp, sizeof(hostsp), "%s/hosts", st->etc_dir);
            char hline[160], hosts_txt[384];
            snprintf(hline, sizeof(hline), "%s\n", buf);
            snprintf(hosts_txt, sizeof(hosts_txt),
                     "127.0.0.1 localhost\n127.0.1.1 %s\n::1 localhost ip6-localhost\n", buf);
            initd_mkdir_p(st->etc_dir, 0755);
            (void)initd_write_str(hp, hline);
            (void)initd_write_str(hostsp, hosts_txt);
            st->settings_seq++;
        }
    }

    /* 2. Timezone */
    snprintf(p, sizeof(p), "%s/settings/datetime/timezone", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        buf[strcspn(buf, "\r\n \t")] = '\0';
        if (buf[0] != '\0' && strstr(buf, "..") == NULL && strcmp(buf, st->last_tz) != 0) {
            snprintf(st->last_tz, sizeof(st->last_tz), "%s", buf);
            char tzp[PATH_MAX], ltp[PATH_MAX], ztarget[PATH_MAX];
            snprintf(tzp, sizeof(tzp), "%s/timezone", st->etc_dir);
            snprintf(ltp, sizeof(ltp), "%s/localtime", st->etc_dir);
            snprintf(ztarget, sizeof(ztarget), "/usr/share/zoneinfo/%s", buf);
            char tzline[160];
            snprintf(tzline, sizeof(tzline), "%s\n", buf);
            (void)initd_write_str(tzp, tzline);
            if (!st->skip_mounts && access(ztarget, F_OK) == 0) {
                unlink(ltp);
                (void)symlink(ztarget, ltp);
            }
            st->settings_seq++;
        }
    }

    /* 3. Locale (LANG + lc.*), localedef & XKB */
    snprintf(p, sizeof(p), "%s/settings/locale.json", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        char lang[64] = {0}, lctime[64] = {0}, lcnum[64] = {0}, xkb[32] = {0}, var[32] = {0};
        if (json_extract_str(buf, "lang", lang, sizeof(lang)) == 0 &&
            lang[0] && strcmp(lang, st->last_locale) != 0) {
            snprintf(st->last_locale, sizeof(st->last_locale), "%s", lang);
            (void)json_extract_str(buf, "time", lctime, sizeof(lctime));
            (void)json_extract_str(buf, "numeric", lcnum, sizeof(lcnum));
            char lcp[PATH_MAX], lline[512];
            snprintf(lcp, sizeof(lcp), "%s/locale.conf", st->etc_dir);
            snprintf(lline, sizeof(lline), "LANG=%s\n%s%s%s%s%s%s",
                     lang,
                     lctime[0] ? "LC_TIME=" : "", lctime, lctime[0] ? "\n" : "",
                     lcnum[0] ? "LC_NUMERIC=" : "", lcnum, lcnum[0] ? "\n" : "");
            (void)initd_write_str(lcp, lline);
            if (!st->skip_mounts && access("/usr/sbin/locale-gen", X_OK) == 0) {
                const char *lg[] = { "/usr/sbin/locale-gen", lang, NULL };
                initd_run_cmd_quiet(lg);
            }
            if (json_extract_str(buf, "xkb_layout", xkb, sizeof(xkb)) == 0 && xkb[0]) {
                (void)json_extract_str(buf, "xkb_variant", var, sizeof(var));
                char kbdp[PATH_MAX], kbd[256];
                snprintf(kbdp, sizeof(kbdp), "%s/default/keyboard", st->etc_dir);
                char kbd_dir[PATH_MAX];
                snprintf(kbd_dir, sizeof(kbd_dir), "%s/default", st->etc_dir);
                initd_mkdir_p(kbd_dir, 0755);
                snprintf(kbd, sizeof(kbd), "XKBLAYOUT=\"%s\"\nXKBVARIANT=\"%s\"\n", xkb, var);
                (void)initd_write_str(kbdp, kbd);
            }
            st->settings_seq++;
        }
    }

    /* 4. Proxy (apt + /etc/environment) */
    snprintf(p, sizeof(p), "%s/settings/network/proxy.json", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        uint8_t digest[32];
        char hx[65];
        blake3_hash_bytes(buf, strlen(buf), digest);
        hex_encode_32(digest, hx);
        if (strcmp(hx, st->last_proxy_hash) != 0) {
            snprintf(st->last_proxy_hash, sizeof(st->last_proxy_hash), "%s", hx);
            char mode[32] = {0}, host[128] = {0};
            int port = 0;
            (void)json_extract_str(buf, "mode", mode, sizeof(mode));
            (void)json_extract_str(buf, "host", host, sizeof(host));
            (void)json_extract_int(buf, "port", &port);

            char apt_dir[PATH_MAX], apt_px[PATH_MAX], envp[PATH_MAX];
            snprintf(apt_dir, sizeof(apt_dir), "%s/apt/apt.conf.d", st->etc_dir);
            initd_mkdir_p(apt_dir, 0755);
            snprintf(apt_px, sizeof(apt_px), "%s/98-substrate-proxy", apt_dir);
            snprintf(envp, sizeof(envp), "%s/environment", st->etc_dir);
            if (strcmp(mode, "manual") == 0 && host[0] && port > 0) {
                char cfg[512], ecfg[512];
                snprintf(cfg, sizeof(cfg),
                         "Acquire::http::Proxy \"http://%s:%d\";\n"
                         "Acquire::https::Proxy \"http://%s:%d\";\n",
                         host, port, host, port);
                snprintf(ecfg, sizeof(ecfg),
                         "http_proxy=http://%s:%d\nhttps_proxy=http://%s:%d\nno_proxy=127.0.0.1,localhost\n",
                         host, port, host, port);
                (void)initd_write_str(apt_px, cfg);
                (void)initd_write_str(envp, ecfg);
            } else {
                unlink(apt_px);
                (void)initd_write_str(envp, "");
            }
            st->settings_seq++;
        }
    }

    /* 5. CA Certificates sync -> /usr/local/share/ca-certificates/ + update-ca-certificates */
    snprintf(p, sizeof(p), "%s/settings/security/ca_certs", st->android_root);
    DIR *cad = opendir(p);
    if (cad) {
        b3_hasher_t cah;
        b3_hasher_init(&cah);
        struct dirent *de;
        while ((de = readdir(cad)) != NULL) {
            if (de->d_name[0] == '.') continue;
            b3_hasher_update(&cah, de->d_name, strlen(de->d_name));
            b3_hasher_update(&cah, "\0", 1);
        }
        closedir(cad);
        uint8_t cd[32];
        char chx[65];
        b3_hasher_final(&cah, cd);
        hex_encode_32(cd, chx);
        if (strcmp(chx, st->last_ca_hash) != 0) {
            snprintf(st->last_ca_hash, sizeof(st->last_ca_hash), "%s", chx);
            if (!st->skip_mounts) {
                char dst_ca_dir[PATH_MAX];
                snprintf(dst_ca_dir, sizeof(dst_ca_dir), "/usr/local/share/ca-certificates/substrate");
                rm_tree_recursive(dst_ca_dir);
                initd_mkdir_p(dst_ca_dir, 0755);
                cad = opendir(p);
                if (cad) {
                    uint64_t bw = 0, ws = initd_now_mono_ms();
                    while ((de = readdir(cad)) != NULL) {
                        if (de->d_name[0] == '.') continue;
                        char sp[PATH_MAX], dp[PATH_MAX];
                        snprintf(sp, sizeof(sp), "%s/%s", p, de->d_name);
                        snprintf(dp, sizeof(dp), "%s/%s.crt", dst_ca_dir, de->d_name);
                        (void)copy_file_paced(st, sp, dp, 0644, &bw, &ws);
                    }
                    closedir(cad);
                }
                const char *uc[] = { "/usr/sbin/update-ca-certificates", "--fresh", NULL };
                initd_run_cmd_quiet(uc);
            }
            st->settings_seq++;
        }
    }

    /* 6. Network DNS & Port Forwarding config sync */
    snprintf(p, sizeof(p), "%s/net/dns.json", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        uint8_t dd[32];
        char dhx[65];
        blake3_hash_bytes(buf, strlen(buf), dd);
        hex_encode_32(dd, dhx);
        if (strcmp(dhx, st->last_dns_hash) != 0) {
            snprintf(st->last_dns_hash, sizeof(st->last_dns_hash), "%s", dhx);
            char mode[64] = {0};
            (void)json_extract_str(buf, "mode", mode, sizeof(mode));
            char rconf[PATH_MAX], dtxt[256];
            snprintf(rconf, sizeof(rconf), "%s/substrate-dns.mode", st->etc_dir);
            snprintf(dtxt, sizeof(dtxt), "%s\n", mode[0] ? mode : "parallel_dot");
            (void)initd_write_str(rconf, dtxt);
            st->settings_seq++;
        }
    }

    /* 7. Sync policy */
    snprintf(p, sizeof(p), "%s/settings/storage/sync_policy.json", st->android_root);
    if (initd_read_file(p, buf, sizeof(buf)) > 0) {
        int interval_min = 0;
        char mode[32] = {0};
        if (json_extract_int(buf, "interval_min", &interval_min) == 0 && interval_min > 0)
            st->sync_interval_sec = (uint64_t)interval_min * 60ULL;
        if (json_extract_str(buf, "mode", mode, sizeof(mode)) == 0)
            st->sync_manual_only = (strcmp(mode, "manual") == 0);
    }

    /* 8. CLOCK_BOOTTIME vs CLOCK_MONOTONIC doze wake delta detection */
    uint64_t bt = initd_now_boottime_ns();
    uint64_t mt = initd_now_mono_ms() * 1000000ULL;
    uint64_t delta = (bt > mt) ? (bt - mt) : 0ULL;
    if (st->last_boottime_delta_ns != 0 &&
        delta > st->last_boottime_delta_ns + 5000000000ULL) {
        /* Woke from >=5s deep sleep: touch /android/settings/datetime/auto_time resync */
        char ap[PATH_MAX];
        snprintf(ap, sizeof(ap), "%s/settings/datetime/auto_time", st->android_root);
        (void)initd_write_sysfs_str(ap, "1");
    }
    st->last_boottime_delta_ns = delta;
}

static void *substrate_settings_thread(void *arg) {
    substrate_initd_t *st = (substrate_initd_t *)arg;
    while (!st->stop_threads) {
        substrate_sync_settings_once(st);
        sleep(2);
    }
    return NULL;
}

/* =========================================================================
 * Main Supervisor Entry
 * ========================================================================= */

#ifndef SUBSTRATE_UNIT_TEST

static volatile sig_atomic_t g_term_requested = 0;
static volatile sig_atomic_t g_chld_pending = 0;

static void on_term_sig(int sig) {
    (void)sig;
    g_term_requested = 1;
}

static void on_chld_sig(int sig) {
    (void)sig;
    g_chld_pending = 1;
}

static unsigned long read_memtotal_mb(void) {
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return 1555UL;
    char key[64];
    unsigned long kb = 1592320UL;
    while (fscanf(f, "%63s %lu kB\n", key, &kb) == 2) {
        if (strcmp(key, "MemTotal:") == 0) break;
    }
    fclose(f);
    return (kb / 1024UL > 256UL) ? (kb / 1024UL) : 1555UL;
}

static int open_psi_trigger(const char *psi_path, const char *spec) {
    int fd = open(psi_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (write(fd, spec, strlen(spec) + 1) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term = { .sa_handler = on_term_sig };
    sigaction(SIGTERM, &sa_term, NULL);
    sigaction(SIGINT, &sa_term, NULL);
    struct sigaction sa_chld = { .sa_handler = on_chld_sig, .sa_flags = SA_RESTART | SA_NOCLDSTOP };
    sigaction(SIGCHLD, &sa_chld, NULL);

    (void)initd_write_sysfs_str("/proc/self/oom_score_adj", "-950");
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    struct sched_param sp = { .sched_priority = 50 };
    (void)sched_setscheduler(0, SCHED_FIFO, &sp);
    cpu_set_t vcpu0;
    CPU_ZERO(&vcpu0);
    CPU_SET(0, &vcpu0);
    (void)sched_setaffinity(0, sizeof(vcpu0), &vcpu0);

    substrate_initd_t st;
    substrate_initd_state_init(&st, read_memtotal_mb());
    substrate_init_cgroups_and_mglru(&st);

    char self_pid[16];
    snprintf(self_pid, sizeof(self_pid), "%d", getpid());
    char cprocs[PATH_MAX];
    snprintf(cprocs, sizeof(cprocs), "%s/cgroup.procs", st.cg_critical);
    (void)initd_write_str(cprocs, self_pid);

    (void)substrate_spawn_fuse_daemon(&st);
    (void)initd_write_sysfs_str("/dev/console", "SUBSTRATE_STAGE=4\n");

    initd_mkdir_p("/run/user/1000", 0700);
    initd_mkdir_p("/run/dbus", 0755);
    if (access("/usr/bin/dbus-daemon", X_OK) == 0) {
        const char *db_argv[] = { "/usr/bin/dbus-daemon", "--system", "--fork", "--nopidfile", NULL };
        initd_run_cmd_quiet(db_argv);
    }
    if (access("/usr/bin/pipewire", X_OK) == 0 && fork() == 0) {
        setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
        char *const pw_argv[] = { "/usr/bin/pipewire", NULL };
        execv(pw_argv[0], pw_argv);
        _exit(127);
    }
    if (access("/usr/bin/wireplumber", X_OK) == 0 && fork() == 0) {
        setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
        char *const wp_argv[] = { "/usr/bin/wireplumber", NULL };
        execv(wp_argv[0], wp_argv);
        _exit(127);
    }
    if (access("/usr/bin/phoc", X_OK) == 0) {
        if (fork() == 0) {
            setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
            setenv("WAYLAND_DISPLAY", "wayland-0", 1);
            char *const ph_argv[] = { "/usr/bin/phoc", "-C", "/etc/phosh/phoc.ini", NULL };
            execv(ph_argv[0], ph_argv);
            _exit(127);
        }
        for (int w = 0; w < 40 && access("/run/user/1000/wayland-0", F_OK) != 0; w++) {
            struct timespec wts = { .tv_sec = 0, .tv_nsec = 50000000L };
            nanosleep(&wts, NULL);
        }
    }
    if (access("/usr/bin/debian-greeter", X_OK) == 0 && fork() == 0) {
        setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
        setenv("WAYLAND_DISPLAY", "wayland-0", 1);
        char *const gr_argv[] = { "/usr/bin/debian-greeter", NULL };
        execv(gr_argv[0], gr_argv);
        _exit(127);
    }

    pthread_t th_settings, th_sync;
    pthread_create(&th_settings, NULL, substrate_settings_thread, &st);
    pthread_create(&th_sync, NULL, substrate_sync_thread, &st);

    int psi_s1 = open_psi_trigger("/proc/pressure/memory", "some 50000 1000000");
    int psi_s2 = open_psi_trigger("/proc/pressure/memory", "some 150000 1000000");
    int psi_s3 = open_psi_trigger("/proc/pressure/memory", "full 80000 1000000");

    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = { .it_interval = { 1, 0 }, .it_value = { 1, 0 } };
    timerfd_settime(tfd, 0, &its, NULL);

    unlink(st.initd_sock);
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", st.initd_sock);
    bind(sfd, (struct sockaddr *)&addr, sizeof(addr));
    chmod(st.initd_sock, 0660);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev;
    if (psi_s1 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 1 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s1, &ev); }
    if (psi_s2 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 2 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s2, &ev); }
    if (psi_s3 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 3 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s3, &ev); }
    if (tfd >= 0)    { ev = (struct epoll_event){ .events = EPOLLIN,  .data.u32 = 4 }; epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev); }
    if (sfd >= 0)    { ev = (struct epoll_event){ .events = EPOLLIN,  .data.u32 = 5 }; epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev); }

    struct epoll_event events[8];
    while (!g_term_requested) {
        if (g_chld_pending) {
            g_chld_pending = 0;
            int status = 0;
            pid_t dead;
            while ((dead = waitpid(-1, &status, WNOHANG)) > 0) {
                if (dead == st.fuse_pid) {
                    st.fuse_pid = -1;
                    struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L }; /* 50 ms < 200 ms */
                    nanosleep(&ts, NULL);
                    (void)substrate_spawn_fuse_daemon(&st);
                }
            }
        }

        int n = epoll_wait(ep, events, 8, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        uint64_t now = initd_now_mono_ms();
        for (int i = 0; i < n; i++) {
            switch (events[i].data.u32) {
            case 1:
                (void)substrate_handle_psi_stage(&st, 1, now);
                break;
            case 2:
                (void)substrate_handle_psi_stage(&st, 2, now);
                break;
            case 3:
                (void)substrate_handle_psi_stage(&st, 3, now);
                break;
            case 4: {
                uint64_t exp;
                while (read(tfd, &exp, sizeof(exp)) > 0) {}
                (void)substrate_check_fuse_heartbeat(&st);
                substrate_psi_relax_if_idle(&st, now);
                break;
            }
            case 5:
                handle_control_dgram(&st, sfd);
                break;
            }
        }
    }

    /* Clean shutdown: trigger final sysdelta checkpoint */
    (void)substrate_run_sysdelta_sync(&st);
    pthread_mutex_lock(&st.sync_mu);
    st.stop_threads = 1;
    pthread_cond_signal(&st.sync_cond);
    pthread_mutex_unlock(&st.sync_mu);
    pthread_join(th_sync, NULL);
    pthread_join(th_settings, NULL);

    if (ep >= 0) close(ep);
    if (sfd >= 0) { close(sfd); unlink(st.initd_sock); }
    if (tfd >= 0) close(tfd);
    if (psi_s1 >= 0) close(psi_s1);
    if (psi_s2 >= 0) close(psi_s2);
    if (psi_s3 >= 0) close(psi_s3);
    return 0;
}
#endif /* SUBSTRATE_UNIT_TEST */
