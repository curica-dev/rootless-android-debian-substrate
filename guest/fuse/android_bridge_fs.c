/*
 * guest/fuse/android_bridge_fs.c — Self-Contained Static C11 FUSE3 Engine
 *
 * Implements the Linux /dev/fuse kernel wire protocol directly against <linux/fuse.h>
 * (no external libfuse3.so dependency; compiles static musl aarch64 cleanly).
 *
 * Guarantees:
 *  - Exposes ALL 11 /android/<domain> trees (system, settings, native, apk, telephony,
 *    net, bluetooth, ui, hw, security, storage) with every node from references/08
 *  - Sets /sys/module/fuse/parameters/enable_uring = 1 + io_uring mount options
 *  - FOPEN_DIRECT_IO on all synthetic JSON/control nodes
 *  - FUSE_POLL + O_NONBLOCK 64 KB ring buffers for zero-thread-parking event streams
 *  - FUSE_PASSTHROUGH (FUSE_DEV_IOC_BACKING_OPEN, max_stack_depth=1) over /run/substrate-hostfs
 *  - 250 ms SO_RCVTIMEO AF_UNIX JSON-line ControlBus RPC client
 *  - 1 Hz /run/substrate-fuse.hb heartbeat + critical.slice / mlockall / oom_score_adj=-950
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fuse.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Linux 6.9+ / 7.x FUSE Passthrough & io_uring UAPI extensions (guarded for older headers) */
#ifndef FOPEN_PASSTHROUGH
#define FOPEN_PASSTHROUGH (1U << 7)
#endif
#ifndef FUSE_PASSTHROUGH
#define FUSE_PASSTHROUGH (1ULL << 37)
#endif
#ifndef FUSE_OVER_IO_URING
#define FUSE_OVER_IO_URING (1ULL << 41)
#endif
#ifndef FUSE_DEV_IOC_BACKING_OPEN
struct abfs_fuse_backing_map {
    int32_t fd;
    uint32_t flags;
    uint64_t padding;
};
#define FUSE_DEV_IOC_BACKING_OPEN  _IOW(FUSE_DEV_IOC_MAGIC, 1, struct abfs_fuse_backing_map)
#define FUSE_DEV_IOC_BACKING_CLOSE _IOW(FUSE_DEV_IOC_MAGIC, 2, uint32_t)
#else
typedef struct fuse_backing_map abfs_fuse_backing_map_t;
#endif
#ifdef FUSE_DEV_IOC_BACKING_OPEN
#ifndef abfs_fuse_backing_map_defined
typedef struct fuse_backing_map abfs_fuse_backing_map_local_t;
#endif
#endif

/* Wire-compatible fuse_init_out (64 bytes across Linux 5.x - 7.x) */
struct abfs_fuse_init_out {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint16_t max_pages;
    uint16_t map_alignment;
    uint32_t flags2;
    uint32_t max_stack_depth;
    uint16_t request_timeout;
    uint16_t unused[11];
};

/* Wire-compatible 16-byte fuse_open_out (Linux 6.9+ passthrough ABI without V2 64-bit) */
struct abfs_fuse_open_out {
    uint64_t fh;
    uint32_t open_flags;
    int32_t  backing_id;
};

#define ABFS_RING_CAP          65536U
#define ABFS_RPC_DEADLINE_MS   250
#define ABFS_MAX_CACHE_ENTRIES 128
#define ABFS_MAX_WORKERS       8
#define ABFS_BUF_SZ            (256U * 1024U)

#define ABFS_DEFAULT_MOUNT     "/android"
#define ABFS_DEFAULT_HOSTFS    "/run/substrate-hostfs"
#define ABFS_DEFAULT_CTRL_SOCK "/run/substrate-control.sock"
#define ABFS_DEFAULT_HB_FILE   "/run/substrate-fuse.hb"

/* =========================================================================
 * 64 KB O_NONBLOCK Ring Buffer (FUSE_POLL backing)
 * ========================================================================= */

typedef struct {
    pthread_mutex_t mu;
    uint8_t  buf[ABFS_RING_CAP];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    int      eof;
    uint64_t poll_kh;
    int      poll_armed;
    uint64_t dropped_bytes;
} abfs_ring64_t;

static void abfs_ring64_init(abfs_ring64_t *r) {
    pthread_mutex_init(&r->mu, NULL);
    r->head = 0;
    r->tail = 0;
    r->count = 0;
    r->eof = 0;
    r->poll_kh = 0;
    r->poll_armed = 0;
    r->dropped_bytes = 0;
}

static void abfs_ring64_destroy(abfs_ring64_t *r) {
    pthread_mutex_destroy(&r->mu);
}

static size_t abfs_ring64_avail(abfs_ring64_t *r) {
    pthread_mutex_lock(&r->mu);
    size_t c = r->count;
    pthread_mutex_unlock(&r->mu);
    return c;
}

/* Non-blocking producer write: drops oldest bytes if saturated so producers never stall */
static size_t abfs_ring64_write(abfs_ring64_t *r, const uint8_t *data, size_t len,
                                uint64_t *out_wakeup_kh) {
    if (out_wakeup_kh) *out_wakeup_kh = 0;
    if (!data || len == 0) return 0;

    pthread_mutex_lock(&r->mu);
    if (len >= ABFS_RING_CAP) {
        data += (len - ABFS_RING_CAP);
        len = ABFS_RING_CAP;
        r->head = 0;
        r->tail = 0;
        r->count = 0;
    } else if (r->count + len > ABFS_RING_CAP) {
        uint32_t drop = (uint32_t)(r->count + len - ABFS_RING_CAP);
        r->head = (r->head + drop) % ABFS_RING_CAP;
        r->count -= drop;
        r->dropped_bytes += drop;
    }

    uint32_t first = ABFS_RING_CAP - r->tail;
    if (first > len) first = (uint32_t)len;
    memcpy(r->buf + r->tail, data, first);
    if (len > first) memcpy(r->buf, data + first, len - first);
    r->tail = (uint32_t)((r->tail + len) % ABFS_RING_CAP);
    r->count += (uint32_t)len;

    if (r->poll_armed && out_wakeup_kh) {
        *out_wakeup_kh = r->poll_kh;
        r->poll_armed = 0;
    }
    pthread_mutex_unlock(&r->mu);
    return len;
}

static ssize_t abfs_ring64_read(abfs_ring64_t *r, uint8_t *out, size_t max_len) {
    if (!out || max_len == 0) return 0;
    pthread_mutex_lock(&r->mu);
    if (r->count == 0) {
        int is_eof = r->eof;
        pthread_mutex_unlock(&r->mu);
        return is_eof ? 0 : -EAGAIN;
    }
    uint32_t take = (max_len < r->count) ? (uint32_t)max_len : r->count;
    uint32_t first = ABFS_RING_CAP - r->head;
    if (first > take) first = take;
    memcpy(out, r->buf + r->head, first);
    if (take > first) memcpy(out + first, r->buf, take - first);
    r->head = (r->head + take) % ABFS_RING_CAP;
    r->count -= take;
    pthread_mutex_unlock(&r->mu);
    return (ssize_t)take;
}

static uint32_t abfs_ring64_poll(abfs_ring64_t *r, uint64_t kh, int schedule_notify) {
    pthread_mutex_lock(&r->mu);
    uint32_t rev = 0;
    if (r->count > 0) rev |= (POLLIN | POLLRDNORM);
    if (r->eof) rev |= POLLHUP;
    if (rev == 0 && schedule_notify && kh != 0) {
        r->poll_kh = kh;
        r->poll_armed = 1;
    }
    pthread_mutex_unlock(&r->mu);
    return rev;
}

/* =========================================================================
 * Base64 & JSON Utilities for ControlBus AF_UNIX RPC
 * ========================================================================= */

static const char B64_TBL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t abfs_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    size_t i = 0, o = 0;
    while (i < in_len && o + 5 <= out_cap) {
        uint32_t a = in[i++];
        uint32_t b = (i < in_len) ? in[i++] : 0;
        uint32_t c = (i < in_len) ? in[i++] : 0;
        size_t rem = in_len - (i - ((i > in_len) ? 0 : 0));
        (void)rem;
        uint32_t v = (a << 16) | (b << 8) | c;
        out[o++] = B64_TBL[(v >> 18) & 63U];
        out[o++] = B64_TBL[(v >> 12) & 63U];
        out[o++] = B64_TBL[(v >> 6) & 63U];
        out[o++] = B64_TBL[v & 63U];
    }
    size_t mod = in_len % 3;
    if (mod == 1 && o >= 2) { out[o - 1] = '='; out[o - 2] = '='; }
    else if (mod == 2 && o >= 1) { out[o - 1] = '='; }
    if (o < out_cap) out[o] = '\0';
    return o;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static ssize_t abfs_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    while (i + 3 < in_len) {
        while (i < in_len && (in[i] == ' ' || in[i] == '\n' || in[i] == '\r')) i++;
        if (i + 3 >= in_len) break;
        int v0 = b64_val((unsigned char)in[i++]);
        int v1 = b64_val((unsigned char)in[i++]);
        int p2 = (in[i] == '='); int v2 = p2 ? 0 : b64_val((unsigned char)in[i]); i++;
        int p3 = (in[i] == '='); int v3 = p3 ? 0 : b64_val((unsigned char)in[i]); i++;
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return -EINVAL;
        uint32_t v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;
        if (o < out_cap) out[o++] = (uint8_t)((v >> 16) & 0xFFU);
        if (!p2 && o < out_cap) out[o++] = (uint8_t)((v >> 8) & 0xFFU);
        if (!p3 && o < out_cap) out[o++] = (uint8_t)(v & 0xFFU);
    }
    return (ssize_t)o;
}

static size_t json_escape_str(const char *src, size_t slen, char *dst, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < slen && o + 6 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') { dst[o++] = '\\'; dst[o++] = (char)c; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c < 0x20) { o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", c); }
        else { dst[o++] = (char)c; }
    }
    dst[o] = '\0';
    return o;
}

static const char *abfs_json_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *abfs_json_skip_str(const char *p) {
    if (!p || *p != '"') return p;
    p++;
    while (*p) {
        if (*p == '\\' && p[1]) { p += 2; continue; }
        if (*p == '"') return p + 1;
        p++;
    }
    return p;
}

static const char *abfs_json_skip_val(const char *p) {
    p = abfs_json_skip_ws(p);
    if (!p || !*p) return p;
    if (*p == '"') return abfs_json_skip_str(p);
    if (*p == '{' || *p == '[') {
        char open_c = *p, close_c = (*p == '{') ? '}' : ']';
        int depth = 0;
        while (*p) {
            if (*p == '"') { p = abfs_json_skip_str(p); continue; }
            if (*p == open_c) depth++;
            else if (*p == close_c) { depth--; p++; if (depth <= 0) return p; continue; }
            p++;
        }
        return p;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return p;
}

static const char *abfs_json_find_top_field(const char *json, const char *key) {
    if (!json || !key) return NULL;
    const char *p = abfs_json_skip_ws(json);
    if (*p != '{') return NULL;
    p++;
    size_t klen = strlen(key);
    while (*p) {
        p = abfs_json_skip_ws(p);
        if (*p == '}') break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;
        const char *ks = p + 1;
        const char *ke = abfs_json_skip_str(p);
        size_t slen = (ke > ks) ? (size_t)(ke - ks - 1) : 0;
        p = abfs_json_skip_ws(ke);
        if (*p != ':') break;
        p = abfs_json_skip_ws(p + 1);
        if (slen == klen && strncmp(ks, key, klen) == 0) {
            return p;
        }
        p = abfs_json_skip_val(p);
    }
    return NULL;
}

static int json_parse_int64(const char *json, const char *key, int64_t *out) {
    const char *p = abfs_json_find_top_field(json, key);
    if (!p || (*p != '-' && !isdigit((unsigned char)*p))) return -1;
    *out = strtoll(p, NULL, 10);
    return 0;
}

static int json_parse_bool(const char *json, const char *key, int *out) {
    const char *p = abfs_json_find_top_field(json, key);
    if (!p) return -1;
    if (strncmp(p, "true", 4) == 0) { *out = 1; return 0; }
    if (strncmp(p, "false", 5) == 0) { *out = 0; return 0; }
    return -1;
}

static int abfs_hex4(const char *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)p[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        v = (v << 4) | (uint32_t)d;
    }
    *out = v;
    return 0;
}

static ssize_t json_parse_string_alloc(const char *json, const char *key, char **out_str) {
    const char *p = abfs_json_find_top_field(json, key);
    if (!p || *p != '"') return -1;
    p++;
    size_t cap = strlen(p) + 4;
    char *buf = malloc(cap);
    if (!buf) return -ENOMEM;
    size_t o = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': buf[o++] = '\n'; p++; break;
            case 'r': buf[o++] = '\r'; p++; break;
            case 't': buf[o++] = '\t'; p++; break;
            case 'b': buf[o++] = '\b'; p++; break;
            case 'f': buf[o++] = '\f'; p++; break;
            case '\\': buf[o++] = '\\'; p++; break;
            case '"': buf[o++] = '"'; p++; break;
            case '/': buf[o++] = '/'; p++; break;
            case 'u': {
                uint32_t cp = 0;
                if (p[1] && p[2] && p[3] && p[4] && abfs_hex4(p + 1, &cp) == 0) {
                    if (cp < 0x80U) {
                        buf[o++] = (char)cp;
                    } else if (cp < 0x800U) {
                        buf[o++] = (char)(0xC0U | (cp >> 6));
                        buf[o++] = (char)(0x80U | (cp & 0x3FU));
                    } else {
                        buf[o++] = (char)(0xE0U | (cp >> 12));
                        buf[o++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
                        buf[o++] = (char)(0x80U | (cp & 0x3FU));
                    }
                    p += 5;
                } else {
                    buf[o++] = *p++;
                }
                break;
            }
            default: buf[o++] = *p++; break;
            }
        } else {
            buf[o++] = *p++;
        }
    }
    buf[o] = '\0';
    *out_str = buf;
    return (ssize_t)o;
}

/* =========================================================================
 * Complete 11-Domain /android/<domain> VFS Registry & Path Resolver
 * ========================================================================= */

typedef enum {
    ABFS_KIND_NONE = 0,
    ABFS_KIND_DIR,
    ABFS_KIND_FILE_RO,
    ABFS_KIND_FILE_RW,
    ABFS_KIND_FILE_WO,
    ABFS_KIND_RDWR_RPC,
    ABFS_KIND_STREAM_POLL,
    ABFS_KIND_SYMLINK,
    ABFS_KIND_DYN_DIR,
    ABFS_KIND_PASSTHROUGH_DIR,
    ABFS_KIND_PASSTHROUGH_FILE
} abfs_node_kind_t;

typedef struct {
    const char *path; /* Relative to /android, e.g. "/system/info.json" */
    abfs_node_kind_t kind;
    uint32_t mode;
    int is_binary;
    const char *symlink_target;
} abfs_static_entry_t;

static const abfs_static_entry_t g_static_vfs[] = {
    { "/", ABFS_KIND_DIR, 0755, 0, NULL },

    /* 1. /android/system/ */
    { "/system", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/system/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/system/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/system/power_ctl", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/system/uid2000", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/system/uid2000/state", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/system/uid2000/start", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/system/uid2000/pair_code", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/system/uid2000/stop", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/system/oem", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/system/oem/journal.json", ABFS_KIND_FILE_RO, 0400, 0, NULL },
    { "/system/oem/restore", ABFS_KIND_FILE_WO, 0200, 0, NULL },

    /* 2. /android/settings/ */
    { "/settings", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/locale.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/hostname", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/datetime", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/datetime/timezone", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/datetime/auto_time", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/datetime/ntp_server", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/datetime/format_24h", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/network", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/network/proxy.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/security", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/security/ca_certs", ABFS_KIND_DYN_DIR, 0755, 0, NULL },
    { "/settings/cellular", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/cellular/apns.json", ABFS_KIND_FILE_RW, 0600, 0, NULL },
    { "/settings/display", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/display/cutout_mode", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/display/scale", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/settings/storage", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/settings/storage/sync_policy.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },

    /* 3. /android/native/ */
    { "/native", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/native/exec", ABFS_KIND_RDWR_RPC, 0755, 1, NULL },
    { "/native/start", ABFS_KIND_RDWR_RPC, 0644, 0, NULL },
    { "/native/stop", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/native/kill", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/native/policy", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/native/promote", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/native/demote", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/native/topology.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/native/cache", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/native/cache/stats.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/native/cache/purge", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/native/jobs", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 4. /android/apk/ */
    { "/apk", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/apk/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/apk/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/apk/install", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/apk/governor", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/apk/governor/enabled", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/apk/governor/processes.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/apk/governor/trim_now", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/apk/packages", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 5. /android/telephony/ */
    { "/telephony", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/telephony/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/telephony/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/telephony/default_voice", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/default_data", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/default_sms", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/calls", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/telephony/calls/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/telephony/calls/start", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/telephony/calls/answer", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/telephony/calls/stop", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/telephony/calls/hold", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/calls/mute", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/calls/route", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/telephony/calls/dtmf", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/telephony/calls/audio_rx.pcm", ABFS_KIND_STREAM_POLL, 0444, 1, NULL },
    { "/telephony/sims", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 6. /android/net/ */
    { "/net", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/net/dns.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/ports", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/ports/forward.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/wifi", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/wifi/enabled", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/wifi/state.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/wifi/scan", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/net/wifi/networks.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/wifi/connect", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/net/wifi/static_ip.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/wifi/disconnect", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/net/ethernet", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/ethernet/ip.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/cellular", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/cellular/enabled", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/cellular/roaming", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/cellular/usage.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/hotspot", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/hotspot/state", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/hotspot/config.json", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/net/hotspot/start", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/net/hotspot/stop", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/net/hotspot/clients.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/captive_portal", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/net/captive_portal/active", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/captive_portal/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/net/captive_portal/proxy.sock", ABFS_KIND_SYMLINK, 0777, 0, "/run/substrate-captive-proxy.sock" },
    { "/net/captive_portal/dismiss", ABFS_KIND_FILE_WO, 0200, 0, NULL },

    /* 7. /android/bluetooth/ */
    { "/bluetooth", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/bluetooth/enabled", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/bluetooth/discoverable", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/bluetooth/scan", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/bluetooth/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/bluetooth/pairing", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/bluetooth/pairing/pending.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/bluetooth/pairing/confirm", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/bluetooth/pairing/pin", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/bluetooth/pairing/reject", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/bluetooth/devices", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 8. /android/ui/ */
    { "/ui", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/ui/display", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/ui/display/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/ui/display/brightness", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/display/auto_brightness", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/display/refresh_rate", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/display/dpi", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/display/external_mode", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/display/oled_curtain", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/audio", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/ui/audio/state.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/ui/audio/volume_media", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/audio/volume_call", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/audio/volume_ring", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/audio/mute_mic", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/clipboard", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/ui/clipboard/text", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/ui/clipboard/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/ui/notifications", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/ui/notifications/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/ui/notifications/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/ui/notifications/clear_all", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/ui/notifications/items", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 9. /android/hw/ */
    { "/hw", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/battery", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/battery/info.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/battery/capacity", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/battery/status", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/battery/temp_c", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/battery/power_uw", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/thermal", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/thermal/zones.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/thermal/duty_guard_c", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/hw/feedback", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/feedback/vibrate", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/hw/feedback/torch", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/hw/sensors", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/sensors/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/sensors/shm_ring", ABFS_KIND_FILE_RO, 0444, 1, NULL },
    { "/hw/sensors/accel", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/sensors/gyro", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/sensors/mag", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/sensors/baro", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/sensors/light", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/gnss", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/gnss/enabled", ABFS_KIND_FILE_RW, 0644, 0, NULL },
    { "/hw/gnss/fix.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/gnss/nmea", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/hw/cameras", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/cameras/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/cameras/rear", ABFS_KIND_FILE_RO, 0444, 1, NULL },
    { "/hw/cameras/front", ABFS_KIND_FILE_RO, 0444, 1, NULL },
    { "/hw/usb", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/hw/usb/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },
    { "/hw/usb/list.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/hw/usb/devices", ABFS_KIND_DYN_DIR, 0755, 0, NULL },

    /* 10. /android/security/ */
    { "/security", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/security/attestation.json", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/security/luks_seal", ABFS_KIND_RDWR_RPC, 0600, 1, NULL },
    { "/security/ssh-agent.sock", ABFS_KIND_SYMLINK, 0777, 0, "/run/substrate-ssh-agent.sock" },
    { "/security/biometric", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/security/biometric/available", ABFS_KIND_FILE_RO, 0444, 0, NULL },
    { "/security/biometric/start", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/security/biometric/stop", ABFS_KIND_FILE_WO, 0200, 0, NULL },
    { "/security/biometric/events", ABFS_KIND_STREAM_POLL, 0444, 0, NULL },

    /* 11. /android/storage/ (FUSE_PASSTHROUGH over /run/substrate-hostfs) */
    { "/storage", ABFS_KIND_DIR, 0755, 0, NULL },
    { "/storage/shared", ABFS_KIND_PASSTHROUGH_DIR, 0755, 0, NULL },
    { "/storage/external_sd", ABFS_KIND_PASSTHROUGH_DIR, 0755, 0, NULL },
    { "/storage/appdata", ABFS_KIND_PASSTHROUGH_DIR, 0755, 0, NULL },
    { "/storage/obb", ABFS_KIND_PASSTHROUGH_DIR, 0755, 0, NULL },
};

#define ABFS_STATIC_COUNT (sizeof(g_static_vfs) / sizeof(g_static_vfs[0]))

typedef struct {
    abfs_node_kind_t kind;
    uint32_t mode;
    int is_binary;
    const char *symlink_target;
    char hostfs_path[PATH_MAX];
} abfs_vnode_meta_t;

static int valid_segment(const char *s, size_t len) {
    if (len == 0 || len >= 192) return 0;
    if (len == 1 && s[0] == '.') return 0;
    if (len == 2 && s[0] == '.' && s[1] == '.') return 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '/') return 0;
    }
    return 1;
}

static int abfs_resolve_vpath(const char *vpath, const char *hostfs_root, abfs_vnode_meta_t *out) {
    memset(out, 0, sizeof(*out));
    if (!vpath || vpath[0] != '/') return -EINVAL;

    /* 1. Exact static table lookup */
    for (size_t i = 0; i < ABFS_STATIC_COUNT; i++) {
        if (strcmp(vpath, g_static_vfs[i].path) == 0) {
            out->kind = g_static_vfs[i].kind;
            out->mode = g_static_vfs[i].mode;
            out->is_binary = g_static_vfs[i].is_binary;
            out->symlink_target = g_static_vfs[i].symlink_target;
            if (out->kind == ABFS_KIND_PASSTHROUGH_DIR && hostfs_root) {
                const char *sub = vpath + strlen("/storage");
                snprintf(out->hostfs_path, sizeof(out->hostfs_path), "%s%s", hostfs_root, sub);
            }
            return 0;
        }
    }

    /* 2. Dynamic /settings/security/ca_certs/<cert> */
    if (strncmp(vpath, "/settings/security/ca_certs/", 28) == 0) {
        const char *fn = vpath + 28;
        if (!valid_segment(fn, strlen(fn))) return -ENOENT;
        out->kind = ABFS_KIND_FILE_RW;
        out->mode = 0644;
        return 0;
    }

    /* 3. Dynamic /native/jobs/<guest_pid>/... */
    if (strncmp(vpath, "/native/jobs/", 13) == 0) {
        const char *rest = vpath + 13;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR;
            out->mode = 0755;
            return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "state") == 0 || strcmp(sub, "host_pid") == 0 ||
            strcmp(sub, "stats.json") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "cores") == 0) {
            out->kind = ABFS_KIND_FILE_RW; out->mode = 0644; return 0;
        }
        if (strcmp(sub, "stop") == 0 || strcmp(sub, "kill") == 0 || strcmp(sub, "winch") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        if (strcmp(sub, "io") == 0) {
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (strcmp(sub, "io/stdin") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0644; out->is_binary = 1; return 0;
        }
        if (strcmp(sub, "io/stdout") == 0 || strcmp(sub, "io/stderr") == 0) {
            out->kind = ABFS_KIND_STREAM_POLL; out->mode = 0444; out->is_binary = 1; return 0;
        }
        return -ENOENT;
    }

    /* 4. Dynamic /apk/packages/<pkg_name>/... */
    if (strncmp(vpath, "/apk/packages/", 14) == 0) {
        const char *rest = vpath + 14;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR;
            out->mode = 0755;
            return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "info.json") == 0 || strcmp(sub, "state") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "icon.png") == 0 || strcmp(sub, "fb") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; out->is_binary = 1; return 0;
        }
        if (strcmp(sub, "tier") == 0 || strcmp(sub, "freeze") == 0) {
            out->kind = ABFS_KIND_FILE_RW; out->mode = 0644; return 0;
        }
        if (strcmp(sub, "start") == 0) {
            out->kind = ABFS_KIND_RDWR_RPC; out->mode = 0644; return 0;
        }
        if (strcmp(sub, "resize") == 0 || strcmp(sub, "stop") == 0 || strcmp(sub, "uninstall") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        if (strcmp(sub, "io") == 0) {
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (strcmp(sub, "io/stdin") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0644; out->is_binary = 1; return 0;
        }
        if (strcmp(sub, "io/stdout") == 0 || strcmp(sub, "io/stderr") == 0) {
            out->kind = ABFS_KIND_STREAM_POLL; out->mode = 0444; return 0;
        }
        return -ENOENT;
    }

    /* 5. Dynamic /telephony/sims/<slot_id>/... */
    if (strncmp(vpath, "/telephony/sims/", 16) == 0) {
        const char *rest = vpath + 16;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "info.json") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "sms_inbox.jsonl") == 0) {
            out->kind = ABFS_KIND_STREAM_POLL; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "sms_send") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        if (strcmp(sub, "ussd") == 0) {
            out->kind = ABFS_KIND_RDWR_RPC; out->mode = 0644; return 0;
        }
        return -ENOENT;
    }

    /* 6. Dynamic /bluetooth/devices/<mac_addr>/... */
    if (strncmp(vpath, "/bluetooth/devices/", 19) == 0) {
        const char *rest = vpath + 19;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "info.json") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "connect") == 0 || strcmp(sub, "disconnect") == 0 ||
            strcmp(sub, "unpair") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        return -ENOENT;
    }

    /* 7. Dynamic /ui/notifications/items/<notif_id>/... */
    if (strncmp(vpath, "/ui/notifications/items/", 24) == 0) {
        const char *rest = vpath + 24;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "info.json") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "icon.png") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; out->is_binary = 1; return 0;
        }
        if (strcmp(sub, "reply") == 0 || strcmp(sub, "action") == 0 || strcmp(sub, "dismiss") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        return -ENOENT;
    }

    /* 8. Dynamic /hw/usb/devices/<bus_dev>/... */
    if (strncmp(vpath, "/hw/usb/devices/", 16) == 0) {
        const char *rest = vpath + 16;
        const char *sl = strchr(rest, '/');
        if (!sl) {
            if (!valid_segment(rest, strlen(rest))) return -ENOENT;
            out->kind = ABFS_KIND_DIR; out->mode = 0755; return 0;
        }
        if (!valid_segment(rest, (size_t)(sl - rest))) return -ENOENT;
        const char *sub = sl + 1;
        if (strcmp(sub, "info.json") == 0) {
            out->kind = ABFS_KIND_FILE_RO; out->mode = 0444; return 0;
        }
        if (strcmp(sub, "claim") == 0 || strcmp(sub, "release") == 0) {
            out->kind = ABFS_KIND_FILE_WO; out->mode = 0200; return 0;
        }
        return -ENOENT;
    }

    /* 9. Passthrough /storage/{shared,external_sd,appdata,obb}/... */
    if (strncmp(vpath, "/storage/shared/", 16) == 0 ||
        strncmp(vpath, "/storage/external_sd/", 21) == 0 ||
        strncmp(vpath, "/storage/appdata/", 17) == 0 ||
        strncmp(vpath, "/storage/obb/", 13) == 0) {
        const char *sub = vpath + strlen("/storage");
        if (strstr(sub, "..") != NULL) return -EACCES;
        if (!hostfs_root) return -ENOENT;
        snprintf(out->hostfs_path, sizeof(out->hostfs_path), "%s%s", hostfs_root, sub);
        struct stat sb;
        if (lstat(out->hostfs_path, &sb) != 0) return -errno;
        if (S_ISDIR(sb.st_mode)) {
            out->kind = ABFS_KIND_PASSTHROUGH_DIR;
            out->mode = sb.st_mode & 07777;
        } else if (S_ISLNK(sb.st_mode)) {
            out->kind = ABFS_KIND_SYMLINK;
            out->mode = 0777;
        } else {
            out->kind = ABFS_KIND_PASSTHROUGH_FILE;
            out->mode = sb.st_mode & 07777;
            out->is_binary = 1;
        }
        return 0;
    }

    return -ENOENT;
}

/* Input validation rules per references/08 */
static int abfs_validate_write(const char *vpath, const char *data, size_t len) {
    char tok[512];
    size_t n = (len < sizeof(tok) - 1) ? len : (sizeof(tok) - 1);
    memcpy(tok, data, n);
    tok[n] = '\0';
    while (n > 0 && (tok[n - 1] == '\n' || tok[n - 1] == '\r' || tok[n - 1] == ' '))
        tok[--n] = '\0';

    if (strcmp(vpath, "/system/power_ctl") == 0) {
        if (strcmp(tok, "lock") == 0 || strcmp(tok, "unlock") == 0 ||
            strcmp(tok, "balloon_punch_now") == 0 ||
            strcmp(tok, "reboot_debian") == 0 || strcmp(tok, "recovery") == 0 ||
            strcmp(tok, "poweroff") == 0)
            return 0;
        return -EINVAL;
    }
    if (strcmp(vpath, "/system/oem/restore") == 0) {
        return (strcmp(tok, "confirm") == 0) ? 0 : -EINVAL;
    }
    if (strcmp(vpath, "/native/policy") == 0) {
        if (strcmp(tok, "auto") == 0 || strcmp(tok, "tagged") == 0 ||
            strcmp(tok, "manual") == 0 || strcmp(tok, "off") == 0)
            return 0;
        return -EINVAL;
    }
    if (strcmp(vpath, "/apk/install") == 0) {
        if (n < 5 || strstr(tok, "..") != NULL) return -EINVAL;
        if (strcmp(tok + n - 4, ".apk") != 0) return -EINVAL;
        return 0;
    }
    if (strcmp(vpath, "/telephony/calls/route") == 0) {
        if (strcmp(tok, "earpiece") == 0 || strcmp(tok, "speaker") == 0 ||
            strcmp(tok, "bluetooth") == 0 || strcmp(tok, "wired") == 0)
            return 0;
        return -EINVAL;
    }
    if (strcmp(vpath, "/ui/display/external_mode") == 0) {
        return (strcmp(tok, "mirror") == 0 || strcmp(tok, "native_curtain") == 0) ? 0 : -EINVAL;
    }
    if (strcmp(vpath, "/ui/display/refresh_rate") == 0) {
        return (strcmp(tok, "60") == 0 || strcmp(tok, "90") == 0 || strcmp(tok, "120") == 0) ? 0 : -EINVAL;
    }
    size_t vlen = strlen(vpath);
    if (vlen > 5 && strcmp(vpath + vlen - 5, "/tier") == 0 &&
        strncmp(vpath, "/apk/packages/", 14) == 0) {
        if (strcmp(tok, "firstclass") == 0 || strcmp(tok, "policed") == 0 || strcmp(tok, "immune") == 0)
            return 0;
        return -EINVAL;
    }
    return 0;
}

/* =========================================================================
 * 250 ms SO_RCVTIMEO ControlBus RPC Client + Telemetry Cache
 * ========================================================================= */

typedef struct {
    char path[256];
    uint8_t *data;
    size_t len;
    uint64_t ts_ms;
} abfs_cache_entry_t;

typedef struct abfs_stream_state {
    uint64_t id;
    char vpath[256];
    abfs_ring64_t rb;
    int active;
    int refcnt;
    pthread_t pump_th;
    int pump_started;
    int pump_exited;
    struct abfs_stream_state *next;
} abfs_stream_state_t;

typedef struct {
    uint64_t nodeid;
    char vpath[PATH_MAX];
    abfs_vnode_meta_t meta;
    uint64_t nlookup;
} abfs_inode_t;

typedef struct {
    uint64_t fh;
    uint64_t nodeid;
    char vpath[PATH_MAX];
    abfs_vnode_meta_t meta;
    int open_flags;
    int backing_fd;
    int32_t backing_id;
    abfs_stream_state_t *stream;
    /* For RDWR RPC nodes or cached READ buffers */
    uint8_t *buf;
    size_t buf_len;
    size_t rdwr_read_off;
    pthread_mutex_t mu;
} abfs_fh_t;

typedef struct {
    int fuse_fd;
    char mountpoint[PATH_MAX];
    char hostfs_root[PATH_MAX];
    char control_sock[PATH_MAX];
    char hb_file[PATH_MAX];
    int rpc_deadline_ms;
    int passthrough_supported;
    int io_uring_supported;
    volatile int running;

    pthread_mutex_t ino_mu;
    abfs_inode_t *inodes;
    size_t inode_cap;
    size_t inode_cnt;
    uint64_t next_nodeid;

    pthread_mutex_t fh_mu;
    abfs_fh_t **fhs;
    size_t fh_cap;
    uint64_t next_fh;

    pthread_mutex_t stream_mu;
    abfs_stream_state_t *streams;
    uint64_t next_stream_id;

    pthread_mutex_t cache_mu;
    abfs_cache_entry_t cache[ABFS_MAX_CACHE_ENTRIES];
    size_t cache_next;

    uint64_t rpc_id_seq;
    uint64_t hb_seq;
    pthread_t hb_th;
    pthread_t initd_fwd_th;
} abfs_ctx_t;

static uint64_t abfs_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int abfs_connect_controlbus(const char *sock_path, int timeout_ms) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000
    };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int abfs_deadline_for_vpath(const abfs_ctx_t *ctx, const char *vpath) {
    if (!vpath) return ctx->rpc_deadline_ms;
    if (strcmp(vpath, "/security/luks_seal") == 0 ||
        strcmp(vpath, "/native/start") == 0 ||
        strcmp(vpath, "/native/exec") == 0) {
        return 5000;
    }
    size_t vlen = strlen(vpath);
    if (strncmp(vpath, "/telephony/sims/", 16) == 0 && vlen > 5 &&
        strcmp(vpath + vlen - 5, "/ussd") == 0) {
        return 5000;
    }
    if (strncmp(vpath, "/apk/packages/", 14) == 0 && vlen > 6 &&
        strcmp(vpath + vlen - 6, "/start") == 0) {
        return 5000;
    }
    return ctx->rpc_deadline_ms;
}

static int abfs_rpc_call(abfs_ctx_t *ctx, const char *op, const char *vpath,
                         const uint8_t *in_data, size_t in_len, int in_b64,
                         uint8_t **out_data, size_t *out_len) {
    if (out_data) *out_data = NULL;
    if (out_len) *out_len = 0;

    int deadline_ms = abfs_deadline_for_vpath(ctx, vpath);
    uint64_t id = __atomic_fetch_add(&ctx->rpc_id_seq, 1, __ATOMIC_RELAXED) + 1;
    char full_path[PATH_MAX];
    snprintf(full_path, sizeof(full_path), "/android%s",
             (strcmp(vpath, "/") == 0) ? "" : vpath);

    size_t raw_cap = in_b64 ? ((in_len * 4) / 3 + 16) : (in_len * 2 + 16);
    char *esc_data = calloc(1, raw_cap + 1);
    if (!esc_data) return -ENOMEM;
    if (in_data && in_len > 0) {
        if (in_b64) (void)abfs_b64_encode(in_data, in_len, esc_data, raw_cap + 1);
        else (void)json_escape_str((const char *)in_data, in_len, esc_data, raw_cap + 1);
    }

    char esc_path[PATH_MAX * 2];
    json_escape_str(full_path, strlen(full_path), esc_path, sizeof(esc_path));

    size_t req_cap = strlen(esc_path) + strlen(esc_data) + 128;
    char *req = malloc(req_cap);
    if (!req) { free(esc_data); return -ENOMEM; }
    int req_len = snprintf(req, req_cap,
                           "{\"id\":%llu,\"op\":\"%s\",\"path\":\"%s\",\"data\":\"%s\",\"b64\":%s}\n",
                           (unsigned long long)id, op, esc_path, esc_data,
                           in_b64 ? "true" : "false");
    free(esc_data);

    int fd = abfs_connect_controlbus(ctx->control_sock, deadline_ms);
    if (fd < 0) {
        free(req);
        return fd;
    }

    size_t sent = 0;
    while (sent < (size_t)req_len) {
        ssize_t w = write(fd, req + sent, (size_t)req_len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = (errno == EAGAIN || errno == EWOULDBLOCK) ? -ETIMEDOUT : -errno;
            free(req);
            close(fd);
            return e;
        }
        sent += (size_t)w;
    }
    free(req);

    /* Read newline-delimited response strictly within deadline_ms */
    size_t rcap = 8192, rlen = 0;
    char *rbuf = malloc(rcap);
    if (!rbuf) { close(fd); return -ENOMEM; }
    uint64_t deadline = abfs_now_ms() + (uint64_t)deadline_ms;

    for (;;) {
        uint64_t now = abfs_now_ms();
        if (now >= deadline) { free(rbuf); close(fd); return -ETIMEDOUT; }
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr == 0) { free(rbuf); close(fd); return -ETIMEDOUT; }
        if (pr < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(rbuf); close(fd); return e;
        }
        if (rlen + 2048 >= rcap) {
            if (rcap >= 4U * 1024U * 1024U) { free(rbuf); close(fd); return -E2BIG; }
            rcap *= 2;
            char *nb = realloc(rbuf, rcap);
            if (!nb) { free(rbuf); close(fd); return -ENOMEM; }
            rbuf = nb;
        }
        ssize_t n = read(fd, rbuf + rlen, rcap - rlen - 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = (errno == EAGAIN || errno == EWOULDBLOCK) ? -ETIMEDOUT : -errno;
            free(rbuf); close(fd); return e;
        }
        if (n == 0) break;
        rlen += (size_t)n;
        rbuf[rlen] = '\0';
        if (memchr(rbuf, '\n', rlen) != NULL) break;
    }
    close(fd);

    if (rlen == 0) { free(rbuf); return -ETIMEDOUT; }
    int64_t rc_val = 0;
    if (json_parse_int64(rbuf, "rc", &rc_val) != 0) { free(rbuf); return -EIO; }
    if (rc_val < 0) { free(rbuf); return (int)rc_val; }

    int out_b64 = 0;
    (void)json_parse_bool(rbuf, "b64", &out_b64);
    char *dstr = NULL;
    ssize_t dlen = json_parse_string_alloc(rbuf, "data", &dstr);
    free(rbuf);

    if (dlen < 0) {
        if (out_data) *out_data = calloc(1, 1);
        if (out_len) *out_len = 0;
        return 0;
    }
    if (out_b64 && out_data && out_len) {
        uint8_t *bin = malloc((size_t)dlen + 1);
        if (!bin) { free(dstr); return -ENOMEM; }
        ssize_t blen = abfs_b64_decode(dstr, (size_t)dlen, bin, (size_t)dlen);
        free(dstr);
        if (blen < 0) { free(bin); return (int)blen; }
        *out_data = bin;
        *out_len = (size_t)blen;
    } else if (out_data && out_len) {
        *out_data = (uint8_t *)dstr;
        *out_len = (size_t)dlen;
    } else {
        free(dstr);
    }
    return 0;
}

static void abfs_cache_put(abfs_ctx_t *ctx, const char *vpath, const uint8_t *data, size_t len) {
    if (!data || len > 262144) return;
    pthread_mutex_lock(&ctx->cache_mu);
    size_t idx = ctx->cache_next;
    for (size_t i = 0; i < ABFS_MAX_CACHE_ENTRIES; i++) {
        if (strcmp(ctx->cache[i].path, vpath) == 0) { idx = i; break; }
    }
    free(ctx->cache[idx].data);
    ctx->cache[idx].data = malloc(len + 1);
    if (ctx->cache[idx].data) {
        memcpy(ctx->cache[idx].data, data, len);
        ctx->cache[idx].data[len] = '\0';
        ctx->cache[idx].len = len;
        ctx->cache[idx].ts_ms = abfs_now_ms();
        snprintf(ctx->cache[idx].path, sizeof(ctx->cache[idx].path), "%s", vpath);
        if (idx == ctx->cache_next) ctx->cache_next = (ctx->cache_next + 1) % ABFS_MAX_CACHE_ENTRIES;
    }
    pthread_mutex_unlock(&ctx->cache_mu);
}

static int abfs_cache_get(abfs_ctx_t *ctx, const char *vpath, uint8_t **out, size_t *out_len) {
    pthread_mutex_lock(&ctx->cache_mu);
    for (size_t i = 0; i < ABFS_MAX_CACHE_ENTRIES; i++) {
        if (ctx->cache[i].data && strcmp(ctx->cache[i].path, vpath) == 0) {
            *out = malloc(ctx->cache[i].len + 1);
            if (*out) {
                memcpy(*out, ctx->cache[i].data, ctx->cache[i].len + 1);
                *out_len = ctx->cache[i].len;
                pthread_mutex_unlock(&ctx->cache_mu);
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&ctx->cache_mu);
    return -ENOENT;
}

/* =========================================================================
 * Inode Table, FH Table & FUSE_NOTIFY_POLL Stream Pump
 * ========================================================================= */

static void abfs_notify_poll_wakeup(abfs_ctx_t *ctx, uint64_t kh) {
    if (ctx->fuse_fd < 0 || kh == 0) return;
    struct {
        struct fuse_out_header hdr;
        struct fuse_notify_poll_wakeup_out poll;
    } msg;
    msg.hdr.len = sizeof(msg);
    msg.hdr.error = FUSE_NOTIFY_POLL;
    msg.hdr.unique = 0;
    msg.poll.kh = kh;
    (void)write(ctx->fuse_fd, &msg, sizeof(msg));
}

static int abfs_is_long_lived_stream(const char *vpath) {
    if (!vpath) return 0;
    size_t len = strlen(vpath);
    if (len >= 7 && strcmp(vpath + len - 7, "/events") == 0) return 1;
    if (len >= 16 && strcmp(vpath + len - 16, "/sms_inbox.jsonl") == 0) return 1;
    if (strcmp(vpath, "/hw/gnss/nmea") == 0) return 1;
    return 0;
}

static void *abfs_stream_pump_thread(void *arg) {
    struct {
        abfs_ctx_t *ctx;
        abfs_stream_state_t *st;
    } *pack = arg;
    abfs_ctx_t *ctx = pack->ctx;
    abfs_stream_state_t *st = pack->st;
    free(pack);

    int long_lived = abfs_is_long_lived_stream(st->vpath);

    while (ctx->running && st->active) {
        int fd = abfs_connect_controlbus(ctx->control_sock, 1000);
        if (fd >= 0) {
            char req[512], esc[512], full[PATH_MAX];
            snprintf(full, sizeof(full), "/android%s", st->vpath);
            json_escape_str(full, strlen(full), esc, sizeof(esc));
            uint64_t id = __atomic_fetch_add(&ctx->rpc_id_seq, 1, __ATOMIC_RELAXED) + 1;
            int n = snprintf(req, sizeof(req),
                             "{\"id\":%llu,\"op\":\"OPEN_STREAM\",\"path\":\"%s\",\"data\":\"\",\"b64\":false}\n",
                             (unsigned long long)id, esc);
            if (write(fd, req, (size_t)n) > 0) {
                uint8_t buf[4096];
                while (ctx->running && st->active) {
                    struct pollfd pfd = { .fd = fd, .events = POLLIN };
                    int pr = poll(&pfd, 1, 250);
                    if (pr < 0) { if (errno == EINTR) continue; break; }
                    if (pr == 0) continue;
                    ssize_t r = read(fd, buf, sizeof(buf));
                    if (r <= 0) break;
                    uint64_t kh = 0;
                    abfs_ring64_write(&st->rb, buf, (size_t)r, &kh);
                    if (kh != 0) abfs_notify_poll_wakeup(ctx, kh);
                }
            }
            close(fd);
            if (!long_lived) break;
        }
        if (!ctx->running || !st->active) break;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 250000000L };
        nanosleep(&ts, NULL);
    }

    pthread_mutex_lock(&ctx->stream_mu);
    pthread_mutex_lock(&st->rb.mu);
    st->rb.eof = 1;
    uint64_t kh = st->rb.poll_armed ? st->rb.poll_kh : 0;
    st->rb.poll_armed = 0;
    pthread_mutex_unlock(&st->rb.mu);
    st->pump_exited = 1;
    pthread_mutex_unlock(&ctx->stream_mu);
    if (kh != 0) abfs_notify_poll_wakeup(ctx, kh);
    return NULL;
}

static void abfs_reap_streams_locked(abfs_ctx_t *ctx) {
    abfs_stream_state_t **pp = &ctx->streams;
    while (*pp) {
        abfs_stream_state_t *cur = *pp;
        if (cur->refcnt <= 0 && !cur->active && (!cur->pump_started || cur->pump_exited)) {
            *pp = cur->next;
            abfs_ring64_destroy(&cur->rb);
            free(cur);
        } else {
            pp = &cur->next;
        }
    }
}

static abfs_stream_state_t *abfs_acquire_stream(abfs_ctx_t *ctx, const char *vpath) {
    pthread_mutex_lock(&ctx->stream_mu);
    abfs_reap_streams_locked(ctx);
    abfs_stream_state_t *s = ctx->streams;
    while (s) {
        if (strcmp(s->vpath, vpath) == 0 && s->active) {
            s->refcnt++;
            pthread_mutex_unlock(&ctx->stream_mu);
            return s;
        }
        s = s->next;
    }
    s = calloc(1, sizeof(*s));
    if (!s) { pthread_mutex_unlock(&ctx->stream_mu); return NULL; }
    s->id = ++ctx->next_stream_id;
    snprintf(s->vpath, sizeof(s->vpath), "%s", vpath);
    abfs_ring64_init(&s->rb);
    s->active = 1;
    s->refcnt = 1;
    s->next = ctx->streams;
    ctx->streams = s;
    pthread_mutex_unlock(&ctx->stream_mu);

    struct { abfs_ctx_t *ctx; abfs_stream_state_t *st; } *pack = malloc(sizeof(*pack));
    if (pack && ctx->fuse_fd >= 0) {
        pack->ctx = ctx;
        pack->st = s;
        if (pthread_create(&s->pump_th, NULL, abfs_stream_pump_thread, pack) == 0) {
            s->pump_started = 1;
            pthread_detach(s->pump_th);
        } else {
            free(pack);
        }
    } else {
        free(pack);
    }
    return s;
}

static void abfs_release_stream(abfs_ctx_t *ctx, abfs_stream_state_t *s) {
    if (!s) return;
    pthread_mutex_lock(&ctx->stream_mu);
    if (--s->refcnt <= 0) {
        s->refcnt = 0;
        s->active = 0;
    }
    abfs_reap_streams_locked(ctx);
    pthread_mutex_unlock(&ctx->stream_mu);
}

static uint64_t abfs_intern_inode(abfs_ctx_t *ctx, const char *vpath, const abfs_vnode_meta_t *meta) {
    pthread_mutex_lock(&ctx->ino_mu);
    for (size_t i = 0; i < ctx->inode_cnt; i++) {
        if (strcmp(ctx->inodes[i].vpath, vpath) == 0) {
            ctx->inodes[i].meta = *meta;
            ctx->inodes[i].nlookup++;
            uint64_t id = ctx->inodes[i].nodeid;
            pthread_mutex_unlock(&ctx->ino_mu);
            return id;
        }
    }
    if (ctx->inode_cnt == ctx->inode_cap) {
        size_t nc = ctx->inode_cap ? ctx->inode_cap * 2 : 256;
        abfs_inode_t *ni = realloc(ctx->inodes, nc * sizeof(*ni));
        if (!ni) { pthread_mutex_unlock(&ctx->ino_mu); return 0; }
        ctx->inodes = ni;
        ctx->inode_cap = nc;
    }
    abfs_inode_t *e = &ctx->inodes[ctx->inode_cnt++];
    e->nodeid = (strcmp(vpath, "/") == 0) ? FUSE_ROOT_ID : (++ctx->next_nodeid);
    snprintf(e->vpath, sizeof(e->vpath), "%s", vpath);
    e->meta = *meta;
    e->nlookup = 1;
    uint64_t id = e->nodeid;
    pthread_mutex_unlock(&ctx->ino_mu);
    return id;
}

static int abfs_find_inode(abfs_ctx_t *ctx, uint64_t nodeid, abfs_inode_t *out) {
    pthread_mutex_lock(&ctx->ino_mu);
    for (size_t i = 0; i < ctx->inode_cnt; i++) {
        if (ctx->inodes[i].nodeid == nodeid) {
            *out = ctx->inodes[i];
            pthread_mutex_unlock(&ctx->ino_mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&ctx->ino_mu);
    return -ENOENT;
}

static abfs_fh_t *abfs_alloc_fh(abfs_ctx_t *ctx, const abfs_inode_t *ino, int open_flags) {
    abfs_fh_t *fh = calloc(1, sizeof(*fh));
    if (!fh) return NULL;
    pthread_mutex_init(&fh->mu, NULL);
    fh->nodeid = ino->nodeid;
    snprintf(fh->vpath, sizeof(fh->vpath), "%s", ino->vpath);
    fh->meta = ino->meta;
    fh->open_flags = open_flags;
    fh->backing_fd = -1;
    fh->backing_id = 0;

    pthread_mutex_lock(&ctx->fh_mu);
    uint64_t idx = ++ctx->next_fh;
    if (idx >= ctx->fh_cap) {
        size_t nc = ctx->fh_cap ? ctx->fh_cap * 2 : 256;
        while (nc <= idx) nc *= 2;
        abfs_fh_t **nf = realloc(ctx->fhs, nc * sizeof(*nf));
        if (!nf) { pthread_mutex_unlock(&ctx->fh_mu); free(fh); return NULL; }
        memset(nf + ctx->fh_cap, 0, (nc - ctx->fh_cap) * sizeof(*nf));
        ctx->fhs = nf;
        ctx->fh_cap = nc;
    }
    fh->fh = idx;
    ctx->fhs[idx] = fh;
    pthread_mutex_unlock(&ctx->fh_mu);
    return fh;
}

static abfs_fh_t *abfs_get_fh(abfs_ctx_t *ctx, uint64_t fh_id) {
    pthread_mutex_lock(&ctx->fh_mu);
    abfs_fh_t *res = (fh_id < ctx->fh_cap) ? ctx->fhs[fh_id] : NULL;
    pthread_mutex_unlock(&ctx->fh_mu);
    return res;
}

static void abfs_free_fh(abfs_ctx_t *ctx, uint64_t fh_id) {
    pthread_mutex_lock(&ctx->fh_mu);
    abfs_fh_t *fh = (fh_id < ctx->fh_cap) ? ctx->fhs[fh_id] : NULL;
    if (fh) ctx->fhs[fh_id] = NULL;
    pthread_mutex_unlock(&ctx->fh_mu);
    if (!fh) return;
    if (fh->backing_id > 0 && ctx->fuse_fd >= 0) {
        uint32_t bid = (uint32_t)fh->backing_id;
        (void)ioctl(ctx->fuse_fd, FUSE_DEV_IOC_BACKING_CLOSE, &bid);
    }
    if (fh->backing_fd >= 0) close(fh->backing_fd);
    if (fh->stream) abfs_release_stream(ctx, fh->stream);
    free(fh->buf);
    pthread_mutex_destroy(&fh->mu);
    free(fh);
}

/* =========================================================================
 * FUSE Kernel Wire Reply Helpers & Request Handlers
 * ========================================================================= */

static void fuse_reply_err(int fd, uint64_t unique, int err) {
    struct fuse_out_header oh = {
        .len = sizeof(oh),
        .error = (err > 0) ? -err : err,
        .unique = unique
    };
    (void)write(fd, &oh, sizeof(oh));
}

static void fuse_reply_buf(int fd, uint64_t unique, const void *data, size_t len) {
    struct fuse_out_header oh = {
        .len = (uint32_t)(sizeof(oh) + len),
        .error = 0,
        .unique = unique
    };
    struct iovec iov[2] = {
        { .iov_base = &oh, .iov_len = sizeof(oh) },
        { .iov_base = (void *)data, .iov_len = len }
    };
    (void)writev(fd, iov, len > 0 ? 2 : 1);
}

static void fill_fuse_attr(const abfs_vnode_meta_t *m, uint64_t nodeid, struct fuse_attr *a) {
    memset(a, 0, sizeof(*a));
    a->ino = nodeid;
    a->blksize = 4096;
    if (m->kind == ABFS_KIND_PASSTHROUGH_FILE || m->kind == ABFS_KIND_PASSTHROUGH_DIR) {
        struct stat sb;
        if (stat(m->hostfs_path, &sb) == 0) {
            a->size = (uint64_t)sb.st_size;
            a->blocks = (uint64_t)sb.st_blocks;
            a->mode = sb.st_mode;
            a->nlink = (uint32_t)sb.st_nlink;
            a->uid = sb.st_uid;
            a->gid = sb.st_gid;
            a->atime = (uint64_t)sb.st_atime;
            a->mtime = (uint64_t)sb.st_mtime;
            a->ctime = (uint64_t)sb.st_ctime;
            return;
        }
    }
    if (m->kind == ABFS_KIND_DIR || m->kind == ABFS_KIND_DYN_DIR ||
        m->kind == ABFS_KIND_PASSTHROUGH_DIR) {
        a->mode = S_IFDIR | m->mode;
        a->nlink = 2;
    } else if (m->kind == ABFS_KIND_SYMLINK) {
        a->mode = S_IFLNK | 0777;
        a->nlink = 1;
        a->size = m->symlink_target ? strlen(m->symlink_target) : 0;
    } else {
        a->mode = S_IFREG | m->mode;
        a->nlink = 1;
        a->size = 0; /* Dynamic FOPEN_DIRECT_IO synthetic files */
    }
}

static void handle_fuse_lookup(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                               const char *name) {
    abfs_inode_t parent;
    if (abfs_find_inode(ctx, hdr->nodeid, &parent) != 0) {
        fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
        return;
    }
    char child[PATH_MAX];
    if (strcmp(parent.vpath, "/") == 0) snprintf(child, sizeof(child), "/%s", name);
    else snprintf(child, sizeof(child), "%s/%s", parent.vpath, name);

    abfs_vnode_meta_t meta;
    int rc = abfs_resolve_vpath(child, ctx->hostfs_root, &meta);
    if (rc != 0) {
        fuse_reply_err(reply_fd, hdr->unique, rc);
        return;
    }
    uint64_t nid = abfs_intern_inode(ctx, child, &meta);
    struct fuse_entry_out eo;
    memset(&eo, 0, sizeof(eo));
    eo.nodeid = nid;
    eo.generation = 1;
    eo.entry_valid = (meta.kind == ABFS_KIND_PASSTHROUGH_FILE || meta.kind == ABFS_KIND_PASSTHROUGH_DIR) ? 1 : 0;
    eo.attr_valid = eo.entry_valid;
    fill_fuse_attr(&meta, nid, &eo.attr);
    fuse_reply_buf(reply_fd, hdr->unique, &eo, sizeof(eo));
}

static void abfs_readdir_collect_json(abfs_ctx_t *ctx, const char *rpc_vpath,
                                      const char *obj_key, char **names, int *ncnt, int max_cnt) {
    uint8_t *data = NULL;
    size_t len = 0;
    if (abfs_rpc_call(ctx, "READ", rpc_vpath, NULL, 0, 0, &data, &len) != 0 || !data) {
        free(data);
        return;
    }
    const char *p = abfs_json_skip_ws((const char *)data);
    if (*p == '[') {
        p++;
        while (*p && *ncnt < max_cnt) {
            p = abfs_json_skip_ws(p);
            if (*p == ']') break;
            if (*p == ',') { p++; continue; }
            const char *ve = abfs_json_skip_val(p);
            if (!obj_key && *p == '"' && ve > p + 1) {
                size_t slen = (size_t)(ve - p - 2);
                if (slen > 0 && slen < 192) {
                    char seg[192];
                    memcpy(seg, p + 1, slen);
                    seg[slen] = '\0';
                    if (valid_segment(seg, slen)) {
                        names[(*ncnt)++] = strdup(seg);
                    }
                }
            } else if (obj_key && *p == '{' && ve > p) {
                char *obj = malloc((size_t)(ve - p) + 1);
                if (obj) {
                    memcpy(obj, p, (size_t)(ve - p));
                    obj[ve - p] = '\0';
                    char *val = NULL;
                    if (json_parse_string_alloc(obj, obj_key, &val) > 0 && val) {
                        if (valid_segment(val, strlen(val))) {
                            names[(*ncnt)++] = val;
                            val = NULL;
                        }
                    }
                    free(val);
                    free(obj);
                }
            }
            p = ve;
        }
    }
    free(data);
}

static void handle_fuse_readdir(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                                const struct fuse_read_in *ri, int is_plus) {
    abfs_inode_t dir;
    if (abfs_find_inode(ctx, hdr->nodeid, &dir) != 0) {
        fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
        return;
    }

    size_t max_out = ri->size;
    if (max_out > 65536) max_out = 65536;
    uint8_t *out = malloc(max_out ? max_out : 1);
    if (!out) { fuse_reply_err(reply_fd, hdr->unique, -ENOMEM); return; }

    /* Collect child names */
    char *names[256];
    int ncnt = 0;
    names[ncnt++] = strdup(".");
    names[ncnt++] = strdup("..");

    if (dir.meta.kind == ABFS_KIND_PASSTHROUGH_DIR) {
        DIR *d = opendir(dir.meta.hostfs_path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL && ncnt < 256) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                names[ncnt++] = strdup(de->d_name);
            }
            closedir(d);
        }
    } else if (strcmp(dir.vpath, "/settings/security/ca_certs") == 0) {
        abfs_readdir_collect_json(ctx, "/settings/security/ca_certs", NULL, names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/native/jobs") == 0) {
        abfs_readdir_collect_json(ctx, "/native/jobs", NULL, names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/apk/packages") == 0) {
        abfs_readdir_collect_json(ctx, "/apk/list.json", "pkg", names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/bluetooth/devices") == 0) {
        abfs_readdir_collect_json(ctx, "/bluetooth/devices", NULL, names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/ui/notifications/items") == 0) {
        abfs_readdir_collect_json(ctx, "/ui/notifications/list.json", "id", names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/hw/usb/devices") == 0) {
        abfs_readdir_collect_json(ctx, "/hw/usb/list.json", "bus_dev", names, &ncnt, 256);
    } else if (strcmp(dir.vpath, "/telephony/sims") == 0) {
        names[ncnt++] = strdup("1");
        names[ncnt++] = strdup("2");
    } else if (strncmp(dir.vpath, "/telephony/sims/", 16) == 0 && strchr(dir.vpath + 16, '/') == NULL) {
        const char *s_files[] = { "info.json", "sms_inbox.jsonl", "sms_send", "ussd" };
        for (size_t i = 0; i < 4 && ncnt < 256; i++) names[ncnt++] = strdup(s_files[i]);
    } else if (strncmp(dir.vpath, "/native/jobs/", 13) == 0) {
        if (strcmp(dir.vpath + strlen(dir.vpath) - 3, "/io") == 0) {
            names[ncnt++] = strdup("stdin"); names[ncnt++] = strdup("stdout"); names[ncnt++] = strdup("stderr");
        } else if (strchr(dir.vpath + 13, '/') == NULL) {
            const char *j_files[] = { "state", "host_pid", "cores", "winch", "stats.json", "stop", "kill", "io" };
            for (size_t i = 0; i < 8 && ncnt < 256; i++) names[ncnt++] = strdup(j_files[i]);
        }
    } else if (strncmp(dir.vpath, "/apk/packages/", 14) == 0) {
        if (strcmp(dir.vpath + strlen(dir.vpath) - 3, "/io") == 0) {
            names[ncnt++] = strdup("stdin"); names[ncnt++] = strdup("stdout"); names[ncnt++] = strdup("stderr");
        } else if (strchr(dir.vpath + 14, '/') == NULL) {
            const char *p_files[] = { "info.json", "icon.png", "fb", "state", "tier", "start",
                                      "resize", "stop", "freeze", "uninstall", "io" };
            for (size_t i = 0; i < 11 && ncnt < 256; i++) names[ncnt++] = strdup(p_files[i]);
        }
    } else if (strncmp(dir.vpath, "/bluetooth/devices/", 19) == 0 && strchr(dir.vpath + 19, '/') == NULL) {
        const char *b_files[] = { "info.json", "connect", "disconnect", "unpair" };
        for (size_t i = 0; i < 4 && ncnt < 256; i++) names[ncnt++] = strdup(b_files[i]);
    } else if (strncmp(dir.vpath, "/ui/notifications/items/", 24) == 0 && strchr(dir.vpath + 24, '/') == NULL) {
        const char *n_files[] = { "info.json", "icon.png", "reply", "action", "dismiss" };
        for (size_t i = 0; i < 5 && ncnt < 256; i++) names[ncnt++] = strdup(n_files[i]);
    } else if (strncmp(dir.vpath, "/hw/usb/devices/", 16) == 0 && strchr(dir.vpath + 16, '/') == NULL) {
        const char *u_files[] = { "info.json", "claim", "release" };
        for (size_t i = 0; i < 3 && ncnt < 256; i++) names[ncnt++] = strdup(u_files[i]);
    } else {
        size_t plen = strlen(dir.vpath);
        for (size_t i = 0; i < ABFS_STATIC_COUNT && ncnt < 256; i++) {
            const char *p = g_static_vfs[i].path;
            if (strcmp(p, dir.vpath) == 0) continue;
            const char *rest = NULL;
            if (strcmp(dir.vpath, "/") == 0) rest = p + 1;
            else if (strncmp(p, dir.vpath, plen) == 0 && p[plen] == '/') rest = p + plen + 1;
            if (rest && rest[0] && strchr(rest, '/') == NULL)
                names[ncnt++] = strdup(rest);
        }
    }

    size_t pos = 0;
    for (int idx = (int)ri->offset; idx < ncnt; idx++) {
        const char *nm = names[idx];
        uint32_t namelen = (uint32_t)strlen(nm);
        size_t rec_sz = is_plus ? FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen)
                                : FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
        if (pos + rec_sz > max_out) break;

        abfs_vnode_meta_t cm;
        uint64_t cnid = dir.nodeid;
        if (strcmp(nm, ".") != 0 && strcmp(nm, "..") != 0) {
            char cpath[PATH_MAX];
            if (strcmp(dir.vpath, "/") == 0) snprintf(cpath, sizeof(cpath), "/%s", nm);
            else snprintf(cpath, sizeof(cpath), "%s/%s", dir.vpath, nm);
            if (abfs_resolve_vpath(cpath, ctx->hostfs_root, &cm) == 0)
                cnid = abfs_intern_inode(ctx, cpath, &cm);
        } else {
            cm = dir.meta;
        }

        memset(out + pos, 0, rec_sz);
        if (is_plus) {
            struct fuse_direntplus *dp = (struct fuse_direntplus *)(out + pos);
            dp->entry_out.nodeid = cnid;
            dp->entry_out.generation = 1;
            fill_fuse_attr(&cm, cnid, &dp->entry_out.attr);
            dp->dirent.ino = cnid;
            dp->dirent.off = (uint64_t)(idx + 1);
            dp->dirent.namelen = namelen;
            dp->dirent.type = (cm.kind == ABFS_KIND_DIR || cm.kind == ABFS_KIND_DYN_DIR ||
                               cm.kind == ABFS_KIND_PASSTHROUGH_DIR) ? DT_DIR :
                              (cm.kind == ABFS_KIND_SYMLINK ? DT_LNK : DT_REG);
            memcpy(dp->dirent.name, nm, namelen);
        } else {
            struct fuse_dirent *d = (struct fuse_dirent *)(out + pos);
            d->ino = cnid;
            d->off = (uint64_t)(idx + 1);
            d->namelen = namelen;
            d->type = (cm.kind == ABFS_KIND_DIR || cm.kind == ABFS_KIND_DYN_DIR ||
                       cm.kind == ABFS_KIND_PASSTHROUGH_DIR) ? DT_DIR :
                      (cm.kind == ABFS_KIND_SYMLINK ? DT_LNK : DT_REG);
            memcpy(d->name, nm, namelen);
        }
        pos += rec_sz;
    }

    for (int i = 0; i < ncnt; i++) free(names[i]);
    fuse_reply_buf(reply_fd, hdr->unique, out, pos);
    free(out);
}

static void handle_fuse_open(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                             const struct fuse_open_in *oi) {
    abfs_inode_t ino;
    if (abfs_find_inode(ctx, hdr->nodeid, &ino) != 0) {
        fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
        return;
    }
    abfs_fh_t *fh = abfs_alloc_fh(ctx, &ino, (int)oi->flags);
    if (!fh) { fuse_reply_err(reply_fd, hdr->unique, -ENOMEM); return; }

    struct abfs_fuse_open_out oo;
    memset(&oo, 0, sizeof(oo));
    oo.fh = fh->fh;

    if (ino.meta.kind == ABFS_KIND_PASSTHROUGH_FILE) {
        int bfd = open(ino.meta.hostfs_path,
                       (int)(oi->flags & (O_ACCMODE | O_APPEND | O_TRUNC)) | O_CLOEXEC);
        if (bfd < 0) {
            int e = -errno;
            abfs_free_fh(ctx, fh->fh);
            fuse_reply_err(reply_fd, hdr->unique, e);
            return;
        }
        if (ctx->passthrough_supported && reply_fd >= 0) {
            struct abfs_fuse_backing_map { int32_t fd; uint32_t flags; uint64_t padding; } bm = {
                .fd = bfd, .flags = 0, .padding = 0
            };
            int bid = ioctl(reply_fd, FUSE_DEV_IOC_BACKING_OPEN, &bm);
            if (bid > 0) {
                fh->backing_id = bid;
                close(bfd);
                oo.open_flags = FOPEN_PASSTHROUGH;
                oo.backing_id = bid;
                fuse_reply_buf(reply_fd, hdr->unique, &oo, sizeof(oo));
                return;
            }
        }
        fh->backing_fd = bfd;
        oo.open_flags = FOPEN_DIRECT_IO;
        fuse_reply_buf(reply_fd, hdr->unique, &oo, sizeof(oo));
        return;
    }

    if (ino.meta.kind == ABFS_KIND_STREAM_POLL) {
        fh->stream = abfs_acquire_stream(ctx, ino.vpath);
        oo.open_flags = FOPEN_DIRECT_IO | FOPEN_NONSEEKABLE | FOPEN_STREAM;
    } else if (ino.meta.kind == ABFS_KIND_RDWR_RPC) {
        oo.open_flags = FOPEN_DIRECT_IO | FOPEN_NONSEEKABLE | FOPEN_STREAM;
    } else {
        oo.open_flags = FOPEN_DIRECT_IO;
        int acc = oi->flags & O_ACCMODE;
        if ((acc == O_RDONLY || acc == O_RDWR) &&
            (ino.meta.kind == ABFS_KIND_FILE_RO || ino.meta.kind == ABFS_KIND_FILE_RW)) {
            uint8_t *data = NULL;
            size_t len = 0;
            int rc = abfs_rpc_call(ctx, "READ", ino.vpath, NULL, 0, ino.meta.is_binary, &data, &len);
            if (rc == 0 && data) {
                abfs_cache_put(ctx, ino.vpath, data, len);
                fh->buf = data;
                fh->buf_len = len;
            } else if (abfs_cache_get(ctx, ino.vpath, &data, &len) == 0) {
                fh->buf = data;
                fh->buf_len = len;
            } else if (rc < 0 && acc == O_RDONLY) {
                abfs_free_fh(ctx, fh->fh);
                fuse_reply_err(reply_fd, hdr->unique, rc);
                return;
            }
        }
    }

    fuse_reply_buf(reply_fd, hdr->unique, &oo, sizeof(oo));
}

static void handle_fuse_read(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                             const struct fuse_read_in *ri) {
    abfs_fh_t *fh = abfs_get_fh(ctx, ri->fh);
    if (!fh) { fuse_reply_err(reply_fd, hdr->unique, -EBADF); return; }

    if (fh->meta.kind == ABFS_KIND_PASSTHROUGH_FILE && fh->backing_fd >= 0) {
        uint8_t *buf = malloc(ri->size);
        if (!buf) { fuse_reply_err(reply_fd, hdr->unique, -ENOMEM); return; }
        ssize_t n = pread(fh->backing_fd, buf, ri->size, (off_t)ri->offset);
        if (n < 0) fuse_reply_err(reply_fd, hdr->unique, -errno);
        else fuse_reply_buf(reply_fd, hdr->unique, buf, (size_t)n);
        free(buf);
        return;
    }

    if (fh->meta.kind == ABFS_KIND_STREAM_POLL && fh->stream) {
        uint8_t *buf = malloc(ri->size);
        if (!buf) { fuse_reply_err(reply_fd, hdr->unique, -ENOMEM); return; }
        ssize_t n = abfs_ring64_read(&fh->stream->rb, buf, ri->size);
        if (n < 0) fuse_reply_err(reply_fd, hdr->unique, (int)n);
        else fuse_reply_buf(reply_fd, hdr->unique, buf, (size_t)n);
        free(buf);
        return;
    }

    pthread_mutex_lock(&fh->mu);
    if (!fh->buf && fh->meta.kind != ABFS_KIND_RDWR_RPC) {
        uint8_t *d = NULL;
        size_t dl = 0;
        if (abfs_rpc_call(ctx, "READ", fh->vpath, NULL, 0, fh->meta.is_binary, &d, &dl) == 0) {
            fh->buf = d;
            fh->buf_len = dl;
        }
    }
    size_t read_off = (fh->meta.kind == ABFS_KIND_RDWR_RPC)
                      ? fh->rdwr_read_off
                      : (size_t)ri->offset;
    if (!fh->buf || read_off >= fh->buf_len) {
        pthread_mutex_unlock(&fh->mu);
        fuse_reply_buf(reply_fd, hdr->unique, NULL, 0);
        return;
    }
    size_t avail = fh->buf_len - read_off;
    size_t take = (ri->size < avail) ? ri->size : avail;
    uint8_t *copy = malloc(take);
    if (copy) {
        memcpy(copy, fh->buf + read_off, take);
        if (fh->meta.kind == ABFS_KIND_RDWR_RPC) fh->rdwr_read_off += take;
    }
    pthread_mutex_unlock(&fh->mu);

    if (!copy) { fuse_reply_err(reply_fd, hdr->unique, -ENOMEM); return; }
    fuse_reply_buf(reply_fd, hdr->unique, copy, take);
    free(copy);
}

static void handle_fuse_write(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                              const struct fuse_write_in *wi, const uint8_t *payload) {
    abfs_fh_t *fh = abfs_get_fh(ctx, wi->fh);
    if (!fh) { fuse_reply_err(reply_fd, hdr->unique, -EBADF); return; }

    if (fh->meta.kind == ABFS_KIND_PASSTHROUGH_FILE && fh->backing_fd >= 0) {
        ssize_t n = pwrite(fh->backing_fd, payload, wi->size, (off_t)wi->offset);
        if (n < 0) { fuse_reply_err(reply_fd, hdr->unique, -errno); return; }
        struct fuse_write_out wo = { .size = (uint32_t)n, .padding = 0 };
        fuse_reply_buf(reply_fd, hdr->unique, &wo, sizeof(wo));
        return;
    }

    int vrc = abfs_validate_write(fh->vpath, (const char *)payload, wi->size);
    if (vrc != 0) { fuse_reply_err(reply_fd, hdr->unique, vrc); return; }

    const char *op = (strcmp(fh->vpath, "/native/exec") == 0) ? "EXEC_NATIVE" : "WRITE";
    uint8_t *resp = NULL;
    size_t rlen = 0;
    int rc = abfs_rpc_call(ctx, op, fh->vpath, payload, wi->size, fh->meta.is_binary, &resp, &rlen);
    if (rc < 0) {
        free(resp);
        fuse_reply_err(reply_fd, hdr->unique, rc);
        return;
    }

    pthread_mutex_lock(&fh->mu);
    free(fh->buf);
    fh->buf = resp;
    fh->buf_len = rlen;
    fh->rdwr_read_off = 0;
    pthread_mutex_unlock(&fh->mu);

    struct fuse_write_out wo = { .size = wi->size, .padding = 0 };
    fuse_reply_buf(reply_fd, hdr->unique, &wo, sizeof(wo));
}

static void handle_fuse_poll(abfs_ctx_t *ctx, int reply_fd, const struct fuse_in_header *hdr,
                             const struct fuse_poll_in *pi) {
    abfs_fh_t *fh = abfs_get_fh(ctx, pi->fh);
    uint32_t rev = 0;
    if (fh && fh->stream) {
        rev = abfs_ring64_poll(&fh->stream->rb, pi->kh,
                               (pi->flags & FUSE_POLL_SCHEDULE_NOTIFY) != 0);
    } else if (fh) {
        rev = POLLIN | POLLOUT;
    }
    struct fuse_poll_out po = { .revents = rev, .padding = 0 };
    fuse_reply_buf(reply_fd, hdr->unique, &po, sizeof(po));
}

static void abfs_dispatch_request(abfs_ctx_t *ctx, int reply_fd, const uint8_t *req_buf, size_t nbytes) {
    if (nbytes < sizeof(struct fuse_in_header)) return;
    const struct fuse_in_header *hdr = (const struct fuse_in_header *)req_buf;
    const uint8_t *body = req_buf + sizeof(*hdr);
    size_t body_len = nbytes - sizeof(*hdr);

    switch (hdr->opcode) {
    case FUSE_INIT: {
        const struct fuse_init_in *ii = (const struct fuse_init_in *)body;
        struct abfs_fuse_init_out io;
        memset(&io, 0, sizeof(io));
        io.major = FUSE_KERNEL_VERSION;
        io.minor = ii->minor;
        io.max_readahead = ii->max_readahead;
        uint32_t want = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC |
                        FUSE_PARALLEL_DIROPS | FUSE_DO_READDIRPLUS | FUSE_MAX_PAGES |
                        FUSE_ABORT_ERROR | FUSE_INIT_EXT;
        io.flags = ii->flags & want;
        uint64_t flags2 = (uint64_t)ii->flags2 << 32;
        uint64_t out_f2 = 0;
        if (flags2 & FUSE_PASSTHROUGH) {
            out_f2 |= FUSE_PASSTHROUGH;
            ctx->passthrough_supported = 1;
        }
        if (flags2 & FUSE_OVER_IO_URING) {
            out_f2 |= FUSE_OVER_IO_URING;
            ctx->io_uring_supported = 1;
        }
        io.flags2 = (uint32_t)(out_f2 >> 32);
        io.max_background = 128;
        io.congestion_threshold = 96;
        io.max_write = 131072;
        io.max_pages = 32;
        io.max_stack_depth = 1;
        fuse_reply_buf(reply_fd, hdr->unique, &io, sizeof(io));
        break;
    }
    case FUSE_LOOKUP:
        handle_fuse_lookup(ctx, reply_fd, hdr, (const char *)body);
        break;
    case FUSE_FORGET:
    case FUSE_BATCH_FORGET:
        break;
    case FUSE_GETATTR: {
        abfs_inode_t ino;
        if (abfs_find_inode(ctx, hdr->nodeid, &ino) != 0) {
            fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
            break;
        }
        struct fuse_attr_out ao;
        memset(&ao, 0, sizeof(ao));
        ao.attr_valid = (ino.meta.kind == ABFS_KIND_PASSTHROUGH_FILE) ? 1 : 0;
        fill_fuse_attr(&ino.meta, ino.nodeid, &ao.attr);
        fuse_reply_buf(reply_fd, hdr->unique, &ao, sizeof(ao));
        break;
    }
    case FUSE_SETATTR: {
        abfs_inode_t ino;
        if (abfs_find_inode(ctx, hdr->nodeid, &ino) != 0) {
            fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
            break;
        }
        const struct fuse_setattr_in *si = (const struct fuse_setattr_in *)body;
        if (ino.meta.kind == ABFS_KIND_PASSTHROUGH_FILE) {
            if (si->valid & FATTR_SIZE) (void)truncate(ino.meta.hostfs_path, (off_t)si->size);
            if (si->valid & FATTR_MODE) (void)chmod(ino.meta.hostfs_path, si->mode & 07777);
        }
        struct fuse_attr_out ao;
        memset(&ao, 0, sizeof(ao));
        fill_fuse_attr(&ino.meta, ino.nodeid, &ao.attr);
        fuse_reply_buf(reply_fd, hdr->unique, &ao, sizeof(ao));
        break;
    }
    case FUSE_READLINK: {
        abfs_inode_t ino;
        if (abfs_find_inode(ctx, hdr->nodeid, &ino) != 0) {
            fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
            break;
        }
        if (ino.meta.kind == ABFS_KIND_SYMLINK && ino.meta.symlink_target) {
            fuse_reply_buf(reply_fd, hdr->unique, ino.meta.symlink_target,
                           strlen(ino.meta.symlink_target));
        } else if (ino.meta.hostfs_path[0]) {
            char tgt[PATH_MAX];
            ssize_t ln = readlink(ino.meta.hostfs_path, tgt, sizeof(tgt));
            if (ln < 0) fuse_reply_err(reply_fd, hdr->unique, -errno);
            else fuse_reply_buf(reply_fd, hdr->unique, tgt, (size_t)ln);
        } else {
            fuse_reply_err(reply_fd, hdr->unique, -EINVAL);
        }
        break;
    }
    case FUSE_OPENDIR: {
        struct abfs_fuse_open_out oo = { .fh = hdr->nodeid, .open_flags = 0, .backing_id = 0 };
        fuse_reply_buf(reply_fd, hdr->unique, &oo, sizeof(oo));
        break;
    }
    case FUSE_READDIR:
        handle_fuse_readdir(ctx, reply_fd, hdr, (const struct fuse_read_in *)body, 0);
        break;
    case FUSE_READDIRPLUS:
        handle_fuse_readdir(ctx, reply_fd, hdr, (const struct fuse_read_in *)body, 1);
        break;
    case FUSE_RELEASEDIR:
        fuse_reply_err(reply_fd, hdr->unique, 0);
        break;
    case FUSE_OPEN:
        handle_fuse_open(ctx, reply_fd, hdr, (const struct fuse_open_in *)body);
        break;
    case FUSE_CREATE: {
        const struct fuse_create_in *ci = (const struct fuse_create_in *)body;
        const char *name = (const char *)(body + sizeof(*ci));
        abfs_inode_t parent;
        if (abfs_find_inode(ctx, hdr->nodeid, &parent) != 0 ||
            !valid_segment(name, strlen(name))) {
            fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
            break;
        }
        char child[PATH_MAX];
        if (strcmp(parent.vpath, "/") == 0) snprintf(child, sizeof(child), "/%s", name);
        else snprintf(child, sizeof(child), "%s/%s", parent.vpath, name);
        int bfd = -1;
        if (parent.meta.kind == ABFS_KIND_PASSTHROUGH_DIR) {
            char hpath[PATH_MAX];
            snprintf(hpath, sizeof(hpath), "%s/%s", parent.meta.hostfs_path, name);
            int ofl = O_CREAT | (int)(ci->flags & (O_ACCMODE | O_EXCL | O_TRUNC | O_APPEND)) | O_CLOEXEC;
            bfd = open(hpath, ofl, ci->mode & 0777);
            if (bfd < 0) { fuse_reply_err(reply_fd, hdr->unique, -errno); break; }
        }
        abfs_vnode_meta_t cm;
        if (abfs_resolve_vpath(child, ctx->hostfs_root, &cm) != 0) {
            if (bfd >= 0) close(bfd);
            fuse_reply_err(reply_fd, hdr->unique, -EACCES);
            break;
        }
        uint64_t cnid = abfs_intern_inode(ctx, child, &cm);
        abfs_inode_t cino = { .nodeid = cnid, .meta = cm, .nlookup = 1 };
        snprintf(cino.vpath, sizeof(cino.vpath), "%s", child);
        abfs_fh_t *fh = abfs_alloc_fh(ctx, &cino, (int)ci->flags);
        if (!fh) {
            if (bfd >= 0) close(bfd);
            fuse_reply_err(reply_fd, hdr->unique, -ENOMEM);
            break;
        }
        struct {
            struct fuse_entry_out eo;
            struct abfs_fuse_open_out oo;
        } out;
        memset(&out, 0, sizeof(out));
        out.eo.nodeid = cnid;
        out.eo.generation = 1;
        fill_fuse_attr(&cm, cnid, &out.eo.attr);
        out.oo.fh = fh->fh;
        if (bfd >= 0) {
            if (ctx->passthrough_supported && reply_fd >= 0) {
                struct abfs_fuse_backing_map { int32_t fd; uint32_t flags; uint64_t padding; } bm = {
                    .fd = bfd, .flags = 0, .padding = 0
                };
                int bid = ioctl(reply_fd, FUSE_DEV_IOC_BACKING_OPEN, &bm);
                if (bid > 0) {
                    fh->backing_id = bid;
                    close(bfd);
                    out.oo.open_flags = FOPEN_PASSTHROUGH;
                    out.oo.backing_id = bid;
                    bfd = -1;
                }
            }
            if (bfd >= 0) {
                fh->backing_fd = bfd;
                out.oo.open_flags = FOPEN_DIRECT_IO;
            }
        } else {
            out.oo.open_flags = FOPEN_DIRECT_IO;
        }
        fuse_reply_buf(reply_fd, hdr->unique, &out, sizeof(out));
        break;
    }
    case FUSE_READ:
        handle_fuse_read(ctx, reply_fd, hdr, (const struct fuse_read_in *)body);
        break;
    case FUSE_WRITE: {
        const struct fuse_write_in *wi = (const struct fuse_write_in *)body;
        const uint8_t *payload = body + sizeof(*wi);
        if (body_len < sizeof(*wi) + wi->size) {
            fuse_reply_err(reply_fd, hdr->unique, -EINVAL);
            break;
        }
        handle_fuse_write(ctx, reply_fd, hdr, wi, payload);
        break;
    }
    case FUSE_FLUSH:
    case FUSE_FSYNC:
        fuse_reply_err(reply_fd, hdr->unique, 0);
        break;
    case FUSE_RELEASE: {
        const struct fuse_release_in *ri = (const struct fuse_release_in *)body;
        abfs_fh_t *fh = abfs_get_fh(ctx, ri->fh);
        if (fh && strncmp(fh->vpath, "/native/jobs/", 13) == 0 &&
            strstr(fh->vpath, "/io/stdin") != NULL &&
            (fh->open_flags & O_ACCMODE) != O_RDONLY) {
            (void)abfs_rpc_call(ctx, "CLOSE", fh->vpath, NULL, 0, 0, NULL, NULL);
        }
        abfs_free_fh(ctx, ri->fh);
        fuse_reply_err(reply_fd, hdr->unique, 0);
        break;
    }
    case FUSE_POLL:
        handle_fuse_poll(ctx, reply_fd, hdr, (const struct fuse_poll_in *)body);
        break;
    case FUSE_MKDIR: {
        const struct fuse_mkdir_in *mi = (const struct fuse_mkdir_in *)body;
        const char *name = (const char *)(body + sizeof(*mi));
        abfs_inode_t parent;
        if (abfs_find_inode(ctx, hdr->nodeid, &parent) != 0 ||
            parent.meta.kind != ABFS_KIND_PASSTHROUGH_DIR ||
            !valid_segment(name, strlen(name))) {
            fuse_reply_err(reply_fd, hdr->unique, -EPERM);
            break;
        }
        char hpath[PATH_MAX], child[PATH_MAX];
        snprintf(hpath, sizeof(hpath), "%s/%s", parent.meta.hostfs_path, name);
        if (mkdir(hpath, mi->mode & 0777) != 0) {
            fuse_reply_err(reply_fd, hdr->unique, -errno);
            break;
        }
        if (strcmp(parent.vpath, "/") == 0) snprintf(child, sizeof(child), "/%s", name);
        else snprintf(child, sizeof(child), "%s/%s", parent.vpath, name);
        abfs_vnode_meta_t cm;
        (void)abfs_resolve_vpath(child, ctx->hostfs_root, &cm);
        uint64_t cnid = abfs_intern_inode(ctx, child, &cm);
        struct fuse_entry_out eo;
        memset(&eo, 0, sizeof(eo));
        eo.nodeid = cnid; eo.generation = 1;
        fill_fuse_attr(&cm, cnid, &eo.attr);
        fuse_reply_buf(reply_fd, hdr->unique, &eo, sizeof(eo));
        break;
    }
    case FUSE_UNLINK:
    case FUSE_RMDIR: {
        const char *name = (const char *)body;
        abfs_inode_t parent;
        if (abfs_find_inode(ctx, hdr->nodeid, &parent) != 0) {
            fuse_reply_err(reply_fd, hdr->unique, -ENOENT);
            break;
        }
        if (!valid_segment(name, strlen(name))) {
            fuse_reply_err(reply_fd, hdr->unique, -EINVAL);
            break;
        }
        if (parent.meta.kind == ABFS_KIND_PASSTHROUGH_DIR) {
            char hpath[PATH_MAX];
            snprintf(hpath, sizeof(hpath), "%s/%s", parent.meta.hostfs_path, name);
            int r = (hdr->opcode == FUSE_RMDIR) ? rmdir(hpath) : unlink(hpath);
            fuse_reply_err(reply_fd, hdr->unique, (r == 0) ? 0 : -errno);
        } else if (strcmp(parent.vpath, "/settings/security/ca_certs") == 0 &&
                   hdr->opcode == FUSE_UNLINK) {
            char cpath[PATH_MAX];
            snprintf(cpath, sizeof(cpath), "%s/%s", parent.vpath, name);
            int rc = abfs_rpc_call(ctx, "WRITE", cpath, (const uint8_t *)"__UNLINK__", 10, 0, NULL, NULL);
            fuse_reply_err(reply_fd, hdr->unique, rc < 0 ? rc : 0);
        } else {
            fuse_reply_err(reply_fd, hdr->unique, -EPERM);
        }
        break;
    }
    case FUSE_RENAME:
    case FUSE_RENAME2: {
        uint64_t newdir_id = 0;
        const char *names = NULL;
        if (hdr->opcode == FUSE_RENAME2) {
            const struct fuse_rename2_in *r2 = (const struct fuse_rename2_in *)body;
            newdir_id = r2->newdir;
            names = (const char *)(body + sizeof(*r2));
        } else {
            const struct fuse_rename_in *r1 = (const struct fuse_rename_in *)body;
            newdir_id = r1->newdir;
            names = (const char *)(body + sizeof(*r1));
        }
        const char *oldname = names;
        const char *newname = names + strlen(oldname) + 1;
        abfs_inode_t oldp, newp;
        if (abfs_find_inode(ctx, hdr->nodeid, &oldp) != 0 ||
            abfs_find_inode(ctx, newdir_id, &newp) != 0 ||
            oldp.meta.kind != ABFS_KIND_PASSTHROUGH_DIR ||
            newp.meta.kind != ABFS_KIND_PASSTHROUGH_DIR) {
            fuse_reply_err(reply_fd, hdr->unique, -EPERM);
            break;
        }
        char src_hp[PATH_MAX], dst_hp[PATH_MAX];
        snprintf(src_hp, sizeof(src_hp), "%s/%s", oldp.meta.hostfs_path, oldname);
        snprintf(dst_hp, sizeof(dst_hp), "%s/%s", newp.meta.hostfs_path, newname);
        int rc = (rename(src_hp, dst_hp) == 0) ? 0 : -errno;
        fuse_reply_err(reply_fd, hdr->unique, rc);
        break;
    }
    case FUSE_ACCESS:
        fuse_reply_err(reply_fd, hdr->unique, 0);
        break;
    case FUSE_STATFS: {
        struct fuse_statfs_out so;
        memset(&so, 0, sizeof(so));
        struct statfs sfs;
        if (statfs(ctx->hostfs_root, &sfs) == 0) {
            so.st.blocks = sfs.f_blocks;
            so.st.bfree  = sfs.f_bfree;
            so.st.bavail = sfs.f_bavail;
            so.st.files  = sfs.f_files;
            so.st.ffree  = sfs.f_ffree;
            so.st.bsize  = (uint32_t)sfs.f_bsize;
            so.st.namelen = 255;
            so.st.frsize = (uint32_t)sfs.f_frsize;
        } else {
            so.st.bsize = 4096; so.st.frsize = 4096; so.st.namelen = 255;
        }
        fuse_reply_buf(reply_fd, hdr->unique, &so, sizeof(so));
        break;
    }
    case FUSE_DESTROY:
        ctx->running = 0;
        fuse_reply_err(reply_fd, hdr->unique, 0);
        break;
    default:
        fuse_reply_err(reply_fd, hdr->unique, -ENOSYS);
        break;
    }
}

static void abfs_ctx_init(abfs_ctx_t *ctx, const char *mountpoint) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->fuse_fd = -1;
    snprintf(ctx->mountpoint, sizeof(ctx->mountpoint), "%s",
             mountpoint ? mountpoint : ABFS_DEFAULT_MOUNT);
    const char *hfs = getenv("SUBSTRATE_HOSTFS_DIR");
    snprintf(ctx->hostfs_root, sizeof(ctx->hostfs_root), "%s",
             (hfs && hfs[0]) ? hfs : ABFS_DEFAULT_HOSTFS);
    const char *cs = getenv("SUBSTRATE_CONTROL_SOCK");
    snprintf(ctx->control_sock, sizeof(ctx->control_sock), "%s",
             (cs && cs[0]) ? cs : ABFS_DEFAULT_CTRL_SOCK);
    const char *hb = getenv("SUBSTRATE_FUSE_HB");
    snprintf(ctx->hb_file, sizeof(ctx->hb_file), "%s",
             (hb && hb[0]) ? hb : ABFS_DEFAULT_HB_FILE);
    ctx->rpc_deadline_ms = ABFS_RPC_DEADLINE_MS;
    ctx->next_nodeid = FUSE_ROOT_ID;

    pthread_mutex_init(&ctx->ino_mu, NULL);
    pthread_mutex_init(&ctx->fh_mu, NULL);
    pthread_mutex_init(&ctx->stream_mu, NULL);
    pthread_mutex_init(&ctx->cache_mu, NULL);

    abfs_vnode_meta_t root_meta;
    (void)abfs_resolve_vpath("/", ctx->hostfs_root, &root_meta);
    (void)abfs_intern_inode(ctx, "/", &root_meta);
}

#ifndef SUBSTRATE_UNIT_TEST

static void write_heartbeat_tick(abfs_ctx_t *ctx) {
    uint64_t seq = __atomic_fetch_add(&ctx->hb_seq, 1, __ATOMIC_RELAXED) + 1;
    char tmp[PATH_MAX], buf[32];
    snprintf(tmp, sizeof(tmp), "%s.tmp", ctx->hb_file);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        int n = snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)seq);
        (void)write(fd, buf, (size_t)n);
        close(fd);
        (void)rename(tmp, ctx->hb_file);
    }
}

static void *abfs_heartbeat_thread(void *arg) {
    abfs_ctx_t *ctx = (abfs_ctx_t *)arg;
    while (ctx->running) {
        write_heartbeat_tick(ctx);
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void abfs_send_initd_dgram(const char *cmd) {
    if (!cmd || !cmd[0]) return;
    const char *initd_sock = getenv("SUBSTRATE_INITD_SOCK");
    if (!initd_sock || !initd_sock[0]) initd_sock = "/run/substrate-initd.sock";
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", initd_sock);
    (void)sendto(s, cmd, strlen(cmd), MSG_DONTWAIT, (struct sockaddr *)&addr, sizeof(addr));
    close(s);
}

static void *abfs_initd_forward_thread(void *arg) {
    abfs_ctx_t *ctx = (abfs_ctx_t *)arg;
    while (ctx->running) {
        int fd = abfs_connect_controlbus(ctx->control_sock, 1000);
        if (fd >= 0) {
            uint64_t id = __atomic_fetch_add(&ctx->rpc_id_seq, 1, __ATOMIC_RELAXED) + 1;
            char req[256];
            int n = snprintf(req, sizeof(req),
                             "{\"id\":%llu,\"op\":\"OPEN_STREAM\",\"path\":\"/android/system/events\",\"data\":\"\",\"b64\":false}\n",
                             (unsigned long long)id);
            if (write(fd, req, (size_t)n) > 0) {
                char lbuf[4096];
                size_t lpos = 0;
                while (ctx->running) {
                    struct pollfd pfd = { .fd = fd, .events = POLLIN };
                    int pr = poll(&pfd, 1, 250);
                    if (pr < 0) { if (errno == EINTR) continue; break; }
                    if (pr == 0) continue;
                    ssize_t r = read(fd, lbuf + lpos, sizeof(lbuf) - 1 - lpos);
                    if (r <= 0) break;
                    lpos += (size_t)r;
                    lbuf[lpos] = '\0';
                    char *start = lbuf;
                    char *nl;
                    while ((nl = strchr(start, '\n')) != NULL) {
                        *nl = '\0';
                        char *ev = NULL;
                        if (json_parse_string_alloc(start, "event", &ev) > 0 && ev &&
                            strcmp(ev, "INITD_CMD") == 0) {
                            char *cmd = NULL;
                            if (json_parse_string_alloc(start, "cmd", &cmd) > 0 && cmd) {
                                abfs_send_initd_dgram(cmd);
                            }
                            free(cmd);
                        }
                        free(ev);
                        start = nl + 1;
                    }
                    size_t rem = strlen(start);
                    if (rem > 0 && start != lbuf) memmove(lbuf, start, rem);
                    lpos = (rem < sizeof(lbuf) - 1) ? rem : 0;
                }
            }
            close(fd);
        }
        if (!ctx->running) break;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 250000000L };
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void *abfs_worker_loop(void *arg) {
    abfs_ctx_t *ctx = (abfs_ctx_t *)arg;
    int fd = ctx->fuse_fd;
    int cloned = 0;
    int cfd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (cfd >= 0) {
        uint32_t master = (uint32_t)ctx->fuse_fd;
        if (ioctl(cfd, FUSE_DEV_IOC_CLONE, &master) == 0) {
            fd = cfd;
            cloned = 1;
        } else {
            close(cfd);
        }
    }

    uint8_t *buf = malloc(ABFS_BUF_SZ);
    if (!buf) { if (cloned) close(fd); return NULL; }

    while (ctx->running) {
        ssize_t n = read(fd, buf, ABFS_BUF_SZ);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            if (errno == ENODEV || errno == ECONNABORTED) { ctx->running = 0; break; }
            break;
        }
        abfs_dispatch_request(ctx, fd, buf, (size_t)n);
    }

    free(buf);
    if (cloned) close(fd);
    return NULL;
}

static void set_sys_param_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) { (void)write(fd, val, strlen(val)); close(fd); }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    set_sys_param_str("/proc/self/oom_score_adj", "-950");
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    const char *mnt = (argc > 1 && argv[1][0] == '/') ? argv[1] : ABFS_DEFAULT_MOUNT;
    abfs_ctx_t ctx;
    abfs_ctx_init(&ctx, mnt);
    ctx.running = 1;

    /* Enable kernel FUSE io_uring transport parameter */
    set_sys_param_str("/sys/module/fuse/parameters/enable_uring", "1");

    mkdir(ctx.mountpoint, 0755);
    int ffd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (ffd < 0) {
        perror("android-bridge-fs: open /dev/fuse");
        return 1;
    }

    char opts[512];
    snprintf(opts, sizeof(opts),
             "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions,"
             "io_uring,max_background=128,congestion_threshold=96", ffd);
    if (mount("android-bridge-fs", ctx.mountpoint, "fuse.android-bridge-fs",
              MS_NOSUID | MS_NODEV, opts) != 0) {
        snprintf(opts, sizeof(opts),
                 "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions,"
                 "max_background=128,congestion_threshold=96", ffd);
        if (mount("android-bridge-fs", ctx.mountpoint, "fuse.android-bridge-fs",
                  MS_NOSUID | MS_NODEV, opts) != 0) {
            snprintf(opts, sizeof(opts),
                     "fd=%d,rootmode=40000,user_id=%u,group_id=%u,max_background=128",
                     ffd, (unsigned)getuid(), (unsigned)getgid());
            if (mount("android-bridge-fs", ctx.mountpoint, "fuse.android-bridge-fs",
                      MS_NOSUID | MS_NODEV, opts) != 0) {
                perror("android-bridge-fs: mount");
                close(ffd);
                return 1;
            }
        }
    }

    ctx.fuse_fd = ffd;
    write_heartbeat_tick(&ctx);
    pthread_create(&ctx.hb_th, NULL, abfs_heartbeat_thread, &ctx);
    pthread_create(&ctx.initd_fwd_th, NULL, abfs_initd_forward_thread, &ctx);

    pthread_t workers[ABFS_MAX_WORKERS];
    for (int i = 0; i < ABFS_MAX_WORKERS - 1; i++)
        pthread_create(&workers[i], NULL, abfs_worker_loop, &ctx);

    abfs_worker_loop(&ctx);

    ctx.running = 0;
    for (int i = 0; i < ABFS_MAX_WORKERS - 1; i++) pthread_join(workers[i], NULL);
    pthread_join(ctx.hb_th, NULL);
    pthread_join(ctx.initd_fwd_th, NULL);
    umount2(ctx.mountpoint, MNT_DETACH);
    close(ffd);
    return 0;
}
#endif /* SUBSTRATE_UNIT_TEST */
