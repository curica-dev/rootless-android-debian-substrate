/*
 * guest/desktop/substrate_async_io.h
 *
 * Non-blocking GLib/GIO I/O layer for all /android/... FUSE3 operations and
 * /run/substrate-initd.sock interactions across Substrate GTK4 binaries.
 *
 * Contract:
 *   - Scalar reads/writes/transactions execute on GTask worker threads.
 *   - Event JSONL streams and raw streams open O_NONBLOCK via GTask and attach
 *     GUnixInputStream + GPollableInputStream GSources driven by FUSE_POLL.
 *   - Zero blocking open/read/write/fopen on /android/... on the GTK main loop.
 */
#ifndef SUBSTRATE_ASYNC_IO_H
#define SUBSTRATE_ASYNC_IO_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#if defined(__has_include)
#  if __has_include(<gio/gunixinputstream.h>)
#    include <gio/gunixinputstream.h>
#  elif __has_include("/usr/include/gio-unix-2.0/gio/gunixinputstream.h")
#    include "/usr/include/gio-unix-2.0/gio/gunixinputstream.h"
#  else
#    include <gio/gunixinputstream.h>
#  endif
#else
#  include <gio/gunixinputstream.h>
#endif
#include <glib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SUBSTRATE_INITD_SOCK
#define SUBSTRATE_INITD_SOCK "/run/substrate-initd.sock"
#endif

#ifndef SUBSTRATE_DEFAULT_READ_MAX
#define SUBSTRATE_DEFAULT_READ_MAX (4U * 1024U * 1024U)
#endif

static inline void substrate_ct_zero(void *ptr, gsize len) {
    volatile guint8 *p = (volatile guint8 *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/* -------------------------------------------------------------------------
 * 1. Asynchronous Read (GTask worker thread)
 * ------------------------------------------------------------------------- */

typedef struct {
    char *path;
    gsize max_bytes;
} SubstrateReadReq;

typedef struct {
    char *data;
    gsize len;
} SubstrateByteBuf;

static inline void substrate_read_req_free(gpointer p) {
    SubstrateReadReq *req = (SubstrateReadReq *)p;
    if (!req) return;
    g_free(req->path);
    g_free(req);
}

static inline void substrate_byte_buf_free(gpointer p) {
    SubstrateByteBuf *buf = (SubstrateByteBuf *)p;
    if (!buf) return;
    g_free(buf->data);
    g_free(buf);
}

static inline void substrate_read_thread(GTask *task,
                                         gpointer source_object G_GNUC_UNUSED,
                                         gpointer task_data,
                                         GCancellable *cancellable) {
    SubstrateReadReq *req = (SubstrateReadReq *)task_data;
    if (!req || !req->path) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                "Invalid read path");
        return;
    }
    if (g_cancellable_set_error_if_cancelled(cancellable, NULL)) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                "Read cancelled");
        return;
    }

    int fd = open(req->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "open(%s) failed: %s", req->path, g_strerror(err));
        return;
    }

    gsize cap = 4096;
    gsize len = 0;
    char *buf = (char *)g_malloc(cap);
    gsize limit = req->max_bytes ? req->max_bytes : SUBSTRATE_DEFAULT_READ_MAX;

    while (len < limit) {
        if (g_cancellable_is_cancelled(cancellable)) {
            close(fd);
            g_free(buf);
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                    "Read cancelled");
            return;
        }
        if (cap - len < 1024 && cap < limit + 1) {
            gsize new_cap = cap * 2;
            if (new_cap > limit + 1) new_cap = limit + 1;
            if (new_cap > cap) {
                cap = new_cap;
                buf = (char *)g_realloc(buf, cap);
            }
        }
        gsize to_read = cap - len - 1;
        if (to_read > limit - len) to_read = limit - len;
        if (to_read == 0) break;

        ssize_t n = read(fd, buf + len, to_read);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) continue;
            close(fd);
            g_free(buf);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "read(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        if (n == 0) break;
        len += (gsize)n;
    }
    close(fd);

    buf = (char *)g_realloc(buf, len + 1);
    buf[len] = '\0';

    SubstrateByteBuf *res = g_new0(SubstrateByteBuf, 1);
    res->data = buf;
    res->len = len;
    g_task_return_pointer(task, res, substrate_byte_buf_free);
}

static inline void substrate_read_async(const char *path,
                                        gsize max_bytes,
                                        GCancellable *cancellable,
                                        GAsyncReadyCallback callback,
                                        gpointer user_data) {
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateReadReq *req = g_new0(SubstrateReadReq, 1);
    req->path = g_strdup(path);
    req->max_bytes = max_bytes;
    g_task_set_task_data(task, req, substrate_read_req_free);
    g_task_run_in_thread(task, substrate_read_thread);
    g_object_unref(task);
}

static inline char *substrate_read_finish(GAsyncResult *result,
                                          gsize *out_len,
                                          GError **error) {
    SubstrateByteBuf *res = (SubstrateByteBuf *)g_task_propagate_pointer(G_TASK(result), error);
    if (!res) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    char *data = res->data;
    if (out_len) *out_len = res->len;
    res->data = NULL;
    g_free(res);
    return data;
}

/* -------------------------------------------------------------------------
 * 2. Asynchronous Write (GTask worker thread)
 * ------------------------------------------------------------------------- */

typedef struct {
    char *path;
    guint8 *data;
    gsize len;
    gboolean create_trunc;
    mode_t mode;
} SubstrateWriteReq;

static inline void substrate_write_req_free(gpointer p) {
    SubstrateWriteReq *req = (SubstrateWriteReq *)p;
    if (!req) return;
    g_free(req->path);
    if (req->data) {
        substrate_ct_zero(req->data, req->len);
        g_free(req->data);
    }
    g_free(req);
}

static inline void substrate_write_thread(GTask *task,
                                          gpointer source_object G_GNUC_UNUSED,
                                          gpointer task_data,
                                          GCancellable *cancellable) {
    SubstrateWriteReq *req = (SubstrateWriteReq *)task_data;
    if (!req || !req->path) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                "Invalid write path");
        return;
    }
    if (g_cancellable_is_cancelled(cancellable)) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                "Write cancelled");
        return;
    }

    int flags = O_WRONLY | O_CLOEXEC;
    int fd;
    if (req->create_trunc) {
        flags |= O_CREAT | O_TRUNC;
        fd = open(req->path, flags, req->mode);
    } else {
        fd = open(req->path, flags);
    }
    if (fd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "open(%s) failed: %s", req->path, g_strerror(err));
        return;
    }

    gsize off = 0;
    while (off < req->len) {
        if (g_cancellable_is_cancelled(cancellable)) {
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                    "Write cancelled");
            return;
        }
        ssize_t n = write(fd, req->data + off, req->len - off);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) continue;
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "write(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        if (n == 0) {
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED,
                                    "write(%s) returned 0", req->path);
            return;
        }
        off += (gsize)n;
    }

    if (close(fd) < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "close(%s) failed: %s", req->path, g_strerror(err));
        return;
    }
    g_task_return_boolean(task, TRUE);
}

static inline void substrate_write_async(const char *path,
                                         const void *data,
                                         gssize len,
                                         GCancellable *cancellable,
                                         GAsyncReadyCallback callback,
                                         gpointer user_data) {
    gsize actual_len = (len < 0) ? (data ? strlen((const char *)data) : 0) : (gsize)len;
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateWriteReq *req = g_new0(SubstrateWriteReq, 1);
    req->path = g_strdup(path);
    req->len = actual_len;
    req->create_trunc = FALSE;
    req->mode = 0644;
    if (actual_len > 0 && data) {
        req->data = (guint8 *)g_memdup2(data, actual_len);
    }
    g_task_set_task_data(task, req, substrate_write_req_free);
    g_task_run_in_thread(task, substrate_write_thread);
    g_object_unref(task);
}

static inline void substrate_write_create_async(const char *path,
                                                const void *data,
                                                gssize len,
                                                mode_t mode,
                                                GCancellable *cancellable,
                                                GAsyncReadyCallback callback,
                                                gpointer user_data) {
    gsize actual_len = (len < 0) ? (data ? strlen((const char *)data) : 0) : (gsize)len;
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateWriteReq *req = g_new0(SubstrateWriteReq, 1);
    req->path = g_strdup(path);
    req->len = actual_len;
    req->create_trunc = TRUE;
    req->mode = mode;
    if (actual_len > 0 && data) {
        req->data = (guint8 *)g_memdup2(data, actual_len);
    }
    g_task_set_task_data(task, req, substrate_write_req_free);
    g_task_run_in_thread(task, substrate_write_thread);
    g_object_unref(task);
}

static inline gboolean substrate_write_finish(GAsyncResult *result, GError **error) {
    return g_task_propagate_boolean(G_TASK(result), error);
}

/* -------------------------------------------------------------------------
 * 3. Asynchronous O_RDWR Transaction (e.g. USSD, apk/<pkg>/start)
 * ------------------------------------------------------------------------- */

typedef struct {
    char *path;
    guint8 *req_data;
    gsize req_len;
    gsize max_reply_bytes;
} SubstrateTransactReq;

static inline void substrate_transact_req_free(gpointer p) {
    SubstrateTransactReq *req = (SubstrateTransactReq *)p;
    if (!req) return;
    g_free(req->path);
    if (req->req_data) {
        substrate_ct_zero(req->req_data, req->req_len);
        g_free(req->req_data);
    }
    g_free(req);
}

static inline void substrate_transact_thread(GTask *task,
                                             gpointer source_object G_GNUC_UNUSED,
                                             gpointer task_data,
                                             GCancellable *cancellable) {
    SubstrateTransactReq *req = (SubstrateTransactReq *)task_data;
    if (!req || !req->path) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                "Invalid transact path");
        return;
    }

    int fd = open(req->path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "open(O_RDWR, %s) failed: %s", req->path, g_strerror(err));
        return;
    }

    gsize off = 0;
    while (off < req->req_len) {
        if (g_cancellable_is_cancelled(cancellable)) {
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                    "Transaction cancelled");
            return;
        }
        ssize_t n = write(fd, req->req_data + off, req->req_len - off);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) continue;
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "write(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        off += (gsize)n;
    }

    gsize limit = req->max_reply_bytes ? req->max_reply_bytes : 65536;
    gsize cap = 4096;
    gsize len = 0;
    char *buf = (char *)g_malloc(cap);

    while (len < limit) {
        if (g_cancellable_is_cancelled(cancellable)) {
            close(fd);
            g_free(buf);
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                    "Transaction cancelled");
            return;
        }
        if (cap - len < 512 && cap < limit + 1) {
            gsize new_cap = cap * 2;
            if (new_cap > limit + 1) new_cap = limit + 1;
            if (new_cap > cap) {
                cap = new_cap;
                buf = (char *)g_realloc(buf, cap);
            }
        }
        gsize to_read = cap - len - 1;
        if (to_read > limit - len) to_read = limit - len;
        if (to_read == 0) break;

        ssize_t n = read(fd, buf + len, to_read);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) continue;
            if (len > 0 && (err == EAGAIN || err == EWOULDBLOCK)) break;
            close(fd);
            g_free(buf);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "read(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        if (n == 0) break;
        len += (gsize)n;
        /* Single FUSE reply read typically completes in one read for O_RDWR nodes */
        if ((gsize)n < to_read) break;
    }
    close(fd);

    buf = (char *)g_realloc(buf, len + 1);
    buf[len] = '\0';

    SubstrateByteBuf *res = g_new0(SubstrateByteBuf, 1);
    res->data = buf;
    res->len = len;
    g_task_return_pointer(task, res, substrate_byte_buf_free);
}

static inline void substrate_transact_async(const char *path,
                                            const void *req_data,
                                            gssize req_len,
                                            gsize max_reply_bytes,
                                            GCancellable *cancellable,
                                            GAsyncReadyCallback callback,
                                            gpointer user_data) {
    gsize actual_len = (req_len < 0) ? (req_data ? strlen((const char *)req_data) : 0) : (gsize)req_len;
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateTransactReq *req = g_new0(SubstrateTransactReq, 1);
    req->path = g_strdup(path);
    req->req_len = actual_len;
    req->max_reply_bytes = max_reply_bytes;
    if (actual_len > 0 && req_data) {
        req->req_data = (guint8 *)g_memdup2(req_data, actual_len);
    }
    g_task_set_task_data(task, req, substrate_transact_req_free);
    g_task_run_in_thread(task, substrate_transact_thread);
    g_object_unref(task);
}

static inline char *substrate_transact_finish(GAsyncResult *result,
                                              gsize *out_len,
                                              GError **error) {
    return substrate_read_finish(result, out_len, error);
}

/* -------------------------------------------------------------------------
 * 4. Asynchronous /android/security/luks_seal -> memfd Unsealing (GTask)
 * ------------------------------------------------------------------------- */

typedef struct {
    char *path;
    guint8 *secret;
    gsize secret_len;
} SubstrateLuksReq;

typedef struct {
    int memfd;
    int retry_after_sec;
} SubstrateLuksRes;

static inline void substrate_luks_req_free(gpointer p) {
    SubstrateLuksReq *req = (SubstrateLuksReq *)p;
    if (!req) return;
    g_free(req->path);
    if (req->secret) {
        substrate_ct_zero(req->secret, req->secret_len);
        g_free(req->secret);
    }
    g_free(req);
}

static inline void substrate_luks_res_free(gpointer p) {
    SubstrateLuksRes *res = (SubstrateLuksRes *)p;
    if (!res) return;
    if (res->memfd >= 0) close(res->memfd);
    g_free(res);
}

static inline int substrate_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int substrate_make_memfd_key(const guint8 *key, gsize key_len) {
    int mfd = memfd_create("substrate-luks-key", MFD_CLOEXEC);
    if (mfd < 0) return -1;
    gsize off = 0;
    while (off < key_len) {
        ssize_t n = write(mfd, key + off, key_len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(mfd);
            return -1;
        }
        off += (gsize)n;
    }
    if (lseek(mfd, 0, SEEK_SET) < 0) {
        close(mfd);
        return -1;
    }
    return mfd;
}

static inline int substrate_parse_retry_after(const char *txt) {
    if (!txt) return 0;
    const char *p = strstr(txt, "retry_after_sec");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            int val = atoi(p + 1);
            return val > 0 ? val : 0;
        }
    }
    if (g_ascii_strncasecmp(txt, "BACKOFF", 7) == 0 ||
        g_ascii_strncasecmp(txt, "RETRY", 5) == 0) {
        const char *q = txt;
        while (*q && !g_ascii_isdigit(*q)) q++;
        if (*q) {
            int val = atoi(q);
            return val > 0 ? val : 0;
        }
    }
    return 0;
}

static inline void substrate_luks_unseal_thread(GTask *task,
                                                gpointer source_object G_GNUC_UNUSED,
                                                gpointer task_data,
                                                GCancellable *cancellable) {
    SubstrateLuksReq *req = (SubstrateLuksReq *)task_data;
    if (!req || !req->path || !req->secret) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                "Invalid LUKS unseal request");
        return;
    }
    if (g_cancellable_is_cancelled(cancellable)) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                "Unseal cancelled");
        return;
    }

    struct stat st;
    int is_sock = (stat(req->path, &st) == 0 && S_ISSOCK(st.st_mode));
    int passed_fd = -1;
    guint8 reply[512];
    ssize_t rlen = 0;

    if (is_sock) {
        int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sfd < 0) {
            int err = errno;
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "socket() failed: %s", g_strerror(err));
            return;
        }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        g_strlcpy(addr.sun_path, req->path, sizeof(addr.sun_path));
        if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            int err = errno;
            close(sfd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "connect(%s) failed: %s", req->path, g_strerror(err));
            return;
        }

        gsize off = 0;
        while (off < req->secret_len) {
            ssize_t n = write(sfd, req->secret + off, req->secret_len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                int err = errno;
                close(sfd);
                g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                        "write(%s) failed: %s", req->path, g_strerror(err));
                return;
            }
            off += (gsize)n;
        }
        shutdown(sfd, SHUT_WR);

        struct iovec iov = { .iov_base = reply, .iov_len = sizeof(reply) - 1 };
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);

        rlen = recvmsg(sfd, &msg, MSG_CMSG_CLOEXEC);
        int recv_err = errno;
        close(sfd);
        if (rlen < 0) {
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(recv_err),
                                    "recvmsg(%s) failed: %s", req->path, g_strerror(recv_err));
            return;
        }
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(&passed_fd, CMSG_DATA(cm), sizeof(int));
                break;
            }
        }
    } else {
        guint8 salt32[32];
        gboolean have_salt = FALSE;
        const char *salt_paths[2] = { "/etc/substrate/luks_salt.bin", "/run/substrate-luks.salt" };
        for (int sp = 0; sp < 2 && !have_salt; sp++) {
            int s_fd = open(salt_paths[sp], O_RDONLY | O_CLOEXEC);
            if (s_fd >= 0) {
                if (read(s_fd, salt32, 32) == 32) have_salt = TRUE;
                close(s_fd);
            }
        }
        if (!have_salt) {
            GChecksum *cs = g_checksum_new(G_CHECKSUM_SHA256);
            static const char fallback_seed[] = "SUBSTRATE-MD-1.0-PERSIST-SALT";
            g_checksum_update(cs, (const guchar *)fallback_seed, sizeof(fallback_seed) - 1);
            gsize dlen = 32;
            g_checksum_get_digest(cs, salt32, &dlen);
            g_checksum_free(cs);
        }
        char *salt_b64 = g_base64_encode(salt32, 32);
        char *sec_str = g_strndup((const char *)req->secret, req->secret_len);
        /* Escape secret cleanly for JSON */
        GString *esc = g_string_new(NULL);
        for (const unsigned char *p = (const unsigned char *)sec_str; *p; p++) {
            if (*p == '"' || *p == '\\') { g_string_append_c(esc, '\\'); g_string_append_c(esc, (char)*p); }
            else if (*p < 0x20) g_string_append_printf(esc, "\\u%04x", (unsigned)*p);
            else g_string_append_c(esc, (char)*p);
        }
        char *json_req = g_strdup_printf("{\"secret\":\"%s\",\"salt_b64\":\"%s\"}",
                                         esc->str, salt_b64);
        gsize json_len = strlen(json_req);
        substrate_ct_zero(esc->str, esc->len);
        g_string_free(esc, TRUE);
        substrate_ct_zero(sec_str, strlen(sec_str));
        g_free(sec_str);
        g_free(salt_b64);

        int fd = open(req->path, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            int err = errno;
            substrate_ct_zero(json_req, json_len);
            g_free(json_req);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "open(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        gsize off = 0;
        while (off < json_len) {
            ssize_t n = write(fd, json_req + off, json_len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                int err = errno;
                close(fd);
                substrate_ct_zero(json_req, json_len);
                g_free(json_req);
                g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                        "write(%s) failed: %s", req->path, g_strerror(err));
                return;
            }
            off += (gsize)n;
        }
        substrate_ct_zero(json_req, json_len);
        g_free(json_req);

        rlen = read(fd, reply, sizeof(reply) - 1);
        int read_err = errno;
        close(fd);
        if (rlen < 0) {
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(read_err),
                                    "read(%s) failed: %s", req->path, g_strerror(read_err));
            return;
        }
    }

    reply[rlen > 0 ? rlen : 0] = '\0';

    if (passed_fd >= 0) {
        lseek(passed_fd, 0, SEEK_SET);
        SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
        res->memfd = passed_fd;
        res->retry_after_sec = 0;
        substrate_ct_zero(reply, sizeof(reply));
        g_task_return_pointer(task, res, substrate_luks_res_free);
        return;
    }

    /* Check if raw 64-byte master key was returned directly */
    if (rlen == 64) {
        int mfd = substrate_make_memfd_key(reply, 64);
        substrate_ct_zero(reply, sizeof(reply));
        if (mfd < 0) {
            g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED,
                                    "memfd_create failed");
            return;
        }
        SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
        res->memfd = mfd;
        g_task_return_pointer(task, res, substrate_luks_res_free);
        return;
    }

    /* Check if 128-hex-char key or JSON {"key_hex":"..."} or {"key_b64":"..."} */
    const char *txt = (const char *)reply;
    int retry_sec = substrate_parse_retry_after(txt);
    if (retry_sec > 0 || strstr(txt, "\"rc\":-") || g_str_has_prefix(txt, "ERR")) {
        SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
        res->memfd = -1;
        res->retry_after_sec = retry_sec;
        substrate_ct_zero(reply, sizeof(reply));
        g_task_return_pointer(task, res, substrate_luks_res_free);
        return;
    }

    const char *hex_start = NULL;
    const char *khex = strstr(txt, "\"key_hex\"");
    if (khex) {
        const char *q = strchr(khex + 9, '"');
        if (q) hex_start = q + 1;
    } else if (rlen >= 128) {
        hex_start = txt;
    }

    if (hex_start) {
        guint8 key64[64];
        gboolean ok = TRUE;
        for (int i = 0; i < 64; i++) {
            int hi = substrate_hex_nibble(hex_start[i * 2]);
            int lo = substrate_hex_nibble(hex_start[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                ok = FALSE;
                break;
            }
            key64[i] = (guint8)((hi << 4) | lo);
        }
        if (ok) {
            int mfd = substrate_make_memfd_key(key64, 64);
            substrate_ct_zero(key64, sizeof(key64));
            substrate_ct_zero(reply, sizeof(reply));
            if (mfd >= 0) {
                SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
                res->memfd = mfd;
                g_task_return_pointer(task, res, substrate_luks_res_free);
                return;
            }
        }
        substrate_ct_zero(key64, sizeof(key64));
    }

    const char *kb64 = strstr(txt, "\"key_b64\"");
    if (kb64) {
        const char *q1 = strchr(kb64 + 9, '"');
        const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
        if (q1 && q2 && q2 > q1 + 1) {
            char *b64s = g_strndup(q1 + 1, (gsize)(q2 - (q1 + 1)));
            gsize out_l = 0;
            guchar *dec = g_base64_decode(b64s, &out_l);
            substrate_ct_zero(b64s, strlen(b64s));
            g_free(b64s);
            if (dec && out_l > 0) {
                int mfd = substrate_make_memfd_key(dec, out_l);
                substrate_ct_zero(dec, out_l);
                g_free(dec);
                substrate_ct_zero(reply, sizeof(reply));
                if (mfd >= 0) {
                    SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
                    res->memfd = mfd;
                    g_task_return_pointer(task, res, substrate_luks_res_free);
                    return;
                }
            }
            if (dec) {
                substrate_ct_zero(dec, out_l);
                g_free(dec);
            }
        }
    }

    substrate_ct_zero(reply, sizeof(reply));
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                            "Authentication failed or unseal rejected");
}

static inline void substrate_luks_unseal_async(const char *path,
                                               const char *secret,
                                               gssize secret_len,
                                               GCancellable *cancellable,
                                               GAsyncReadyCallback callback,
                                               gpointer user_data) {
    gsize slen = (secret_len < 0) ? (secret ? strlen(secret) : 0) : (gsize)secret_len;
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateLuksReq *req = g_new0(SubstrateLuksReq, 1);
    req->path = g_strdup(path);
    req->secret_len = slen;
    if (slen > 0 && secret) {
        req->secret = (guint8 *)g_memdup2(secret, slen);
    } else {
        req->secret = (guint8 *)g_strdup("");
    }
    g_task_set_task_data(task, req, substrate_luks_req_free);
    g_task_run_in_thread(task, substrate_luks_unseal_thread);
    g_object_unref(task);
}

static inline gboolean substrate_luks_unseal_finish(GAsyncResult *result,
                                                    int *out_memfd,
                                                    int *out_retry_after_sec,
                                                    GError **error) {
    if (out_memfd) *out_memfd = -1;
    if (out_retry_after_sec) *out_retry_after_sec = 0;

    SubstrateLuksRes *res = (SubstrateLuksRes *)g_task_propagate_pointer(G_TASK(result), error);
    if (!res) return FALSE;
    if (res->memfd < 0) {
        if (out_retry_after_sec) *out_retry_after_sec = res->retry_after_sec;
        g_free(res);
        if (error && !*error) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                        "Unseal rejected (backoff active)");
        }
        return FALSE;
    }
    if (out_memfd) {
        *out_memfd = res->memfd;
        res->memfd = -1;
    }
    substrate_luks_res_free(res);
    return TRUE;
}

static inline void substrate_luks_report_thread(GTask *task,
                                                gpointer source_object G_GNUC_UNUSED,
                                                gpointer task_data,
                                                GCancellable *cancellable) {
    SubstrateLuksReq *req = (SubstrateLuksReq *)task_data;
    if (g_cancellable_set_error_if_cancelled(cancellable, NULL)) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Cancelled");
        return;
    }
    gboolean ok_flag = (req->secret && req->secret_len > 0 && req->secret[0] == '1');
    const char *payload = ok_flag ? "{\"action\":\"verify_succeeded\"}\n"
                                  : "{\"action\":\"verify_failed\"}\n";
    int fd = open(req->path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "open(%s) failed: %s", req->path, g_strerror(err));
        return;
    }
    size_t plen = strlen(payload);
    size_t off = 0;
    while (off < plen) {
        ssize_t w = write(fd, payload + off, plen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "write(%s) failed: %s", req->path, g_strerror(err));
            return;
        }
        off += (size_t)w;
    }
    char reply[512];
    ssize_t rlen = read(fd, reply, sizeof(reply) - 1);
    close(fd);
    reply[rlen > 0 ? rlen : 0] = '\0';
    int retry_sec = substrate_parse_retry_after(reply);
    SubstrateLuksRes *res = g_new0(SubstrateLuksRes, 1);
    res->memfd = ok_flag ? 0 : -1;
    res->retry_after_sec = retry_sec;
    g_task_return_pointer(task, res, substrate_luks_res_free);
}

static inline void substrate_luks_report_result_async(const char *path,
                                                      gboolean succeeded,
                                                      GCancellable *cancellable,
                                                      GAsyncReadyCallback callback,
                                                      gpointer user_data) {
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateLuksReq *req = g_new0(SubstrateLuksReq, 1);
    req->path = g_strdup(path);
    req->secret_len = 1;
    req->secret = (guint8 *)g_strdup(succeeded ? "1" : "0");
    g_task_set_task_data(task, req, substrate_luks_req_free);
    g_task_run_in_thread(task, substrate_luks_report_thread);
    g_object_unref(task);
}

static inline gboolean substrate_luks_report_result_finish(GAsyncResult *result,
                                                           int *out_retry_after_sec,
                                                           GError **error) {
    if (out_retry_after_sec) *out_retry_after_sec = 0;
    SubstrateLuksRes *res = (SubstrateLuksRes *)g_task_propagate_pointer(G_TASK(result), error);
    if (!res) return FALSE;
    if (out_retry_after_sec) *out_retry_after_sec = res->retry_after_sec;
    gboolean ok = (res->memfd >= 0);
    g_free(res);
    return ok;
}

/* -------------------------------------------------------------------------
 * 5. Non-blocking /run/substrate-initd.sock Datagram Helpers
 * ------------------------------------------------------------------------- */

static inline int substrate_initd_dgram_open(void) {
    return socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
}

static inline gboolean substrate_initd_dgram_send(int sfd, const char *cmd) {
    if (sfd < 0 || !cmd) return FALSE;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    g_strlcpy(addr.sun_path, SUBSTRATE_INITD_SOCK, sizeof(addr.sun_path));
    ssize_t n = sendto(sfd, cmd, strlen(cmd), MSG_DONTWAIT,
                       (struct sockaddr *)&addr, sizeof(addr));
    return (n >= 0);
}

typedef struct {
    char *sock_path;
    char *cmd;
    gboolean wait_reply;
} SubstrateDgramReq;

static inline void substrate_dgram_req_free(gpointer p) {
    SubstrateDgramReq *req = (SubstrateDgramReq *)p;
    if (!req) return;
    g_free(req->sock_path);
    g_free(req->cmd);
    g_free(req);
}

static inline void substrate_dgram_thread(GTask *task,
                                          gpointer source_object G_GNUC_UNUSED,
                                          gpointer task_data,
                                          GCancellable *cancellable G_GNUC_UNUSED) {
    SubstrateDgramReq *req = (SubstrateDgramReq *)task_data;
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "socket() failed: %s", g_strerror(err));
        return;
    }

    if (req->wait_reply) {
        struct sockaddr_un client_addr;
        memset(&client_addr, 0, sizeof(client_addr));
        client_addr.sun_family = AF_UNIX;
        /* Autobind abstract/unique client socket name so initd can sendto() back */
        if (bind(sfd, (struct sockaddr *)&client_addr, sizeof(sa_family_t)) < 0) {
            int err = errno;
            close(sfd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "autobind failed: %s", g_strerror(err));
            return;
        }
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    struct sockaddr_un peer;
    memset(&peer, 0, sizeof(peer));
    peer.sun_family = AF_UNIX;
    g_strlcpy(peer.sun_path, req->sock_path, sizeof(peer.sun_path));

    if (sendto(sfd, req->cmd, strlen(req->cmd), 0,
               (struct sockaddr *)&peer, sizeof(peer)) < 0) {
        int err = errno;
        close(sfd);
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "sendto(%s) failed: %s", req->sock_path, g_strerror(err));
        return;
    }

    char *out = NULL;
    if (req->wait_reply) {
        char buf[16384];
        ssize_t n = recv(sfd, buf, sizeof(buf) - 1, 0);
        if (n < 0) {
            int err = errno;
            close(sfd);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "recv(%s) failed: %s", req->sock_path, g_strerror(err));
            return;
        }
        buf[n] = '\0';
        out = g_strdup(buf);
    } else {
        out = g_strdup("OK\n");
    }
    close(sfd);
    g_task_return_pointer(task, out, g_free);
}

static inline void substrate_dgram_transact_async(const char *sock_path,
                                                  const char *cmd,
                                                  gboolean wait_reply,
                                                  GCancellable *cancellable,
                                                  GAsyncReadyCallback callback,
                                                  gpointer user_data) {
    GTask *task = g_task_new(NULL, cancellable, callback, user_data);
    SubstrateDgramReq *req = g_new0(SubstrateDgramReq, 1);
    req->sock_path = g_strdup(sock_path ? sock_path : SUBSTRATE_INITD_SOCK);
    req->cmd = g_strdup(cmd);
    req->wait_reply = wait_reply;
    g_task_set_task_data(task, req, substrate_dgram_req_free);
    g_task_run_in_thread(task, substrate_dgram_thread);
    g_object_unref(task);
}

static inline char *substrate_dgram_transact_finish(GAsyncResult *result, GError **error) {
    return (char *)g_task_propagate_pointer(G_TASK(result), error);
}

/* -------------------------------------------------------------------------
 * 6. Passive JSONL & Raw Stream Watchers (GTask open + GUnixInputStream +
 *    GPollableInputStream GSource for FUSE_POLL)
 * ------------------------------------------------------------------------- */

typedef void (*SubstrateJsonlLineCallback)(const char *line, gpointer user_data);
typedef void (*SubstrateRawChunkCallback)(const guint8 *data, gsize len, gpointer user_data);

typedef struct _SubstrateStreamWatcher {
    gint ref_count;
    char *path;
    gboolean raw_mode;
    SubstrateJsonlLineCallback on_line;
    SubstrateRawChunkCallback on_chunk;
    gpointer user_data;
    GDestroyNotify destroy_notify;
    GCancellable *cancellable;
    GInputStream *stream;
    GSource *source;
    GString *line_buf;
    guint retry_timer_id;
    gboolean stopped;
} SubstrateStreamWatcher;

typedef SubstrateStreamWatcher SubstrateJsonlWatcher;
typedef SubstrateStreamWatcher SubstrateRawWatcher;

static inline SubstrateStreamWatcher *substrate_watcher_ref(SubstrateStreamWatcher *w) {
    g_atomic_int_inc(&w->ref_count);
    return w;
}

static inline void substrate_watcher_unref(SubstrateStreamWatcher *w) {
    if (!w) return;
    if (g_atomic_int_dec_and_test(&w->ref_count)) {
        if (w->destroy_notify && w->user_data) {
            w->destroy_notify(w->user_data);
            w->user_data = NULL;
        }
        g_clear_object(&w->stream);
        g_clear_object(&w->cancellable);
        if (w->line_buf) g_string_free(w->line_buf, TRUE);
        g_free(w->path);
        g_free(w);
    }
}

static inline void substrate_watcher_start_open(SubstrateStreamWatcher *w);

static inline gboolean substrate_watcher_retry_cb(gpointer data) {
    SubstrateStreamWatcher *w = (SubstrateStreamWatcher *)data;
    w->retry_timer_id = 0;
    if (!w->stopped) {
        substrate_watcher_start_open(w);
    }
    substrate_watcher_unref(w);
    return G_SOURCE_REMOVE;
}

static inline void substrate_watcher_schedule_retry(SubstrateStreamWatcher *w, guint ms) {
    if (w->stopped || w->retry_timer_id != 0) return;
    w->retry_timer_id = g_timeout_add(ms, substrate_watcher_retry_cb, substrate_watcher_ref(w));
}

static inline gboolean substrate_watcher_pollable_cb(GObject *pollable_obj, gpointer data) {
    SubstrateStreamWatcher *w = (SubstrateStreamWatcher *)data;
    if (w->stopped) {
        return G_SOURCE_REMOVE;
    }

    GPollableInputStream *pstream = G_POLLABLE_INPUT_STREAM(pollable_obj);
    guint8 buf[4096];

    for (;;) {
        GError *err = NULL;
        gssize n = g_pollable_input_stream_read_nonblocking(
            pstream, buf, sizeof(buf), w->cancellable, &err);

        if (n > 0) {
            if (w->raw_mode) {
                if (w->on_chunk && !w->stopped) {
                    w->on_chunk(buf, (gsize)n, w->user_data);
                }
            } else {
                g_string_append_len(w->line_buf, (const char *)buf, n);
                char *nl;
                while (!w->stopped &&
                       (nl = (char *)memchr(w->line_buf->str, '\n', w->line_buf->len)) != NULL) {
                    gsize line_len = (gsize)(nl - w->line_buf->str);
                    while (line_len > 0 && w->line_buf->str[line_len - 1] == '\r') {
                        line_len--;
                    }
                    char *line = g_strndup(w->line_buf->str, line_len);
                    g_string_erase(w->line_buf, 0, (gsize)(nl - w->line_buf->str) + 1);
                    if (w->on_line && line[0] != '\0') {
                        w->on_line(line, w->user_data);
                    }
                    g_free(line);
                }
            }
            if (w->stopped) return G_SOURCE_REMOVE;
            continue;
        }

        if (n < 0) {
            if (g_error_matches(err, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK)) {
                g_error_free(err);
                return G_SOURCE_CONTINUE;
            }
            g_clear_error(&err);
        }

        /* EOF or FUSE stream reset (e.g. android-bridge-fs respawn) -> reopen asynchronously */
        if (w->source) {
            g_source_unref(w->source);
            w->source = NULL;
        }
        g_clear_object(&w->stream);
        if (!w->stopped) {
            substrate_watcher_schedule_retry(w, 1000);
        }
        return G_SOURCE_REMOVE;
    }
}

static inline void substrate_watcher_open_thread(GTask *task,
                                                 gpointer source_object G_GNUC_UNUSED,
                                                 gpointer task_data,
                                                 GCancellable *cancellable) {
    const char *path = (const char *)task_data;
    if (g_cancellable_is_cancelled(cancellable)) {
        g_task_return_int(task, -ECANCELED);
        return;
    }
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        g_task_return_int(task, -errno);
        return;
    }
    g_task_return_int(task, fd);
}

static inline void substrate_watcher_open_done(GObject *source G_GNUC_UNUSED,
                                               GAsyncResult *result,
                                               gpointer data) {
    SubstrateStreamWatcher *w = (SubstrateStreamWatcher *)data;
    GError *err = NULL;
    gssize fd_or_err = g_task_propagate_int(G_TASK(result), &err);
    g_clear_error(&err);

    if (w->stopped) {
        if (fd_or_err >= 0) close((int)fd_or_err);
        substrate_watcher_unref(w);
        return;
    }

    if (fd_or_err < 0) {
        substrate_watcher_schedule_retry(w, 1500);
        substrate_watcher_unref(w);
        return;
    }

    int fd = (int)fd_or_err;
    w->stream = g_unix_input_stream_new(fd, TRUE);
    GSource *src = g_pollable_input_stream_create_source(
        G_POLLABLE_INPUT_STREAM(w->stream), w->cancellable);
    g_source_set_callback(src, G_SOURCE_FUNC(substrate_watcher_pollable_cb),
                          substrate_watcher_ref(w), (GDestroyNotify)substrate_watcher_unref);
    g_source_attach(src, NULL);
    w->source = src;

    substrate_watcher_unref(w);
}

static inline void substrate_watcher_start_open(SubstrateStreamWatcher *w) {
    if (w->stopped) return;
    GTask *task = g_task_new(NULL, w->cancellable, substrate_watcher_open_done,
                             substrate_watcher_ref(w));
    g_task_set_task_data(task, g_strdup(w->path), g_free);
    g_task_run_in_thread(task, substrate_watcher_open_thread);
    g_object_unref(task);
}

static inline SubstrateJsonlWatcher *substrate_watch_jsonl_stream(
    const char *path,
    SubstrateJsonlLineCallback on_line,
    gpointer user_data,
    GDestroyNotify destroy_notify) {
    SubstrateStreamWatcher *w = g_new0(SubstrateStreamWatcher, 1);
    w->ref_count = 1;
    w->path = g_strdup(path);
    w->raw_mode = FALSE;
    w->on_line = on_line;
    w->user_data = user_data;
    w->destroy_notify = destroy_notify;
    w->cancellable = g_cancellable_new();
    w->line_buf = g_string_new(NULL);
    substrate_watcher_start_open(w);
    return w;
}

static inline SubstrateRawWatcher *substrate_watch_raw_stream(
    const char *path,
    SubstrateRawChunkCallback on_chunk,
    gpointer user_data,
    GDestroyNotify destroy_notify) {
    SubstrateStreamWatcher *w = g_new0(SubstrateStreamWatcher, 1);
    w->ref_count = 1;
    w->path = g_strdup(path);
    w->raw_mode = TRUE;
    w->on_chunk = on_chunk;
    w->user_data = user_data;
    w->destroy_notify = destroy_notify;
    w->cancellable = g_cancellable_new();
    substrate_watcher_start_open(w);
    return w;
}

static inline void substrate_stream_watcher_stop(SubstrateStreamWatcher *w) {
    if (!w) return;
    w->stopped = TRUE;
    if (w->cancellable) {
        g_cancellable_cancel(w->cancellable);
    }
    if (w->retry_timer_id != 0) {
        g_source_remove(w->retry_timer_id);
        w->retry_timer_id = 0;
    }
    if (w->source) {
        g_source_destroy(w->source);
        g_source_unref(w->source);
        w->source = NULL;
    }
    g_clear_object(&w->stream);
    substrate_watcher_unref(w);
}

static inline void substrate_jsonl_watcher_stop(SubstrateJsonlWatcher *w) {
    substrate_stream_watcher_stop(w);
}

static inline void substrate_raw_watcher_stop(SubstrateRawWatcher *w) {
    substrate_stream_watcher_stop(w);
}

/* -------------------------------------------------------------------------
 * 7. Lightweight Self-Contained JSON Helpers (Zero external deps)
 * ------------------------------------------------------------------------- */

static inline char *substrate_json_escape(const char *s) {
    if (!s) return g_strdup("");
    GString *out = g_string_new(NULL);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"':  g_string_append(out, "\\\""); break;
        case '\\': g_string_append(out, "\\\\"); break;
        case '\b': g_string_append(out, "\\b"); break;
        case '\f': g_string_append(out, "\\f"); break;
        case '\n': g_string_append(out, "\\n"); break;
        case '\r': g_string_append(out, "\\r"); break;
        case '\t': g_string_append(out, "\\t"); break;
        default:
            if (*p < 0x20) {
                g_string_append_printf(out, "\\u%04x", (unsigned)*p);
            } else {
                g_string_append_c(out, (char)*p);
            }
            break;
        }
    }
    return g_string_free(out, FALSE);
}

static inline const char *substrate_json_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static inline const char *substrate_json_skip_string(const char *p) {
    if (!p || *p != '"') return p;
    p++;
    while (*p) {
        if (*p == '\\' && p[1]) {
            p += 2;
        } else if (*p == '"') {
            return p + 1;
        } else {
            p++;
        }
    }
    return p;
}

static inline const char *substrate_json_skip_value(const char *p) {
    p = substrate_json_skip_ws(p);
    if (!p || !*p) return p;
    if (*p == '"') return substrate_json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char open_c = *p;
        char close_c = (open_c == '{') ? '}' : ']';
        int depth = 1;
        p++;
        while (*p && depth > 0) {
            if (*p == '"') {
                p = substrate_json_skip_string(p);
            } else {
                if (*p == open_c) depth++;
                else if (*p == close_c) depth--;
                p++;
            }
        }
        return p;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

static inline char *substrate_json_unquote(const char *start, const char *end) {
    if (!start || !end || end < start + 2 || *start != '"') return NULL;
    GString *out = g_string_new(NULL);
    for (const char *p = start + 1; p < end - 1; p++) {
        if (*p == '\\' && p + 1 < end - 1) {
            p++;
            switch (*p) {
            case '"':  g_string_append_c(out, '"'); break;
            case '\\': g_string_append_c(out, '\\'); break;
            case '/':  g_string_append_c(out, '/'); break;
            case 'b':  g_string_append_c(out, '\b'); break;
            case 'f':  g_string_append_c(out, '\f'); break;
            case 'n':  g_string_append_c(out, '\n'); break;
            case 'r':  g_string_append_c(out, '\r'); break;
            case 't':  g_string_append_c(out, '\t'); break;
            case 'u':
                if (p + 4 < end - 1) {
                    unsigned int cp = 0;
                    for (int i = 1; i <= 4; i++) {
                        int nib = substrate_hex_nibble(p[i]);
                        if (nib < 0) { cp = '?'; break; }
                        cp = (cp << 4) | (unsigned int)nib;
                    }
                    g_string_append_unichar(out, (gunichar)cp);
                    p += 4;
                }
                break;
            default:
                g_string_append_c(out, *p);
                break;
            }
        } else {
            g_string_append_c(out, *p);
        }
    }
    return g_string_free(out, FALSE);
}

static inline const char *substrate_json_find_field_ptr(const char *json,
                                                        const char *key,
                                                        const char **out_end) {
    if (!json || !key) return NULL;
    const char *p = substrate_json_skip_ws(json);
    if (!p || *p != '{') return NULL;
    p++;
    gsize key_len = strlen(key);

    while (*p) {
        p = substrate_json_skip_ws(p);
        if (*p == '}') break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;

        const char *kstart = p;
        const char *kend = substrate_json_skip_string(p);
        char *kname = substrate_json_unquote(kstart, kend);
        p = substrate_json_skip_ws(kend);
        if (*p != ':') {
            g_free(kname);
            break;
        }
        p = substrate_json_skip_ws(p + 1);
        const char *vstart = p;
        const char *vend = substrate_json_skip_value(vstart);

        if (kname && strlen(kname) == key_len && strcmp(kname, key) == 0) {
            g_free(kname);
            if (out_end) *out_end = vend;
            return vstart;
        }
        g_free(kname);
        p = vend;
    }
    return NULL;
}

static inline char *substrate_json_find_field_raw(const char *json, const char *key) {
    const char *vend = NULL;
    const char *vstart = substrate_json_find_field_ptr(json, key, &vend);
    if (!vstart || !vend || vend <= vstart) return NULL;
    return g_strndup(vstart, (gsize)(vend - vstart));
}

static inline char *substrate_json_get_string(const char *json, const char *key) {
    const char *vend = NULL;
    const char *vstart = substrate_json_find_field_ptr(json, key, &vend);
    if (!vstart || !vend || *vstart != '"') return NULL;
    return substrate_json_unquote(vstart, vend);
}

static inline gint64 substrate_json_get_int64(const char *json, const char *key, gint64 defval) {
    const char *vend = NULL;
    const char *vstart = substrate_json_find_field_ptr(json, key, &vend);
    if (!vstart || !vend || vstart == vend) return defval;
    if (*vstart == '"') {
        char *s = substrate_json_unquote(vstart, vend);
        if (!s) return defval;
        char *endp = NULL;
        gint64 v = g_ascii_strtoll(s, &endp, 10);
        gboolean ok = (endp && endp != s);
        g_free(s);
        return ok ? v : defval;
    }
    char *raw = g_strndup(vstart, (gsize)(vend - vstart));
    char *endp = NULL;
    gint64 v = g_ascii_strtoll(raw, &endp, 10);
    gboolean ok = (endp && endp != raw);
    g_free(raw);
    return ok ? v : defval;
}

static inline gdouble substrate_json_get_double(const char *json, const char *key, gdouble defval) {
    const char *vend = NULL;
    const char *vstart = substrate_json_find_field_ptr(json, key, &vend);
    if (!vstart || !vend || vstart == vend) return defval;
    char *raw = (*vstart == '"') ? substrate_json_unquote(vstart, vend)
                                 : g_strndup(vstart, (gsize)(vend - vstart));
    if (!raw) return defval;
    char *endp = NULL;
    gdouble v = g_ascii_strtod(raw, &endp);
    gboolean ok = (endp && endp != raw);
    g_free(raw);
    return ok ? v : defval;
}

static inline gboolean substrate_json_get_bool(const char *json, const char *key, gboolean defval) {
    const char *vend = NULL;
    const char *vstart = substrate_json_find_field_ptr(json, key, &vend);
    if (!vstart || !vend) return defval;
    gsize len = (gsize)(vend - vstart);
    if ((len == 4 && g_ascii_strncasecmp(vstart, "true", 4) == 0) ||
        (len == 3 && strncmp(vstart, "\"1\"", 3) == 0) ||
        (len == 1 && *vstart == '1')) {
        return TRUE;
    }
    if ((len == 5 && g_ascii_strncasecmp(vstart, "false", 5) == 0) ||
        (len == 3 && strncmp(vstart, "\"0\"", 3) == 0) ||
        (len == 1 && *vstart == '0')) {
        return FALSE;
    }
    return defval;
}

typedef void (*SubstrateJsonArrayObjectCb)(const char *obj_json, gpointer user_data);
typedef void (*SubstrateJsonArrayStringCb)(const char *str_val, gpointer user_data);

static inline void substrate_json_iter_array_objects(const char *arr_json,
                                                     SubstrateJsonArrayObjectCb cb,
                                                     gpointer user_data) {
    if (!arr_json || !cb) return;
    const char *p = substrate_json_skip_ws(arr_json);
    if (*p == '{') {
        /* Convenience: try common array wrapper keys if caller passed a wrapper object */
        const char *keys[] = { "items", "packages", "devices", "networks", "calls",
                               "processes", "zones", "clients", "forwards", "apns", NULL };
        for (int i = 0; keys[i]; i++) {
            const char *vend = NULL;
            const char *vstart = substrate_json_find_field_ptr(p, keys[i], &vend);
            if (vstart && *vstart == '[') {
                p = vstart;
                break;
            }
        }
    }
    if (!p || *p != '[') return;
    p++;
    while (*p) {
        p = substrate_json_skip_ws(p);
        if (*p == ']') break;
        if (*p == ',') { p++; continue; }
        const char *vend = substrate_json_skip_value(p);
        if (*p == '{' && vend > p) {
            char *slice = g_strndup(p, (gsize)(vend - p));
            cb(slice, user_data);
            g_free(slice);
        }
        p = vend;
    }
}

static inline void substrate_json_iter_array_strings(const char *arr_json,
                                                     SubstrateJsonArrayStringCb cb,
                                                     gpointer user_data) {
    if (!arr_json || !cb) return;
    const char *p = substrate_json_skip_ws(arr_json);
    if (!p || *p != '[') return;
    p++;
    while (*p) {
        p = substrate_json_skip_ws(p);
        if (*p == ']') break;
        if (*p == ',') { p++; continue; }
        const char *vend = substrate_json_skip_value(p);
        if (*p == '"' && vend > p + 1) {
            char *s = substrate_json_unquote(p, vend);
            if (s) {
                cb(s, user_data);
                g_free(s);
            }
        }
        p = vend;
    }
}

static inline char *substrate_event_get_name(const char *json) {
    char *ev = substrate_json_get_string(json, "event");
    if (!ev) ev = substrate_json_get_string(json, "type");
    return ev;
}

static inline char *substrate_event_get_string(const char *json, const char *key) {
    char *v = substrate_json_get_string(json, key);
    if (v) return v;
    char *data = substrate_json_find_field_raw(json, "data");
    if (data) {
        v = substrate_json_get_string(data, key);
        g_free(data);
    }
    return v;
}

static inline gint64 substrate_event_get_int64(const char *json, const char *key, gint64 defval) {
    gint64 sentinel = G_MININT64 + 7;
    gint64 v = substrate_json_get_int64(json, key, sentinel);
    if (v != sentinel) return v;
    char *data = substrate_json_find_field_raw(json, "data");
    if (data) {
        v = substrate_json_get_int64(data, key, sentinel);
        g_free(data);
        if (v != sentinel) return v;
    }
    return defval;
}

#ifdef __cplusplus
}
#endif

#endif /* SUBSTRATE_ASYNC_IO_H */
