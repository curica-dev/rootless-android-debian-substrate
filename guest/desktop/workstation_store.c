/*
 * guest/desktop/workstation_store.c
 *
 * Unified Software Store:
 *   1. Debian 13.8 apt / AppStream track (isolated in /sys/fs/cgroup/batch.slice)
 *   2. F-Droid index-v2.json track (cryptographic SHA-256 verification,
 *      silent /android/apk/install, icon.png fetch, .desktop generation
 *      targeting /usr/bin/apk-run)
 *
 * Strict Non-Blocking Contract:
 *   All /android/... I/O executes strictly via substrate_async_io.h.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "substrate_async_io.h"

typedef struct {
    AdwApplication *app;
    GtkWidget *window;
    AdwToastOverlay *toast_overlay;
    AdwViewStack *stack;

    /* Debian apt / AppStream tab */
    GtkWidget *apt_search_entry;
    GtkWidget *apt_list;

    /* F-Droid tab */
    GtkWidget *fdroid_url_entry;
    GtkWidget *fdroid_search_entry;
    GtkWidget *fdroid_list;
    char *fdroid_index_json;

    /* Installed APKs tab */
    GtkWidget *installed_list;

    /* Activity log */
    GtkTextView *log_view;

    GCancellable *cancellable;
    SubstrateJsonlWatcher *apk_events_w;
} StoreState;

typedef struct {
    StoreState *st;
    char *pkg_id;
    char *label;
    char *apk_url;
    char *expected_sha256;
    gint64 expected_size;
} FdroidItemCtx;

static void fdroid_item_ctx_free(gpointer p, GClosure *closure G_GNUC_UNUSED) {
    FdroidItemCtx *c = (FdroidItemCtx *)p;
    if (!c) return;
    g_free(c->pkg_id);
    g_free(c->label);
    g_free(c->apk_url);
    g_free(c->expected_sha256);
    g_free(c);
}

static void store_log(StoreState *st, const char *fmt, ...) G_GNUC_PRINTF(2, 3);
static void store_log(StoreState *st, const char *fmt, ...) {
    if (!st->log_view) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);

    GtkTextBuffer *buf = gtk_text_view_get_buffer(st->log_view);
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);
    gtk_text_buffer_insert(buf, &end, msg, -1);
    gtk_text_buffer_insert(buf, &end, "\n", 1);
    g_free(msg);
}

static void toast_msg(StoreState *st, const char *msg) {
    if (!st->toast_overlay || !msg) return;
    AdwToast *t = adw_toast_new(msg);
    adw_toast_set_timeout(t, 3);
    adw_toast_overlay_add_toast(st->toast_overlay, t);
}

static void refresh_installed_apks(StoreState *st);

/* -------------------------------------------------------------------------
 * batch.slice Cgroup Child Setup for apt / AppStream
 * ------------------------------------------------------------------------- */

static void batch_slice_child_setup(gpointer ud G_GNUC_UNUSED) {
    int fd = open("/sys/fs/cgroup/batch.slice/cgroup.procs", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        char pid_s[32];
        int len = snprintf(pid_s, sizeof(pid_s), "%d\n", (int)getpid());
        if (len > 0) {
            ssize_t wr = write(fd, pid_s, (size_t)len);
            (void)wr;
        }
        close(fd);
    }
}

static GSubprocess *spawn_in_batch_slice(const char * const *argv,
                                         GSubprocessFlags flags,
                                         GError **error) {
    GSubprocessLauncher *launcher = g_subprocess_launcher_new(flags);
    g_subprocess_launcher_set_child_setup(launcher, batch_slice_child_setup, NULL, NULL);
    GSubprocess *proc = g_subprocess_launcher_spawnv(launcher, argv, error);
    g_object_unref(launcher);
    return proc;
}

/* -------------------------------------------------------------------------
 * Track 1: Debian apt + AppStream
 * ------------------------------------------------------------------------- */

typedef struct {
    StoreState *st;
    char *pkg_name;
    char *action;
} AptOpCtx;

static void apt_op_ctx_free(AptOpCtx *c) {
    if (!c) return;
    g_free(c->pkg_name);
    g_free(c->action);
    g_free(c);
}

static void on_apt_op_done(GObject *source, GAsyncResult *res, gpointer ud) {
    AptOpCtx *ctx = (AptOpCtx *)ud;
    StoreState *st = ctx->st;
    GError *err = NULL;
    char *out = NULL, *errout = NULL;
    gboolean ok = g_subprocess_communicate_utf8_finish(
        G_SUBPROCESS(source), res, &out, &errout, &err);

    if (!ok || !g_subprocess_get_successful(G_SUBPROCESS(source))) {
        store_log(st, "[apt] %s %s failed: %s %s",
                  ctx->action, ctx->pkg_name ? ctx->pkg_name : "",
                  err ? err->message : "", errout ? errout : "");
        toast_msg(st, "apt operation failed (see log)");
    } else {
        store_log(st, "[apt] %s %s succeeded", ctx->action,
                  ctx->pkg_name ? ctx->pkg_name : "");
        toast_msg(st, "apt transaction complete (sysdelta notified)");
        substrate_dgram_transact_async(SUBSTRATE_INITD_SOCK, "APT_SYNC", TRUE,
                                       st->cancellable, NULL, NULL);
    }
    g_clear_error(&err);
    g_free(out);
    g_free(errout);
    apt_op_ctx_free(ctx);
}

static void on_apt_pkg_action(GtkButton *btn, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *pkg = (const char *)g_object_get_data(G_OBJECT(btn), "apt-pkg");
    const char *op = (const char *)g_object_get_data(G_OBJECT(btn), "apt-op");
    if (!pkg || !op) return;

    const char *argv[] = { "apt-get", op, "-y", pkg, NULL };
    GError *err = NULL;
    GSubprocess *proc = spawn_in_batch_slice(
        argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
    if (!proc) {
        store_log(st, "[apt] spawn failed: %s", err ? err->message : "error");
        g_clear_error(&err);
        return;
    }

    store_log(st, "[apt] Running in batch.slice: apt-get %s -y %s", op, pkg);
    AptOpCtx *ctx = g_new0(AptOpCtx, 1);
    ctx->st = st;
    ctx->pkg_name = g_strdup(pkg);
    ctx->action = g_strdup(op);
    g_subprocess_communicate_utf8_async(proc, NULL, st->cancellable, on_apt_op_done, ctx);
    g_object_unref(proc);
}

static void on_apt_update_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *argv[] = { "apt-get", "update", NULL };
    GError *err = NULL;
    GSubprocess *proc = spawn_in_batch_slice(
        argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
    if (!proc) {
        store_log(st, "[apt] update spawn failed: %s", err ? err->message : "error");
        g_clear_error(&err);
        return;
    }
    store_log(st, "[apt] Refreshing AppStream & APT lists in batch.slice…");
    AptOpCtx *ctx = g_new0(AptOpCtx, 1);
    ctx->st = st;
    ctx->pkg_name = g_strdup("catalog");
    ctx->action = g_strdup("update");
    g_subprocess_communicate_utf8_async(proc, NULL, st->cancellable, on_apt_op_done, ctx);
    g_object_unref(proc);
}

static void on_apt_search_done(GObject *source, GAsyncResult *res, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    GError *err = NULL;
    char *out = NULL, *errout = NULL;
    gboolean ok = g_subprocess_communicate_utf8_finish(
        G_SUBPROCESS(source), res, &out, &errout, &err);
    g_clear_error(&err);
    g_free(errout);
    if (!ok || !out) {
        g_free(out);
        return;
    }

    gtk_list_box_remove_all(GTK_LIST_BOX(st->apt_list));
    char **lines = g_strsplit(out, "\n", -1);
    int shown = 0;
    for (int i = 0; lines && lines[i] && shown < 40; i++) {
        char *sep = strstr(lines[i], " - ");
        if (!sep) continue;
        *sep = '\0';
        char *pkg = g_strstrip(lines[i]);
        char *desc = g_strstrip(sep + 3);
        if (!pkg[0]) continue;

        GtkWidget *row = adw_action_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), pkg);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), desc);

        GtkWidget *ibtn = gtk_button_new_with_label("Install");
        gtk_widget_add_css_class(ibtn, "suggested-action");
        gtk_widget_set_valign(ibtn, GTK_ALIGN_CENTER);
        g_object_set_data_full(G_OBJECT(ibtn), "apt-pkg", g_strdup(pkg), g_free);
        g_object_set_data(G_OBJECT(ibtn), "apt-op", (gpointer)"install");
        g_signal_connect(ibtn, "clicked", G_CALLBACK(on_apt_pkg_action), st);
        adw_action_row_add_suffix(ADW_ACTION_ROW(row), ibtn);

        GtkWidget *rbtn = gtk_button_new_with_label("Remove");
        gtk_widget_set_valign(rbtn, GTK_ALIGN_CENTER);
        g_object_set_data_full(G_OBJECT(rbtn), "apt-pkg", g_strdup(pkg), g_free);
        g_object_set_data(G_OBJECT(rbtn), "apt-op", (gpointer)"remove");
        g_signal_connect(rbtn, "clicked", G_CALLBACK(on_apt_pkg_action), st);
        adw_action_row_add_suffix(ADW_ACTION_ROW(row), rbtn);

        gtk_list_box_append(GTK_LIST_BOX(st->apt_list), row);
        shown++;
    }
    g_strfreev(lines);
    g_free(out);
}

static void on_apt_search_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *q = gtk_editable_get_text(GTK_EDITABLE(st->apt_search_entry));
    if (!q || !q[0]) q = "gtk";
    const char *argv[] = { "apt-cache", "search", q, NULL };
    GError *err = NULL;
    GSubprocess *proc = spawn_in_batch_slice(
        argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
    if (!proc) {
        store_log(st, "[apt] search failed: %s", err ? err->message : "error");
        g_clear_error(&err);
        return;
    }
    g_subprocess_communicate_utf8_async(proc, NULL, st->cancellable, on_apt_search_done, st);
    g_object_unref(proc);
}

/* -------------------------------------------------------------------------
 * Track 2: F-Droid index-v2.json SHA-256 Verification, Install & .desktop
 * ------------------------------------------------------------------------- */

typedef struct {
    StoreState *st;
    char *pkg_id;
    char *label;
    guint8 *icon_bytes;
    gsize icon_len;
} DesktopGenReq;

static void desktop_gen_req_free(gpointer p) {
    DesktopGenReq *r = (DesktopGenReq *)p;
    if (!r) return;
    g_free(r->pkg_id);
    g_free(r->label);
    g_free(r->icon_bytes);
    g_free(r);
}

static void write_file_mkdir_p(const char *path, const void *data, gsize len) {
    char *dir = g_path_get_dirname(path);
    if (dir) {
        g_mkdir_with_parents(dir, 0755);
        g_free(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        gsize off = 0;
        while (off < len) {
            ssize_t n = write(fd, (const guint8 *)data + off, len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            off += (gsize)n;
        }
        close(fd);
    }
}

static void desktop_gen_thread(GTask *task,
                               gpointer source_object G_GNUC_UNUSED,
                               gpointer task_data,
                               GCancellable *cancellable G_GNUC_UNUSED) {
    DesktopGenReq *r = (DesktopGenReq *)task_data;
    const char *icon_dir = (access("/var/lib", W_OK) == 0)
                           ? "/var/lib/substrate/apk-icons"
                           : g_get_user_data_dir();
    const char *app_dir = (access("/usr/local/share/applications", W_OK) == 0)
                          ? "/usr/local/share/applications"
                          : g_get_user_data_dir();

    char *icon_path = g_strdup_printf("%s/%s.png", icon_dir, r->pkg_id);
    if (r->icon_bytes && r->icon_len > 0) {
        write_file_mkdir_p(icon_path, r->icon_bytes, r->icon_len);
    }

    char *desktop_path = (access("/usr/local/share/applications", W_OK) == 0)
                         ? g_strdup_printf("%s/%s.desktop", app_dir, r->pkg_id)
                         : g_strdup_printf("%s/applications/%s.desktop", app_dir, r->pkg_id);

    char *desktop_ini = g_strdup_printf(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=%s\n"
        "Icon=%s\n"
        "Exec=/usr/bin/apk-run %s\n"
        "Categories=Utility;\n",
        r->label ? r->label : r->pkg_id,
        icon_path,
        r->pkg_id);
    write_file_mkdir_p(desktop_path, desktop_ini, strlen(desktop_ini));

    g_free(icon_path);
    g_free(desktop_ini);
    g_task_return_pointer(task, desktop_path, g_free);
}

static void on_desktop_generated(GObject *source G_GNUC_UNUSED,
                                 GAsyncResult *res,
                                 gpointer ud) {
    DesktopGenReq *ctx = (DesktopGenReq *)ud;
    StoreState *st = ctx->st;
    GError *err = NULL;
    char *dpath = (char *)g_task_propagate_pointer(G_TASK(res), &err);
    g_clear_error(&err);
    if (dpath) {
        store_log(st, "[fdroid] Generated launcher: %s", dpath);
        g_free(dpath);
    }
    desktop_gen_req_free(ctx);
}

static void on_icon_fetched_for_desktop(GObject *source G_GNUC_UNUSED,
                                        GAsyncResult *res,
                                        gpointer ud) {
    DesktopGenReq *ctx = (DesktopGenReq *)ud;
    GError *err = NULL;
    gsize ilen = 0;
    char *ibytes = substrate_read_finish(res, &ilen, &err);
    g_clear_error(&err);
    ctx->icon_bytes = (guint8 *)ibytes;
    ctx->icon_len = ilen;

    GTask *t = g_task_new(NULL, ctx->st->cancellable, on_desktop_generated, ctx);
    DesktopGenReq *copy = g_new0(DesktopGenReq, 1);
    copy->st = ctx->st;
    copy->pkg_id = g_strdup(ctx->pkg_id);
    copy->label = g_strdup(ctx->label);
    if (ibytes && ilen > 0) {
        copy->icon_bytes = (guint8 *)g_memdup2(ibytes, ilen);
        copy->icon_len = ilen;
    }
    g_task_set_task_data(t, copy, desktop_gen_req_free);
    g_task_run_in_thread(t, desktop_gen_thread);
    g_object_unref(t);
}

static void on_info_fetched_for_desktop(GObject *source G_GNUC_UNUSED,
                                        GAsyncResult *res,
                                        gpointer ud) {
    DesktopGenReq *ctx = (DesktopGenReq *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (json) {
        char *lbl = substrate_json_get_string(json, "label");
        if (lbl && lbl[0]) {
            g_free(ctx->label);
            ctx->label = lbl;
        } else {
            g_free(lbl);
        }
        g_free(json);
    }
    char icon_node[256];
    g_snprintf(icon_node, sizeof(icon_node), "/android/apk/packages/%s/icon.png", ctx->pkg_id);
    substrate_read_async(icon_node, 1024 * 1024, ctx->st->cancellable,
                         on_icon_fetched_for_desktop, ctx);
}

static void generate_desktop_entry_for_pkg(StoreState *st, const char *pkg_id, const char *label) {
    DesktopGenReq *ctx = g_new0(DesktopGenReq, 1);
    ctx->st = st;
    ctx->pkg_id = g_strdup(pkg_id);
    ctx->label = g_strdup(label ? label : pkg_id);

    char info_node[256];
    g_snprintf(info_node, sizeof(info_node), "/android/apk/packages/%s/info.json", pkg_id);
    substrate_read_async(info_node, 32768, st->cancellable,
                         on_info_fetched_for_desktop, ctx);
}

typedef struct {
    StoreState *st;
    char *pkg_id;
    char *label;
    char *apk_path;
    char *expected_sha256;
    gint64 expected_size;
} ApkVerifyCtx;

static void apk_verify_ctx_free(gpointer p) {
    ApkVerifyCtx *c = (ApkVerifyCtx *)p;
    if (!c) return;
    g_free(c->pkg_id);
    g_free(c->label);
    g_free(c->apk_path);
    g_free(c->expected_sha256);
    g_free(c);
}

static gboolean is_valid_sha256_hex(const char *s) {
    if (!s || strlen(s) != 64) return FALSE;
    for (int i = 0; i < 64; i++) {
        if (!g_ascii_isxdigit(s[i])) return FALSE;
    }
    return TRUE;
}

static void verify_apk_sha256_thread(GTask *task,
                                     gpointer source_object G_GNUC_UNUSED,
                                     gpointer task_data,
                                     GCancellable *cancellable G_GNUC_UNUSED) {
    ApkVerifyCtx *c = (ApkVerifyCtx *)task_data;
    if (!is_valid_sha256_hex(c->expected_sha256)) {
        unlink(c->apk_path);
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                                "Missing or malformed expected SHA-256 digest");
        return;
    }
    int fd = open(c->apk_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "Cannot open downloaded APK: %s", g_strerror(err));
        return;
    }

    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 64) {
        close(fd);
        unlink(c->apk_path);
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED,
                                "Invalid or truncated APK file");
        return;
    }
    if (c->expected_size > 0 && (gint64)sb.st_size != c->expected_size) {
        close(fd);
        unlink(c->apk_path);
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_FAILED,
                                "APK size mismatch (got %lld, expected %lld)",
                                (long long)sb.st_size, (long long)c->expected_size);
        return;
    }

    GChecksum *cs = g_checksum_new(G_CHECKSUM_SHA256);
    guint8 buf[16384];
    gboolean checked_magic = FALSE;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            g_checksum_free(cs);
            unlink(c->apk_path);
            g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                    "APK read failed");
            return;
        }
        if (n == 0) break;
        if (!checked_magic) {
            checked_magic = TRUE;
            if (n < 4 || buf[0] != 'P' || buf[1] != 'K' || buf[2] != 0x03 || buf[3] != 0x04) {
                close(fd);
                g_checksum_free(cs);
                unlink(c->apk_path);
                g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                                        "Invalid APK/ZIP signature header");
                return;
            }
        }
        g_checksum_update(cs, buf, n);
    }
    close(fd);

    const char *actual = g_checksum_get_string(cs);
    gboolean ok = FALSE;
    if (is_valid_sha256_hex(actual) && is_valid_sha256_hex(c->expected_sha256)) {
        /* Constant-time case-insensitive hex digest compare */
        guint8 diff = 0;
        for (gsize i = 0; i < 64; i++) {
            diff |= (guint8)(g_ascii_tolower(actual[i]) ^
                             g_ascii_tolower(c->expected_sha256[i]));
        }
        ok = (diff == 0);
    }

    if (!ok) {
        unlink(c->apk_path);
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                                "SHA-256 verification FAILED (got %s, expected %s)",
                                actual, c->expected_sha256 ? c->expected_sha256 : "(null)");
        g_checksum_free(cs);
        return;
    }

    char *verified_digest = g_strdup(actual);
    g_checksum_free(cs);
    g_task_return_pointer(task, verified_digest, g_free);
}

static void on_apk_install_written(GObject *source G_GNUC_UNUSED,
                                   GAsyncResult *res,
                                   gpointer ud) {
    ApkVerifyCtx *c = (ApkVerifyCtx *)ud;
    StoreState *st = c->st;
    GError *err = NULL;
    if (!substrate_write_finish(res, &err)) {
        store_log(st, "[fdroid] /android/apk/install rejected %s: %s",
                  c->pkg_id, err ? err->message : "error");
        toast_msg(st, "Silent APK install failed");
        g_clear_error(&err);
    } else {
        store_log(st, "[fdroid] Installed %s via Device Owner; generating .desktop…",
                  c->pkg_id);
        toast_msg(st, "APK installed cleanly");
        generate_desktop_entry_for_pkg(st, c->pkg_id, c->label);
        refresh_installed_apks(st);
    }
    apk_verify_ctx_free(c);
}

static void on_apk_verified(GObject *source G_GNUC_UNUSED,
                            GAsyncResult *res,
                            gpointer ud) {
    ApkVerifyCtx *c = (ApkVerifyCtx *)ud;
    StoreState *st = c->st;
    GError *err = NULL;
    char *digest = (char *)g_task_propagate_pointer(G_TASK(res), &err);
    if (!digest) {
        store_log(st, "[fdroid] Security reject %s: %s",
                  c->pkg_id, err ? err->message : "verification error");
        toast_msg(st, err ? err->message : "SHA-256 verification failed");
        g_clear_error(&err);
        apk_verify_ctx_free(c);
        return;
    }

    store_log(st, "[fdroid] Verified SHA-256 %s for %s -> /android/apk/install",
              digest, c->pkg_id);
    g_free(digest);
    const char *install_arg = c->apk_path;
    char *host_apk = NULL;
    if (g_str_has_prefix(c->apk_path, "/android/storage/shared/")) {
        host_apk = g_strdup_printf("/storage/emulated/0/%s",
                                   c->apk_path + strlen("/android/storage/shared/"));
        install_arg = host_apk;
    }
    substrate_write_async("/android/apk/install", install_arg, -1,
                          st->cancellable, on_apk_install_written, c);
    g_free(host_apk);
}

static void on_apk_download_done(GObject *source, GAsyncResult *res, gpointer ud) {
    ApkVerifyCtx *c = (ApkVerifyCtx *)ud;
    StoreState *st = c->st;
    GError *err = NULL;
    if (!g_subprocess_wait_finish(G_SUBPROCESS(source), res, &err) ||
        !g_subprocess_get_successful(G_SUBPROCESS(source))) {
        store_log(st, "[fdroid] Download failed for %s: %s",
                  c->pkg_id, err ? err->message : "curl error");
        toast_msg(st, "APK download failed");
        g_clear_error(&err);
        apk_verify_ctx_free(c);
        return;
    }

    store_log(st, "[fdroid] Verifying SHA-256 digest of %s…", c->apk_path);
    GTask *t = g_task_new(NULL, st->cancellable, on_apk_verified, c);
    g_task_set_task_data(t, c, NULL);
    g_task_run_in_thread(t, verify_apk_sha256_thread);
    g_object_unref(t);
}

typedef struct {
    StoreState *st;
    char *pkg_id;
    char *label;
    char *full_url;
    char *expected_sha256;
    gint64 expected_size;
    char *dest_apk;
} FdroidPrepCtx;

static void fdroid_prep_ctx_free(gpointer p) {
    FdroidPrepCtx *c = (FdroidPrepCtx *)p;
    if (!c) return;
    g_free(c->pkg_id);
    g_free(c->label);
    g_free(c->full_url);
    g_free(c->expected_sha256);
    g_free(c->dest_apk);
    g_free(c);
}

static void fdroid_prepare_dir_thread(GTask *task,
                                      gpointer source_object G_GNUC_UNUSED,
                                      gpointer task_data,
                                      GCancellable *cancellable) {
    FdroidPrepCtx *p = (FdroidPrepCtx *)task_data;
    if (g_cancellable_is_cancelled(cancellable)) {
        g_task_return_boolean(task, FALSE);
        return;
    }
    const char *cache_dir = (access("/android/storage/shared", W_OK) == 0)
                            ? "/android/storage/shared/Download/substrate-fdroid"
                            : ((access("/var/cache", W_OK) == 0)
                               ? "/var/cache/substrate/fdroid"
                               : "/tmp/substrate-fdroid");
    g_mkdir_with_parents(cache_dir, 0755);
    p->dest_apk = g_strdup_printf("%s/%s.apk", cache_dir, p->pkg_id);
    g_task_return_boolean(task, TRUE);
}

static void on_fdroid_dir_prepared(GObject *source G_GNUC_UNUSED,
                                   GAsyncResult *res,
                                   gpointer ud) {
    FdroidPrepCtx *p = (FdroidPrepCtx *)ud;
    StoreState *st = p->st;
    GError *err = NULL;
    gboolean ok = g_task_propagate_boolean(G_TASK(res), &err);
    g_clear_error(&err);
    if (!ok || !p->dest_apk) {
        fdroid_prep_ctx_free(p);
        return;
    }

    const char *argv[] = { "curl", "-fsSL", "-o", p->dest_apk, p->full_url, NULL };
    GSubprocess *proc = spawn_in_batch_slice(argv, G_SUBPROCESS_FLAGS_NONE, &err);
    if (!proc) {
        store_log(st, "[fdroid] curl spawn failed: %s", err ? err->message : "error");
        g_clear_error(&err);
        fdroid_prep_ctx_free(p);
        return;
    }

    ApkVerifyCtx *ctx = g_new0(ApkVerifyCtx, 1);
    ctx->st = st;
    ctx->pkg_id = g_strdup(p->pkg_id);
    ctx->label = g_strdup(p->label);
    ctx->apk_path = g_strdup(p->dest_apk);
    ctx->expected_sha256 = g_strdup(p->expected_sha256);
    ctx->expected_size = p->expected_size;

    store_log(st, "[fdroid] Downloading %s…", p->pkg_id);
    g_subprocess_wait_async(proc, st->cancellable, on_apk_download_done, ctx);
    g_object_unref(proc);
    fdroid_prep_ctx_free(p);
}

static void on_fdroid_install_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    FdroidItemCtx *item = (FdroidItemCtx *)ud;
    StoreState *st = item->st;

    const char *base_url = gtk_editable_get_text(GTK_EDITABLE(st->fdroid_url_entry));
    char *repo_base = g_strdup(base_url && base_url[0] ? base_url : "https://f-droid.org/repo");
    char *slash = strstr(repo_base, "/index-v2.json");
    if (slash) *slash = '\0';

    char *full_url = g_str_has_prefix(item->apk_url, "http")
                     ? g_strdup(item->apk_url)
                     : g_strdup_printf("%s%s%s", repo_base,
                                       item->apk_url[0] == '/' ? "" : "/", item->apk_url);
    g_free(repo_base);

    FdroidPrepCtx *p = g_new0(FdroidPrepCtx, 1);
    p->st = st;
    p->pkg_id = g_strdup(item->pkg_id);
    p->label = g_strdup(item->label);
    p->full_url = full_url;
    p->expected_sha256 = g_strdup(item->expected_sha256);
    p->expected_size = item->expected_size;

    GTask *t = g_task_new(NULL, st->cancellable, on_fdroid_dir_prepared, p);
    g_task_set_task_data(t, p, NULL);
    g_task_run_in_thread(t, fdroid_prepare_dir_thread);
    g_object_unref(t);
}

/* Parse F-Droid index-v2.json packages object */
static void populate_fdroid_list(StoreState *st, const char *filter) {
    gtk_list_box_remove_all(GTK_LIST_BOX(st->fdroid_list));
    if (!st->fdroid_index_json) return;

    char *pkgs_obj = substrate_json_find_field_raw(st->fdroid_index_json, "packages");
    if (!pkgs_obj || pkgs_obj[0] != '{') {
        g_free(pkgs_obj);
        return;
    }

    const char *p = substrate_json_skip_ws(pkgs_obj + 1);
    int count = 0;
    while (*p && count < 60) {
        p = substrate_json_skip_ws(p);
        if (*p == '}') break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;

        const char *kstart = p;
        const char *kend = substrate_json_skip_string(p);
        char *pkg_id = substrate_json_unquote(kstart, kend);
        p = substrate_json_skip_ws(kend);
        if (*p != ':') { g_free(pkg_id); break; }
        p = substrate_json_skip_ws(p + 1);
        const char *vstart = p;
        const char *vend = substrate_json_skip_value(vstart);
        char *pkg_val = g_strndup(vstart, (gsize)(vend - vstart));
        p = vend;

        char *meta = substrate_json_find_field_raw(pkg_val, "metadata");
        char *name_obj = meta ? substrate_json_find_field_raw(meta, "name") : NULL;
        char *name = name_obj ? substrate_json_get_string(name_obj, "en-US") : NULL;
        if (!name && meta) name = substrate_json_get_string(meta, "name");
        char *sum_obj = meta ? substrate_json_find_field_raw(meta, "summary") : NULL;
        char *summary = sum_obj ? substrate_json_get_string(sum_obj, "en-US") : NULL;
        if (!summary && meta) summary = substrate_json_get_string(meta, "summary");

        /* Extract first version entry from "versions": { "<hash>": { "file": {...} } } */
        char *vers = substrate_json_find_field_raw(pkg_val, "versions");
        char *apk_file = NULL;
        char *sha256 = NULL;
        gint64 fsize = 0;
        if (vers && vers[0] == '{') {
            const char *vp = substrate_json_skip_ws(vers + 1);
            if (*vp == '"') {
                vp = substrate_json_skip_string(vp);
                vp = substrate_json_skip_ws(vp);
                if (*vp == ':') {
                    vp = substrate_json_skip_ws(vp + 1);
                    const char *vvend = substrate_json_skip_value(vp);
                    char *first_ver = g_strndup(vp, (gsize)(vvend - vp));
                    char *fobj = substrate_json_find_field_raw(first_ver, "file");
                    if (fobj) {
                        apk_file = substrate_json_get_string(fobj, "name");
                        sha256 = substrate_json_get_string(fobj, "sha256");
                        fsize = substrate_json_get_int64(fobj, "size", 0);
                        g_free(fobj);
                    }
                    g_free(first_ver);
                }
            }
        }

        gboolean valid_id = (pkg_id != NULL && pkg_id[0] != '\0' &&
                             strchr(pkg_id, '/') == NULL && strstr(pkg_id, "..") == NULL);
        if (valid_id) {
            for (const char *c = pkg_id; *c; c++) {
                if (!g_ascii_isalnum(*c) && *c != '.' && *c != '_' && *c != '-') {
                    valid_id = FALSE;
                    break;
                }
            }
        }
        gboolean match = (!filter || !filter[0]) ||
                         (pkg_id && strcasestr(pkg_id, filter)) ||
                         (name && strcasestr(name, filter)) ||
                         (summary && strcasestr(summary, filter));
        if (valid_id && match && pkg_id && apk_file && is_valid_sha256_hex(sha256)) {
            GtkWidget *row = adw_action_row_new();
            adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),
                                          name ? name : pkg_id);
            char sub[256];
            g_snprintf(sub, sizeof(sub), "%s — %s", pkg_id,
                       summary ? summary : "Verified F-Droid package");
            adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);

            GtkWidget *ibtn = gtk_button_new_with_label("Verify & Install");
            gtk_widget_add_css_class(ibtn, "suggested-action");
            gtk_widget_set_valign(ibtn, GTK_ALIGN_CENTER);

            FdroidItemCtx *ctx = g_new0(FdroidItemCtx, 1);
            ctx->st = st;
            ctx->pkg_id = g_strdup(pkg_id);
            ctx->label = g_strdup(name ? name : pkg_id);
            ctx->apk_url = g_strdup(apk_file);
            ctx->expected_sha256 = g_strdup(sha256);
            ctx->expected_size = fsize;
            g_signal_connect_data(ibtn, "clicked", G_CALLBACK(on_fdroid_install_clicked),
                                  ctx, fdroid_item_ctx_free, 0);
            adw_action_row_add_suffix(ADW_ACTION_ROW(row), ibtn);
            gtk_list_box_append(GTK_LIST_BOX(st->fdroid_list), row);
            count++;
        }

        g_free(apk_file);
        g_free(sha256);
        g_free(vers);
        g_free(name);
        g_free(summary);
        g_free(name_obj);
        g_free(sum_obj);
        g_free(meta);
        g_free(pkg_val);
        g_free(pkg_id);
    }
    g_free(pkgs_obj);
}

static void on_fdroid_index_fetched(GObject *source, GAsyncResult *res, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    GError *err = NULL;
    char *out = NULL, *errout = NULL;
    if (!g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source), res, &out, &errout, &err) ||
        !g_subprocess_get_successful(G_SUBPROCESS(source)) || !out) {
        store_log(st, "[fdroid] Fetch index-v2.json failed: %s %s",
                  err ? err->message : "", errout ? errout : "");
        toast_msg(st, "Failed fetching index-v2.json");
        g_clear_error(&err);
        g_free(out);
        g_free(errout);
        return;
    }
    g_free(errout);
    g_free(st->fdroid_index_json);
    st->fdroid_index_json = out;
    store_log(st, "[fdroid] Loaded index-v2.json (%zu bytes)", strlen(out));
    const char *q = gtk_editable_get_text(GTK_EDITABLE(st->fdroid_search_entry));
    populate_fdroid_list(st, q);
}

static void on_fdroid_fetch_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *url = gtk_editable_get_text(GTK_EDITABLE(st->fdroid_url_entry));
    if (!url || !url[0]) url = "https://f-droid.org/repo/index-v2.json";
    const char *argv[] = { "curl", "-fsSL", url, NULL };
    GError *err = NULL;
    GSubprocess *proc = spawn_in_batch_slice(
        argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE, &err);
    if (!proc) {
        store_log(st, "[fdroid] curl spawn failed: %s", err ? err->message : "error");
        g_clear_error(&err);
        return;
    }
    store_log(st, "[fdroid] Fetching %s…", url);
    g_subprocess_communicate_utf8_async(proc, NULL, st->cancellable, on_fdroid_index_fetched, st);
    g_object_unref(proc);
}

static void on_fdroid_filter_changed(GtkEditable *e, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    populate_fdroid_list(st, gtk_editable_get_text(e));
}

/* -------------------------------------------------------------------------
 * Installed APKs List, Launch (/usr/bin/apk-run) & Uninstall
 * ------------------------------------------------------------------------- */

static void on_apk_launch_clicked(GtkButton *btn, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *pkg = (const char *)g_object_get_data(G_OBJECT(btn), "apk-pkg");
    if (!pkg) return;
    const char *argv[] = { "/usr/bin/apk-run", pkg, NULL };
    GError *err = NULL;
    GSubprocess *proc = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_NONE, &err);
    if (!proc) {
        store_log(st, "[apk-run] failed: %s", err ? err->message : "error");
        g_clear_error(&err);
    } else {
        g_object_unref(proc);
    }
}

static void on_apk_uninstall_done(GObject *source G_GNUC_UNUSED,
                                  GAsyncResult *res,
                                  gpointer ud) {
    StoreState *st = (StoreState *)ud;
    GError *err = NULL;
    (void)substrate_write_finish(res, &err);
    g_clear_error(&err);
    refresh_installed_apks(st);
}

static void on_apk_uninstall_clicked(GtkButton *btn, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *pkg = (const char *)g_object_get_data(G_OBJECT(btn), "apk-pkg");
    if (!pkg) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/uninstall", pkg);
    substrate_write_async(path, "1", 1, st->cancellable, on_apk_uninstall_done, st);
}

static void on_apk_gen_desktop_clicked(GtkButton *btn, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    const char *pkg = (const char *)g_object_get_data(G_OBJECT(btn), "apk-pkg");
    const char *lbl = (const char *)g_object_get_data(G_OBJECT(btn), "apk-label");
    if (!pkg) return;
    generate_desktop_entry_for_pkg(st, pkg, lbl);
}

static void add_installed_apk_row(const char *obj_json, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    char *pkg = substrate_json_get_string(obj_json, "pkg");
    if (!pkg) pkg = substrate_json_get_string(obj_json, "package");
    if (!pkg) return;
    char *label = substrate_json_get_string(obj_json, "label");
    char *state = substrate_json_get_string(obj_json, "state");
    char *tier = substrate_json_get_string(obj_json, "tier");

    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), label ? label : pkg);
    char sub[192];
    g_snprintf(sub, sizeof(sub), "%s | state: %s | tier: %s",
               pkg, state ? state : "stopped", tier ? tier : "policed");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);

    GtkWidget *lb = gtk_button_new_with_label("Launch");
    gtk_widget_add_css_class(lb, "suggested-action");
    gtk_widget_set_valign(lb, GTK_ALIGN_CENTER);
    g_object_set_data_full(G_OBJECT(lb), "apk-pkg", g_strdup(pkg), g_free);
    g_signal_connect(lb, "clicked", G_CALLBACK(on_apk_launch_clicked), st);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), lb);

    GtkWidget *db = gtk_button_new_with_label(".desktop");
    gtk_widget_set_valign(db, GTK_ALIGN_CENTER);
    g_object_set_data_full(G_OBJECT(db), "apk-pkg", g_strdup(pkg), g_free);
    g_object_set_data_full(G_OBJECT(db), "apk-label", g_strdup(label ? label : pkg), g_free);
    g_signal_connect(db, "clicked", G_CALLBACK(on_apk_gen_desktop_clicked), st);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), db);

    GtkWidget *ub = gtk_button_new_with_label("Uninstall");
    gtk_widget_add_css_class(ub, "destructive-action");
    gtk_widget_set_valign(ub, GTK_ALIGN_CENTER);
    g_object_set_data_full(G_OBJECT(ub), "apk-pkg", g_strdup(pkg), g_free);
    g_signal_connect(ub, "clicked", G_CALLBACK(on_apk_uninstall_clicked), st);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), ub);

    gtk_list_box_append(GTK_LIST_BOX(st->installed_list), row);
    g_free(pkg);
    g_free(label);
    g_free(state);
    g_free(tier);
}

static void on_installed_list_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_list_box_remove_all(GTK_LIST_BOX(st->installed_list));
    substrate_json_iter_array_objects(json, add_installed_apk_row, st);
    g_free(json);
}

static void refresh_installed_apks(StoreState *st) {
    substrate_read_async("/android/apk/list.json", 131072,
                         st->cancellable, on_installed_list_read, st);
}

static void on_apk_event_line(const char *line, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    char *ev = substrate_event_get_name(line);
    if ((ev && strcmp(ev, "INSTALL") == 0) || strstr(line, "INSTALL") != NULL) {
        char *pkg = substrate_event_get_string(line, "pkg");
        if (pkg && pkg[0] != '\0' && strchr(pkg, '/') == NULL && strstr(pkg, "..") == NULL) {
            generate_desktop_entry_for_pkg(st, pkg, pkg);
        }
        g_free(pkg);
        refresh_installed_apks(st);
    }
    g_free(ev);
}

/* -------------------------------------------------------------------------
 * UI Construction
 * ------------------------------------------------------------------------- */

static GtkWidget *build_apt_page(StoreState *st) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(vbox, 12);
    gtk_widget_set_margin_bottom(vbox, 12);
    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);

    GtkWidget *hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    st->apt_search_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->apt_search_entry),
                                   "Search Debian 13.8 AppStream / apt…");
    gtk_widget_set_hexpand(st->apt_search_entry, TRUE);
    g_signal_connect(st->apt_search_entry, "activate", G_CALLBACK(on_apt_search_clicked), st);
    GtkWidget *sb = gtk_button_new_with_label("Search");
    g_signal_connect(sb, "clicked", G_CALLBACK(on_apt_search_clicked), st);
    GtkWidget *ub = gtk_button_new_with_label("apt update");
    g_signal_connect(ub, "clicked", G_CALLBACK(on_apt_update_clicked), st);
    gtk_box_append(GTK_BOX(hdr), st->apt_search_entry);
    gtk_box_append(GTK_BOX(hdr), sb);
    gtk_box_append(GTK_BOX(hdr), ub);
    gtk_box_append(GTK_BOX(vbox), hdr);

    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(sc, TRUE);
    st->apt_list = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), st->apt_list);
    gtk_box_append(GTK_BOX(vbox), sc);
    return vbox;
}

static GtkWidget *build_fdroid_page(StoreState *st) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(vbox, 12);
    gtk_widget_set_margin_bottom(vbox, 12);
    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);

    GtkWidget *url_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    st->fdroid_url_entry = gtk_entry_new();
    gtk_editable_set_text(GTK_EDITABLE(st->fdroid_url_entry),
                          "https://f-droid.org/repo/index-v2.json");
    gtk_widget_set_hexpand(st->fdroid_url_entry, TRUE);
    GtkWidget *fb = gtk_button_new_with_label("Fetch index-v2.json");
    gtk_widget_add_css_class(fb, "suggested-action");
    g_signal_connect(fb, "clicked", G_CALLBACK(on_fdroid_fetch_clicked), st);
    gtk_box_append(GTK_BOX(url_row), st->fdroid_url_entry);
    gtk_box_append(GTK_BOX(url_row), fb);
    gtk_box_append(GTK_BOX(vbox), url_row);

    st->fdroid_search_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->fdroid_search_entry),
                                   "Filter F-Droid packages…");
    g_signal_connect(st->fdroid_search_entry, "changed",
                     G_CALLBACK(on_fdroid_filter_changed), st);
    gtk_box_append(GTK_BOX(vbox), st->fdroid_search_entry);

    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(sc, TRUE);
    st->fdroid_list = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), st->fdroid_list);
    gtk_box_append(GTK_BOX(vbox), sc);
    return vbox;
}

static GtkWidget *build_installed_page(StoreState *st) {
    GtkWidget *sc = gtk_scrolled_window_new();
    st->installed_list = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), st->installed_list);
    return sc;
}

static void on_activate(GtkApplication *app, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    if (st->window) {
        gtk_window_present(GTK_WINDOW(st->window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);

    st->window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(st->window), "Workstation Store (Debian + F-Droid)");
    gtk_window_set_default_size(GTK_WINDOW(st->window), 720, 760);

    st->toast_overlay = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(st->window),
                                       GTK_WIDGET(st->toast_overlay));

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toast_overlay_set_child(st->toast_overlay, tv);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), adw_header_bar_new());

    GtkWidget *main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), main_box);

    st->stack = ADW_VIEW_STACK(adw_view_stack_new());
    gtk_widget_set_vexpand(GTK_WIDGET(st->stack), TRUE);
    adw_view_stack_add_titled_with_icon(st->stack, build_apt_page(st),
                                        "apt", "Debian apt", "package-x-generic-symbolic");
    adw_view_stack_add_titled_with_icon(st->stack, build_fdroid_page(st),
                                        "fdroid", "F-Droid", "application-x-executable-symbolic");
    adw_view_stack_add_titled_with_icon(st->stack, build_installed_page(st),
                                        "installed", "Installed APKs", "emblem-default-symbolic");
    gtk_box_append(GTK_BOX(main_box), GTK_WIDGET(st->stack));

    GtkWidget *lsc = gtk_scrolled_window_new();
    gtk_widget_set_size_request(lsc, -1, 130);
    st->log_view = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_editable(st->log_view, FALSE);
    gtk_text_view_set_monospace(st->log_view, TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(lsc), GTK_WIDGET(st->log_view));
    gtk_box_append(GTK_BOX(main_box), lsc);

    GtkWidget *sw = adw_view_switcher_bar_new();
    adw_view_switcher_bar_set_stack(ADW_VIEW_SWITCHER_BAR(sw), st->stack);
    adw_view_switcher_bar_set_reveal(ADW_VIEW_SWITCHER_BAR(sw), TRUE);
    adw_toolbar_view_add_bottom_bar(ADW_TOOLBAR_VIEW(tv), sw);

    refresh_installed_apks(st);
    st->apk_events_w = substrate_watch_jsonl_stream(
        "/android/apk/events", on_apk_event_line, st, NULL);

    gtk_window_present(GTK_WINDOW(st->window));
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer ud) {
    StoreState *st = (StoreState *)ud;
    if (st->apk_events_w) substrate_jsonl_watcher_stop(st->apk_events_w);
    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    g_free(st->fdroid_index_json);
}

int main(int argc, char **argv) {
    StoreState st;
    memset(&st, 0, sizeof(st));
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.store", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(st.app, "activate", G_CALLBACK(on_activate), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
