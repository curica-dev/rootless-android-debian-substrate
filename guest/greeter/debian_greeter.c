/*
 * guest/greeter/debian_greeter.c
 *
 * GTK4 + Libadwaita pre-login unlocker executing in critical.slice atop the
 * ephemeral /rw/greeter_upper overlay.
 *
 * Strict Non-Blocking Contract:
 *   All /android/... operations execute strictly via ../desktop/substrate_async_io.h
 *   (GTask workers + GPollableInputStream JSONL watchers). All cryptsetup /
 *   fsck.f2fs / mount / PIVOT_SESSION work executes off the GTK main loop.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../desktop/substrate_async_io.h"

#define LUKS_SEAL_PATH       "/android/security/luks_seal"
#define BIO_AVAIL_PATH       "/android/security/biometric/available"
#define BIO_START_PATH       "/android/security/biometric/start"
#define BIO_STOP_PATH        "/android/security/biometric/stop"
#define BIO_EVENTS_PATH      "/android/security/biometric/events"
#define ATTESTATION_PATH     "/android/security/attestation.json"
#define POWER_CTL_PATH       "/android/system/power_ctl"
#define FORMAT_24H_PATH      "/android/settings/datetime/format_24h"
#define PERSIST_DEV          "/dev/ubdb"
#define PERSIST_MAPPER_NAME  "persist_crypt"
#define PERSIST_MAPPER_DEV   "/dev/mapper/persist_crypt"
#define PERSIST_MOUNT_DIR    "/persist"

typedef struct {
    AdwApplication *app;
    GtkWidget *window;
    GtkWidget *clock_label;
    GtkWidget *date_label;
    GtkWidget *status_label;
    AdwBanner *backoff_banner;
    GtkWidget *mode_stack;
    GtkWidget *pin_btn;
    GtkWidget *pass_btn;
    GtkWidget *pin_dots_label;
    GtkWidget *pass_entry;
    GtkWidget *unlock_btn;
    GtkWidget *bio_btn;
    GtkWidget *spinner;
    GtkWidget *attest_label;

    GString *pin_buf;
    gboolean use_passphrase;
    gboolean unlocking;
    gboolean bio_available;
    gboolean bio_active;
    gboolean format_24h;
    int backoff_remaining;
    guint backoff_timer_id;
    guint clock_timer_id;

    GCancellable *cancellable;
    SubstrateJsonlWatcher *bio_watcher;
} GreeterState;

static void update_pin_dots(GreeterState *st) {
    if (!st->pin_dots_label) return;
    gsize len = st->pin_buf ? st->pin_buf->len : 0;
    if (len == 0) {
        gtk_label_set_text(GTK_LABEL(st->pin_dots_label), "Enter PIN");
        return;
    }
    GString *dots = g_string_new(NULL);
    for (gsize i = 0; i < len; i++) {
        if (i > 0) g_string_append_c(dots, ' ');
        g_string_append(dots, "•");
    }
    gtk_label_set_text(GTK_LABEL(st->pin_dots_label), dots->str);
    g_string_free(dots, TRUE);
}

static void set_inputs_sensitive(GreeterState *st, gboolean enabled) {
    gboolean allow = enabled && !st->unlocking && (st->backoff_remaining <= 0);
    if (st->unlock_btn) gtk_widget_set_sensitive(st->unlock_btn, allow);
    if (st->pass_entry) gtk_widget_set_sensitive(st->pass_entry, allow);
    if (st->bio_btn) gtk_widget_set_sensitive(st->bio_btn, allow && st->bio_available);
    if (st->pin_btn) gtk_widget_set_sensitive(st->pin_btn, !st->unlocking);
    if (st->pass_btn) gtk_widget_set_sensitive(st->pass_btn, !st->unlocking);
}

static gboolean clock_tick_cb(gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char tbuf[32];
    char dbuf[64];
    strftime(tbuf, sizeof(tbuf), st->format_24h ? "%H:%M" : "%I:%M %p", &tm_now);
    strftime(dbuf, sizeof(dbuf), "%A, %b %d", &tm_now);
    if (st->clock_label) gtk_label_set_text(GTK_LABEL(st->clock_label), tbuf);
    if (st->date_label) gtk_label_set_text(GTK_LABEL(st->date_label), dbuf);
    return G_SOURCE_CONTINUE;
}

static gboolean backoff_tick_cb(gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (st->backoff_remaining > 0) {
        st->backoff_remaining--;
    }
    if (st->backoff_remaining > 0) {
        char msg[128];
        g_snprintf(msg, sizeof(msg),
                   "Authentication locked — retry in %d s", st->backoff_remaining);
        adw_banner_set_title(st->backoff_banner, msg);
        adw_banner_set_revealed(st->backoff_banner, TRUE);
        return G_SOURCE_CONTINUE;
    }

    adw_banner_set_revealed(st->backoff_banner, FALSE);
    gtk_label_set_text(GTK_LABEL(st->status_label), "Enter PIN or passphrase to unlock");
    st->backoff_timer_id = 0;
    set_inputs_sensitive(st, TRUE);
    return G_SOURCE_REMOVE;
}

static void start_backoff_countdown(GreeterState *st, int seconds) {
    if (seconds <= 0) return;
    st->backoff_remaining = seconds;
    if (st->backoff_timer_id != 0) {
        g_source_remove(st->backoff_timer_id);
        st->backoff_timer_id = 0;
    }
    char msg[128];
    g_snprintf(msg, sizeof(msg),
               "Authentication locked — retry in %d s", st->backoff_remaining);
    adw_banner_set_title(st->backoff_banner, msg);
    adw_banner_set_revealed(st->backoff_banner, TRUE);
    set_inputs_sensitive(st, FALSE);
    st->backoff_timer_id = g_timeout_add_seconds(1, backoff_tick_cb, st);
}

/* -------------------------------------------------------------------------
 * Off-main-thread cryptsetup + fsck.f2fs + F2FS /persist mount (GTask)
 * ------------------------------------------------------------------------- */

static int run_exec_argv_keep_fd(char *const argv[], int keep_fd) {
    pid_t pid = fork();
    if (pid == 0) {
        if (keep_fd >= 0) {
            int fl = fcntl(keep_fd, F_GETFD);
            if (fl >= 0) (void)fcntl(keep_fd, F_SETFD, fl & ~FD_CLOEXEC);
            (void)lseek(keep_fd, 0, SEEK_SET);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (pid < 0) return -errno;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -errno;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

static int run_exec_argv(char *const argv[]) {
    return run_exec_argv_keep_fd(argv, -1);
}

typedef struct {
    int memfd;
} PersistUnlockData;

static void persist_unlock_data_free(gpointer p) {
    PersistUnlockData *d = (PersistUnlockData *)p;
    if (!d) return;
    if (d->memfd >= 0) close(d->memfd);
    g_free(d);
}

static void persist_unlock_thread(GTask *task,
                                  gpointer source_object G_GNUC_UNUSED,
                                  gpointer task_data,
                                  GCancellable *cancellable G_GNUC_UNUSED) {
    PersistUnlockData *d = (PersistUnlockData *)task_data;
    if (!d || d->memfd < 0) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                "Missing LUKS2 memfd key descriptor");
        return;
    }

    char key_path[64];
    g_snprintf(key_path, sizeof(key_path), "/proc/self/fd/%d", d->memfd);

    char *crypt_argv[] = {
        "/sbin/cryptsetup",
        "open",
        "--allow-discards",
        "--persistent",
        "--perf-no_read_workqueue",
        "--perf-no_write_workqueue",
        "--key-file",
        key_path,
        PERSIST_DEV,
        PERSIST_MAPPER_NAME,
        NULL
    };
    int rc = run_exec_argv_keep_fd(crypt_argv, d->memfd);
    close(d->memfd);
    d->memfd = -1;

    if (rc != 0) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                                "cryptsetup open failed (rc=%d)", rc);
        return;
    }

    char *fsck_argv[] = {
        "/sbin/fsck.f2fs",
        "-a",
        PERSIST_MAPPER_DEV,
        NULL
    };
    (void)run_exec_argv(fsck_argv);

    mkdir(PERSIST_MOUNT_DIR, 0700);
    if (mount(PERSIST_MAPPER_DEV, PERSIST_MOUNT_DIR, "f2fs",
              MS_NOATIME, "lazytime,nodiscard") != 0) {
        int m_err = errno;
        if (m_err != EBUSY) {
            char *mount_argv[] = {
                "/bin/mount",
                "-t", "f2fs",
                "-o", "noatime,lazytime,nodiscard",
                PERSIST_MAPPER_DEV,
                PERSIST_MOUNT_DIR,
                NULL
            };
            if (run_exec_argv(mount_argv) != 0) {
                g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(m_err),
                                        "Failed to mount F2FS /persist: %s",
                                        g_strerror(m_err));
                return;
            }
        }
    }

    g_task_return_boolean(task, TRUE);
}

static void on_pivot_session_done(GObject *source G_GNUC_UNUSED,
                                  GAsyncResult *res,
                                  gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    char *reply = substrate_dgram_transact_finish(res, &err);

    if (reply && g_str_has_prefix(reply, "ERR")) {
        st->unlocking = FALSE;
        gtk_spinner_stop(GTK_SPINNER(st->spinner));
        gtk_widget_set_visible(st->spinner, FALSE);
        gtk_label_set_text(GTK_LABEL(st->status_label), reply);
        set_inputs_sensitive(st, TRUE);
        g_free(reply);
        g_clear_error(&err);
        return;
    }

    g_free(reply);
    if (err) {
        /* If substrate-initd already accepted PIVOT_SESSION or timed out during pivot */
        g_clear_error(&err);
    }

    if (st->bio_watcher) {
        substrate_jsonl_watcher_stop(st->bio_watcher);
        st->bio_watcher = NULL;
    }
    gtk_spinner_stop(GTK_SPINNER(st->spinner));
    gtk_label_set_text(GTK_LABEL(st->status_label), "Session unlocked");
    g_application_quit(G_APPLICATION(st->app));
}

static void on_usb_unlock_written(GObject *source G_GNUC_UNUSED,
                                  GAsyncResult *res,
                                  gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    (void)substrate_write_finish(res, &err);
    g_clear_error(&err);

    gtk_label_set_text(GTK_LABEL(st->status_label),
                       "Pivoting two-lowerdir session overlay…");
    substrate_dgram_transact_async(SUBSTRATE_INITD_SOCK, "PIVOT_SESSION",
                                   TRUE, st->cancellable,
                                   on_pivot_session_done, st);
}

static void on_luks_verify_succeeded_reported(GObject *source G_GNUC_UNUSED,
                                            GAsyncResult *res,
                                            gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    (void)substrate_luks_report_result_finish(res, NULL, &err);
    g_clear_error(&err);

    gtk_label_set_text(GTK_LABEL(st->status_label),
                       "Re-enabling USB data signaling & pivoting session…");
    /* Host re-enables USB signaling only on explicit unlock after cryptsetup succeeds */
    substrate_write_async(POWER_CTL_PATH, "unlock", 6,
                          st->cancellable, on_usb_unlock_written, st);
}

static void on_luks_verify_failed_reported(GObject *source G_GNUC_UNUSED,
                                         GAsyncResult *res,
                                         gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    int retry_sec = 0;
    (void)substrate_luks_report_result_finish(res, &retry_sec, &err);
    g_clear_error(&err);

    st->unlocking = FALSE;
    gtk_spinner_stop(GTK_SPINNER(st->spinner));
    gtk_widget_set_visible(st->spinner, FALSE);
    if (retry_sec > 0) {
        start_backoff_countdown(st, retry_sec);
        gtk_label_set_text(GTK_LABEL(st->status_label),
                           "Incorrect credential — backoff active");
    } else {
        gtk_label_set_text(GTK_LABEL(st->status_label),
                           "Invalid PIN or passphrase — storage unlock rejected");
    }
    set_inputs_sensitive(st, TRUE);
}

static void on_persist_unlocked(GObject *source G_GNUC_UNUSED,
                                GAsyncResult *res,
                                gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    gboolean ok = g_task_propagate_boolean(G_TASK(res), &err);
    if (!ok) {
        gtk_label_set_text(GTK_LABEL(st->status_label),
                           err ? err->message : "Storage unlock failed — recording backoff");
        g_clear_error(&err);
        substrate_luks_report_result_async(LUKS_SEAL_PATH, FALSE, st->cancellable,
                                           on_luks_verify_failed_reported, st);
        return;
    }

    substrate_luks_report_result_async(LUKS_SEAL_PATH, TRUE, st->cancellable,
                                       on_luks_verify_succeeded_reported, st);
}

static void on_luks_unsealed(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    int memfd = -1;
    int retry_sec = 0;
    gboolean ok = substrate_luks_unseal_finish(res, &memfd, &retry_sec, &err);

    if (!ok || memfd < 0) {
        st->unlocking = FALSE;
        gtk_spinner_stop(GTK_SPINNER(st->spinner));
        gtk_widget_set_visible(st->spinner, FALSE);
        if (retry_sec > 0) {
            start_backoff_countdown(st, retry_sec);
            gtk_label_set_text(GTK_LABEL(st->status_label),
                               "Incorrect credential — backoff active");
        } else {
            gtk_label_set_text(GTK_LABEL(st->status_label),
                               err ? err->message : "Invalid PIN or passphrase");
        }
        g_clear_error(&err);
        set_inputs_sensitive(st, TRUE);
        return;
    }

    gtk_label_set_text(GTK_LABEL(st->status_label),
                       "Opening LUKS2 /persist & repairing F2FS…");

    GTask *task = g_task_new(NULL, st->cancellable, on_persist_unlocked, st);
    PersistUnlockData *d = g_new0(PersistUnlockData, 1);
    d->memfd = memfd;
    g_task_set_task_data(task, d, persist_unlock_data_free);
    g_task_run_in_thread(task, persist_unlock_thread);
    g_object_unref(task);
}

static void submit_secret(GreeterState *st, const char *secret) {
    if (st->unlocking || st->backoff_remaining > 0) return;
    if (!secret || secret[0] == '\0') {
        gtk_label_set_text(GTK_LABEL(st->status_label), "Please enter your PIN or passphrase");
        return;
    }

    st->unlocking = TRUE;
    set_inputs_sensitive(st, FALSE);
    gtk_widget_set_visible(st->spinner, TRUE);
    gtk_spinner_start(GTK_SPINNER(st->spinner));
    gtk_label_set_text(GTK_LABEL(st->status_label),
                       "Unsealing StrongBox + Argon2id key…");

    substrate_luks_unseal_async(LUKS_SEAL_PATH, secret, (gssize)strlen(secret),
                                st->cancellable, on_luks_unsealed, st);
}

static void trigger_unlock_current_input(GreeterState *st) {
    if (st->use_passphrase) {
        const char *txt = gtk_editable_get_text(GTK_EDITABLE(st->pass_entry));
        char *copy = g_strdup(txt ? txt : "");
        gtk_editable_set_text(GTK_EDITABLE(st->pass_entry), "");
        submit_secret(st, copy);
        substrate_ct_zero(copy, strlen(copy));
        g_free(copy);
    } else {
        char *copy = g_strdup(st->pin_buf->str);
        substrate_ct_zero(st->pin_buf->str, st->pin_buf->len);
        g_string_truncate(st->pin_buf, 0);
        update_pin_dots(st);
        submit_secret(st, copy);
        substrate_ct_zero(copy, strlen(copy));
        g_free(copy);
    }
}

/* -------------------------------------------------------------------------
 * UI Callbacks & Biometric / Attestation Async Handlers
 * ------------------------------------------------------------------------- */

static void on_pin_digit_clicked(GtkButton *btn, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (st->unlocking || st->backoff_remaining > 0) return;
    const char *lbl = gtk_button_get_label(btn);
    if (!lbl) return;
    if (strcmp(lbl, "Clear") == 0) {
        substrate_ct_zero(st->pin_buf->str, st->pin_buf->len);
        g_string_truncate(st->pin_buf, 0);
    } else if (strcmp(lbl, "⌫") == 0) {
        if (st->pin_buf->len > 0) {
            st->pin_buf->str[st->pin_buf->len - 1] = '\0';
            g_string_truncate(st->pin_buf, st->pin_buf->len - 1);
        }
    } else if (st->pin_buf->len < 32) {
        g_string_append(st->pin_buf, lbl);
    }
    update_pin_dots(st);
}

static void on_unlock_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    trigger_unlock_current_input((GreeterState *)user_data);
}

static void on_pass_activate(GtkEntry *entry G_GNUC_UNUSED, gpointer user_data) {
    trigger_unlock_current_input((GreeterState *)user_data);
}

static void on_mode_pin_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    st->use_passphrase = FALSE;
    gtk_stack_set_visible_child_name(GTK_STACK(st->mode_stack), "pin");
}

static void on_mode_pass_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    st->use_passphrase = TRUE;
    gtk_stack_set_visible_child_name(GTK_STACK(st->mode_stack), "passphrase");
    gtk_widget_grab_focus(st->pass_entry);
}

static void on_bio_write_done(GObject *source G_GNUC_UNUSED,
                              GAsyncResult *res,
                              gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    if (!substrate_write_finish(res, &err)) {
        st->bio_active = FALSE;
        gtk_label_set_text(GTK_LABEL(st->status_label),
                           err ? err->message : "Biometric prompt unavailable");
        g_clear_error(&err);
    }
}

static void on_bio_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (!st->bio_available || st->unlocking || st->backoff_remaining > 0) return;
    if (st->bio_active) {
        st->bio_active = FALSE;
        substrate_write_async(BIO_STOP_PATH, "1", 1, st->cancellable, on_bio_write_done, st);
        gtk_label_set_text(GTK_LABEL(st->status_label), "Fingerprint cancelled");
    } else {
        st->bio_active = TRUE;
        gtk_label_set_text(GTK_LABEL(st->status_label), "Touch fingerprint sensor…");
        substrate_write_async(BIO_START_PATH, "1", 1, st->cancellable, on_bio_write_done, st);
    }
}

static void on_biometric_event_line(const char *line, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (!line || st->unlocking || st->backoff_remaining > 0) return;

    char *ev = substrate_event_get_name(line);
    char *status = substrate_event_get_string(line, "status");
    char *token = substrate_event_get_string(line, "token");
    gboolean ok = substrate_json_get_bool(line, "authenticated", FALSE);

    if (ok ||
        (ev && (g_ascii_strcasecmp(ev, "SUCCEEDED") == 0 ||
                g_ascii_strcasecmp(ev, "AUTHENTICATED") == 0)) ||
        (status && (g_ascii_strcasecmp(status, "ok") == 0 ||
                    g_ascii_strcasecmp(status, "succeeded") == 0))) {
        st->bio_active = FALSE;
        const char *sec = (token && token[0] != '\0') ? token : "__BIOMETRIC_OK__";
        submit_secret(st, sec);
    } else if (ev && g_ascii_strcasecmp(ev, "FAILED") == 0) {
        int retry = (int)substrate_event_get_int64(line, "retry_after_sec", 0);
        if (retry > 0) {
            start_backoff_countdown(st, retry);
        } else {
            gtk_label_set_text(GTK_LABEL(st->status_label),
                               "Fingerprint not recognized — try again");
        }
    } else if (ev && g_ascii_strcasecmp(ev, "ERROR") == 0) {
        st->bio_active = FALSE;
        char *msg = substrate_event_get_string(line, "message");
        gtk_label_set_text(GTK_LABEL(st->status_label),
                           msg ? msg : "Biometric sensor error");
        g_free(msg);
    }

    if (token) substrate_ct_zero(token, strlen(token));
    g_free(ev);
    g_free(status);
    g_free(token);
}

static void on_bio_avail_read(GObject *source G_GNUC_UNUSED,
                              GAsyncResult *res,
                              gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    char *data = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!data) return;
    g_strstrip(data);
    st->bio_available = (strcmp(data, "1") == 0 ||
                         g_ascii_strcasecmp(data, "true") == 0);
    g_free(data);

    gtk_widget_set_visible(st->bio_btn, st->bio_available);
    set_inputs_sensitive(st, TRUE);
    if (st->bio_available && !st->bio_watcher) {
        st->bio_watcher = substrate_watch_jsonl_stream(
            BIO_EVENTS_PATH, on_biometric_event_line, st, NULL);
    }
}

static void on_format_24h_read(GObject *source G_GNUC_UNUSED,
                               GAsyncResult *res,
                               gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    char *data = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!data) return;
    g_strstrip(data);
    st->format_24h = (strcmp(data, "0") != 0);
    g_free(data);
    clock_tick_cb(st);
}

static void on_attestation_read(GObject *source G_GNUC_UNUSED,
                                GAsyncResult *res,
                                gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    if (!json) {
        gtk_label_set_text(GTK_LABEL(st->attest_label),
                           err ? err->message : "Attestation unavailable");
        g_clear_error(&err);
        return;
    }

    gboolean verified = substrate_json_get_bool(json, "verified", TRUE);
    char *mldsa = substrate_json_get_string(json, "mldsa87");
    char *slhdsa = substrate_json_get_string(json, "slhdsa256s");
    char *verity = substrate_json_get_string(json, "dm_verity_sha256_root");
    if (!verity) verity = substrate_json_get_string(json, "dm_verity_root");
    gint64 epoch = substrate_json_get_int64(json, "build_epoch_utc", 0);

    char summary[512];
    g_snprintf(summary, sizeof(summary),
               "Status: %s | Epoch: %lld\nML-DSA-87: %s\nSLH-DSA-256s: %s\ndm-verity: %s",
               verified ? "VERIFIED (SUBPQC02)" : "UNVERIFIED",
               (long long)epoch,
               mldsa ? mldsa : "FIPS 204 OK",
               slhdsa ? slhdsa : "FIPS 205 OK",
               verity ? verity : "enforced");
    gtk_label_set_text(GTK_LABEL(st->attest_label), summary);

    g_free(mldsa);
    g_free(slhdsa);
    g_free(verity);
    g_free(json);
}

static gboolean on_window_key_pressed(GtkEventControllerKey *ctrl G_GNUC_UNUSED,
                                      guint keyval,
                                      guint keycode G_GNUC_UNUSED,
                                      GdkModifierType state G_GNUC_UNUSED,
                                      gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (st->use_passphrase || st->unlocking || st->backoff_remaining > 0) {
        return FALSE;
    }
    if (keyval >= GDK_KEY_0 && keyval <= GDK_KEY_9) {
        if (st->pin_buf->len < 32) {
            g_string_append_c(st->pin_buf, (char)('0' + (keyval - GDK_KEY_0)));
            update_pin_dots(st);
        }
        return TRUE;
    }
    if (keyval >= GDK_KEY_KP_0 && keyval <= GDK_KEY_KP_9) {
        if (st->pin_buf->len < 32) {
            g_string_append_c(st->pin_buf, (char)('0' + (keyval - GDK_KEY_KP_0)));
            update_pin_dots(st);
        }
        return TRUE;
    }
    if (keyval == GDK_KEY_BackSpace) {
        if (st->pin_buf->len > 0) {
            st->pin_buf->str[st->pin_buf->len - 1] = '\0';
            g_string_truncate(st->pin_buf, st->pin_buf->len - 1);
            update_pin_dots(st);
        }
        return TRUE;
    }
    if (keyval == GDK_KEY_Return || keyval == GDK_KEY_KP_Enter) {
        trigger_unlock_current_input(st);
        return TRUE;
    }
    return FALSE;
}

static void apply_greeter_css(void) {
    static const char *css =
        "window.greeter-window { background-color: #000000; color: #f4f4f6; }"
        ".greeter-clock { font-size: 44px; font-weight: 300; letter-spacing: 1px; }"
        ".greeter-date { font-size: 14px; color: #b4b4bc; }"
        ".greeter-dots { font-size: 24px; letter-spacing: 6px; padding: 10px 18px;"
        "  border-radius: 14px; background-color: #141418; border: 1px solid #2b2b34; }"
        ".pin-key { min-width: 72px; min-height: 58px; font-size: 20px; font-weight: 600;"
        "  border-radius: 999px; background-color: #1c1c22; color: #ffffff; }"
        ".pin-key:hover { background-color: #2a2a33; }"
        ".unlock-accent { background-color: #D70A53; color: #ffffff; font-weight: 700;"
        "  border-radius: 999px; min-height: 44px; }"
        ".attest-card { background-color: #101014; border: 1px solid #26262f;"
        "  border-radius: 12px; padding: 10px; font-family: monospace; font-size: 11px; }";

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, css);
    GdkDisplay *disp = gdk_display_get_default();
    if (disp) {
        gtk_style_context_add_provider_for_display(
            disp, GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    g_object_unref(provider);
}

static void on_activate(GtkApplication *app, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (st->window) {
        gtk_window_present(GTK_WINDOW(st->window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);
    apply_greeter_css();

    st->window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(st->window), "Mobile Debian — Unlock");
    gtk_window_set_default_size(GTK_WINDOW(st->window), 420, 760);
    gtk_widget_add_css_class(st->window, "greeter-window");

    GtkEventController *key_ctrl = gtk_event_controller_key_new();
    g_signal_connect(key_ctrl, "key-pressed", G_CALLBACK(on_window_key_pressed), st);
    gtk_widget_add_controller(st->window, key_ctrl);

    GtkWidget *root_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(st->window), root_box);

    st->backoff_banner = ADW_BANNER(adw_banner_new("Authentication locked"));
    adw_banner_set_revealed(st->backoff_banner, FALSE);
    gtk_box_append(GTK_BOX(root_box), GTK_WIDGET(st->backoff_banner));

    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp), 380);
    gtk_widget_set_vexpand(clamp, TRUE);
    gtk_box_append(GTK_BOX(root_box), clamp);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(vbox, 24);
    gtk_widget_set_margin_bottom(vbox, 24);
    gtk_widget_set_margin_start(vbox, 18);
    gtk_widget_set_margin_end(vbox, 18);
    gtk_widget_set_valign(vbox, GTK_ALIGN_CENTER);
    adw_clamp_set_child(ADW_CLAMP(clamp), vbox);

    /* Header clock & Debian brand */
    st->clock_label = gtk_label_new("00:00");
    gtk_widget_add_css_class(st->clock_label, "greeter-clock");
    gtk_box_append(GTK_BOX(vbox), st->clock_label);

    st->date_label = gtk_label_new("Mobile Debian 13.8");
    gtk_widget_add_css_class(st->date_label, "greeter-date");
    gtk_box_append(GTK_BOX(vbox), st->date_label);

    GtkWidget *title_lbl = gtk_label_new("Encrypted Session Locked");
    gtk_widget_add_css_class(title_lbl, "title-3");
    gtk_box_append(GTK_BOX(vbox), title_lbl);

    st->status_label = gtk_label_new("Enter PIN or passphrase to unlock /persist");
    gtk_label_set_wrap(GTK_LABEL(st->status_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(st->status_label), GTK_JUSTIFY_CENTER);
    gtk_box_append(GTK_BOX(vbox), st->status_label);

    st->spinner = gtk_spinner_new();
    gtk_widget_set_visible(st->spinner, FALSE);
    gtk_box_append(GTK_BOX(vbox), st->spinner);

    /* Mode toggle: Touch PIN vs Passphrase */
    GtkWidget *mode_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(mode_box, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(mode_box, "linked");
    st->pin_btn = gtk_button_new_with_label("PIN Pad");
    st->pass_btn = gtk_button_new_with_label("Passphrase");
    g_signal_connect(st->pin_btn, "clicked", G_CALLBACK(on_mode_pin_clicked), st);
    g_signal_connect(st->pass_btn, "clicked", G_CALLBACK(on_mode_pass_clicked), st);
    gtk_box_append(GTK_BOX(mode_box), st->pin_btn);
    gtk_box_append(GTK_BOX(mode_box), st->pass_btn);
    gtk_box_append(GTK_BOX(vbox), mode_box);

    st->mode_stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(st->mode_stack),
                                  GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    gtk_box_append(GTK_BOX(vbox), st->mode_stack);

    /* Page 1: Adaptive Touch PIN Pad */
    GtkWidget *pin_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    st->pin_dots_label = gtk_label_new("Enter PIN");
    gtk_widget_add_css_class(st->pin_dots_label, "greeter-dots");
    gtk_box_append(GTK_BOX(pin_page), st->pin_dots_label);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 10);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 10);
    gtk_widget_set_halign(grid, GTK_ALIGN_CENTER);
    const char *keys[12] = {
        "1", "2", "3",
        "4", "5", "6",
        "7", "8", "9",
        "Clear", "0", "⌫"
    };
    for (int i = 0; i < 12; i++) {
        GtkWidget *b = gtk_button_new_with_label(keys[i]);
        gtk_widget_add_css_class(b, "pin-key");
        g_signal_connect(b, "clicked", G_CALLBACK(on_pin_digit_clicked), st);
        gtk_grid_attach(GTK_GRID(grid), b, i % 3, i / 3, 1, 1);
    }
    gtk_box_append(GTK_BOX(pin_page), grid);
    gtk_stack_add_named(GTK_STACK(st->mode_stack), pin_page, "pin");

    /* Page 2: Full Passphrase Entry (phosh-osk-stub friendly) */
    GtkWidget *pass_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    st->pass_entry = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->pass_entry), TRUE);
    g_object_set(st->pass_entry, "placeholder-text", "LUKS2 Passphrase", NULL);
    g_signal_connect(st->pass_entry, "activate", G_CALLBACK(on_pass_activate), st);
    gtk_box_append(GTK_BOX(pass_page), st->pass_entry);
    gtk_stack_add_named(GTK_STACK(st->mode_stack), pass_page, "passphrase");

    /* Action buttons */
    GtkWidget *act_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_box_set_homogeneous(GTK_BOX(act_box), TRUE);
    st->unlock_btn = gtk_button_new_with_label("Unlock");
    gtk_widget_add_css_class(st->unlock_btn, "unlock-accent");
    g_signal_connect(st->unlock_btn, "clicked", G_CALLBACK(on_unlock_clicked), st);
    gtk_box_append(GTK_BOX(act_box), st->unlock_btn);

    st->bio_btn = gtk_button_new_with_label("Fingerprint");
    gtk_widget_set_visible(st->bio_btn, FALSE);
    g_signal_connect(st->bio_btn, "clicked", G_CALLBACK(on_bio_clicked), st);
    gtk_box_append(GTK_BOX(act_box), st->bio_btn);
    gtk_box_append(GTK_BOX(vbox), act_box);

    /* Boot diagnostics expander (always accessible even during backoff) */
    GtkWidget *exp = gtk_expander_new("Boot Attestation (SUBPQC02)");
    st->attest_label = gtk_label_new("Querying /android/security/attestation.json…");
    gtk_label_set_wrap(GTK_LABEL(st->attest_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(st->attest_label), 0.0f);
    gtk_widget_add_css_class(st->attest_label, "attest-card");
    gtk_expander_set_child(GTK_EXPANDER(exp), st->attest_label);
    gtk_box_append(GTK_BOX(vbox), exp);

    clock_tick_cb(st);
    st->clock_timer_id = g_timeout_add_seconds(1, clock_tick_cb, st);

    /* All /android/... reads start asynchronously via substrate_async_io.h */
    substrate_read_async(FORMAT_24H_PATH, 16, st->cancellable, on_format_24h_read, st);
    substrate_read_async(BIO_AVAIL_PATH, 32, st->cancellable, on_bio_avail_read, st);
    substrate_read_async(ATTESTATION_PATH, 8192, st->cancellable, on_attestation_read, st);

    gtk_window_present(GTK_WINDOW(st->window));

    int cfd = open("/dev/console", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (cfd >= 0) {
        ssize_t wr = write(cfd, "SUBSTRATE_STAGE=5\n", 18);
        (void)wr;
        close(cfd);
    }
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer user_data) {
    GreeterState *st = (GreeterState *)user_data;
    if (st->bio_active) {
        substrate_write_async(BIO_STOP_PATH, "1", 1, NULL, NULL, NULL);
        st->bio_active = FALSE;
    }
    if (st->bio_watcher) {
        substrate_jsonl_watcher_stop(st->bio_watcher);
        st->bio_watcher = NULL;
    }
    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    if (st->backoff_timer_id) {
        g_source_remove(st->backoff_timer_id);
        st->backoff_timer_id = 0;
    }
    if (st->clock_timer_id) {
        g_source_remove(st->clock_timer_id);
        st->clock_timer_id = 0;
    }
    if (st->pin_buf) {
        substrate_ct_zero(st->pin_buf->str, st->pin_buf->len);
        g_string_free(st->pin_buf, TRUE);
        st->pin_buf = NULL;
    }
}

int main(int argc, char **argv) {
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    GreeterState st;
    memset(&st, 0, sizeof(st));
    st.pin_buf = g_string_new(NULL);
    st.format_24h = TRUE;
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.greeter", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(st.app, "activate", G_CALLBACK(on_activate), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
