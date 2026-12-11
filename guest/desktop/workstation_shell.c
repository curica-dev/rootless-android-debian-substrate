/*
 * guest/desktop/workstation_shell.c
 *
 * Pure-Wayland GTK4 + Libadwaita + libgtk4-layer-shell0 + libvte-2.91-gtk4-0
 * mobile workstation shell running inside critical.slice.
 *
 * Features:
 *   - Cutout-aware layer-shell top bar (reads /android/settings/display/cutout_mode)
 *   - mlockall()-resident RAM-Pill Task Killer reading /sys/fs/cgroup/apps.slice/
 *     app-*.scope/memory.current and dispatching zero-fault KILL_SCOPE to initd
 *   - Quick Settings shade (Wi-Fi, Cellular, Hotspot, BT, External Monitor
 *     native_curtain|mirror, OLED Curtain, Torch, Auto-Brightness, sliders, power)
 *   - Volume & Brightness transient OSD pills
 *   - Interactive notifications with inline RemoteInput reply & action buttons
 *   - Swipe-down libvte-2.91-gtk4-0 terminal drawer with extra mobile keys
 *
 * Strict Non-Blocking Contract:
 *   All /android/... I/O goes strictly through substrate_async_io.h.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <gtk4-layer-shell.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vte/vte.h>

#include "substrate_async_io.h"

#define CG_APPS_DIR "/sys/fs/cgroup/apps.slice"

typedef struct {
    char name[128];
    gint64 mem_bytes;
    gboolean focused;
    gboolean frozen;
} ScopeEntry;

typedef struct {
    AdwApplication *app;
    GtkWidget *bar_window;
    GtkWidget *bar_box;
    GtkWidget *cutout_spacer_left;
    GtkWidget *cutout_spacer_center;
    GtkWidget *cutout_spacer_right;

    GtkWidget *clock_label;
    GtkWidget *sim_label;
    GtkWidget *net_label;
    GtkWidget *batt_label;
    GtkWidget *ram_pill_btn;
    GtkWidget *ram_pill_label;

    /* mlockall RAM-Pill Task Killer Drawer */
    GtkWidget *killer_window;
    GtkWidget *killer_list;
    GtkWidget *killer_summary_label;
    int initd_dgram_fd;

    /* Quick Settings & Notifications Shade */
    GtkWidget *shade_window;
    GtkWidget *wifi_btn;
    GtkWidget *cell_btn;
    GtkWidget *hotspot_btn;
    GtkWidget *bt_btn;
    GtkWidget *ext_mode_btn;
    GtkWidget *oled_btn;
    GtkWidget *torch_btn;
    GtkWidget *autobright_btn;
    GtkWidget *mic_mute_btn;
    GtkWidget *brightness_scale;
    GtkWidget *volume_scale;
    GtkWidget *notif_list;
    GtkWidget *incoming_call_box;
    GtkWidget *incoming_call_label;
    char *incoming_call_id;

    /* Volume & Brightness OSD Pill */
    GtkWidget *osd_window;
    GtkWidget *osd_icon;
    GtkWidget *osd_label;
    GtkWidget *osd_bar;
    guint osd_hide_timer;

    /* Swipe-Down VTE Terminal Drawer */
    GtkWidget *term_window;
    GtkWidget *vte_term;
    gboolean term_spawned;

    /* State */
    gboolean format_24h;
    gboolean wifi_on;
    gboolean cell_on;
    gboolean hotspot_on;
    gboolean bt_on;
    gboolean native_curtain;
    gboolean oled_curtain;
    gboolean torch_on;
    gboolean auto_brightness;
    gboolean mic_muted;
    gboolean updating_controls;
    gboolean ctrl_armed;
    gboolean alt_armed;
    char *last_clipboard_text;

    guint clock_timer_id;
    guint ram_timer_id;

    GCancellable *cancellable;
    SubstrateJsonlWatcher *sys_events_w;
    SubstrateJsonlWatcher *net_events_w;
    SubstrateJsonlWatcher *tel_events_w;
    SubstrateJsonlWatcher *notif_events_w;
    SubstrateJsonlWatcher *clip_events_w;
    SubstrateJsonlWatcher *apk_events_w;
} ShellState;

static void refresh_notifications(ShellState *st);
static void refresh_killer_scopes(ShellState *st);

static void setup_layer_surface(GtkWindow *win,
                                GtkLayerShellLayer layer,
                                const char *ns,
                                gboolean top,
                                gboolean bottom,
                                gboolean left,
                                gboolean right,
                                gboolean auto_excl,
                                GtkLayerShellKeyboardMode kb_mode) {
    if (!gtk_layer_is_supported()) return;
    gtk_layer_init_for_window(win);
    gtk_layer_set_layer(win, layer);
    gtk_layer_set_namespace(win, ns);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_TOP, top);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_BOTTOM, bottom);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_LEFT, left);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_RIGHT, right);
    if (auto_excl) {
        gtk_layer_auto_exclusive_zone_enable(win);
    }
    gtk_layer_set_keyboard_mode(win, kb_mode);
}

static void on_simple_write_done(GObject *source G_GNUC_UNUSED,
                                 GAsyncResult *res,
                                 gpointer user_data G_GNUC_UNUSED) {
    GError *err = NULL;
    (void)substrate_write_finish(res, &err);
    g_clear_error(&err);
}

static void write_android_str(ShellState *st, const char *path, const char *val) {
    substrate_write_async(path, val, -1, st->cancellable, on_simple_write_done, st);
}

/* -------------------------------------------------------------------------
 * Volume & Brightness OSD Pill
 * ------------------------------------------------------------------------- */

static gboolean osd_hide_cb(gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    st->osd_hide_timer = 0;
    if (st->osd_window) gtk_widget_set_visible(st->osd_window, FALSE);
    return G_SOURCE_REMOVE;
}

static void show_osd_pill(ShellState *st, const char *icon_name,
                          const char *title, double fraction) {
    if (!st->osd_window) return;
    gtk_image_set_from_icon_name(GTK_IMAGE(st->osd_icon), icon_name);
    gtk_label_set_text(GTK_LABEL(st->osd_label), title);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(st->osd_bar),
                                  CLAMP(fraction, 0.0, 1.0));
    gtk_widget_set_visible(st->osd_window, TRUE);

    if (st->osd_hide_timer) {
        g_source_remove(st->osd_hide_timer);
    }
    st->osd_hide_timer = g_timeout_add(1800, osd_hide_cb, st);
}

/* -------------------------------------------------------------------------
 * Cutout-Aware Top Bar Padding & Status Telemetry
 * ------------------------------------------------------------------------- */

static void apply_cutout_mode(ShellState *st, const char *raw) {
    int top_pad = 4, left_pad = 8, right_pad = 8, center_w = 0;
    if (raw) {
        char *trimmed = g_strdup(raw);
        g_strstrip(trimmed);
        if (trimmed[0] == '{') {
            top_pad = (int)substrate_json_get_int64(trimmed, "top", 4);
            left_pad = (int)substrate_json_get_int64(trimmed, "left", 8);
            right_pad = (int)substrate_json_get_int64(trimmed, "right", 8);
            center_w = (int)substrate_json_get_int64(trimmed, "center_gap", 0);
            char *mode = substrate_json_get_string(trimmed, "mode");
            if (mode) {
                if (g_strcmp0(mode, "center_punch") == 0 && center_w == 0) center_w = 48;
                else if (g_strcmp0(mode, "left_punch") == 0 && left_pad < 48) left_pad = 52;
                else if (g_strcmp0(mode, "right_punch") == 0 && right_pad < 48) right_pad = 52;
                g_free(mode);
            }
        } else if (strstr(trimmed, "center") != NULL) {
            center_w = 48;
            top_pad = 6;
        } else if (strstr(trimmed, "left") != NULL) {
            left_pad = 52;
        } else if (strstr(trimmed, "right") != NULL) {
            right_pad = 52;
        } else if (strstr(trimmed, "notch") != NULL || strstr(trimmed, "waterfall") != NULL) {
            top_pad = 8;
            left_pad = 24;
            right_pad = 24;
        }
        g_free(trimmed);
    }
    gtk_widget_set_margin_top(st->bar_box, MAX(0, top_pad));
    gtk_widget_set_size_request(st->cutout_spacer_left, MAX(0, left_pad), 1);
    gtk_widget_set_size_request(st->cutout_spacer_center, MAX(0, center_w), 1);
    gtk_widget_set_size_request(st->cutout_spacer_right, MAX(0, right_pad), 1);
}

static void on_cutout_read(GObject *source G_GNUC_UNUSED,
                           GAsyncResult *res,
                           gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (txt) {
        apply_cutout_mode(st, txt);
        g_free(txt);
    }
}

static void on_format24_read(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (txt) {
        g_strstrip(txt);
        st->format_24h = (strcmp(txt, "0") != 0);
        g_free(txt);
    }
}

static void on_battery_read(GObject *source G_GNUC_UNUSED,
                            GAsyncResult *res,
                            gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gint64 cap = substrate_json_get_int64(json, "capacity", -1);
    char *status = substrate_json_get_string(json, "status");
    if (cap >= 0) {
        char buf[48];
        gboolean chg = status && (g_ascii_strcasecmp(status, "Charging") == 0);
        g_snprintf(buf, sizeof(buf), "%s%lld%%", chg ? "⚡" : "", (long long)cap);
        gtk_label_set_text(GTK_LABEL(st->batt_label), buf);
    }
    g_free(status);
    g_free(json);
}

static void on_wifi_state_read(GObject *source G_GNUC_UNUSED,
                               GAsyncResult *res,
                               gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    char *ssid = substrate_json_get_string(json, "ssid");
    gint64 rssi = substrate_json_get_int64(json, "rssi_dbm", 0);
    if (ssid && ssid[0] != '\0') {
        char buf[96];
        if (rssi != 0) g_snprintf(buf, sizeof(buf), "Wi-Fi:%s (%lld)", ssid, (long long)rssi);
        else g_snprintf(buf, sizeof(buf), "Wi-Fi:%s", ssid);
        gtk_label_set_text(GTK_LABEL(st->net_label), buf);
    } else {
        gtk_label_set_text(GTK_LABEL(st->net_label), st->cell_on ? "5G/LTE" : "Offline");
    }
    g_free(ssid);
    g_free(json);
}

static void on_telephony_info_read(GObject *source G_GNUC_UNUSED,
                                   GAsyncResult *res,
                                   gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    char *mode = substrate_json_get_string(json, "mode");
    gint64 modems = substrate_json_get_int64(json, "modems", 1);
    char buf[48];
    g_snprintf(buf, sizeof(buf), "%s(%lld)", mode ? mode : "SIM", (long long)modems);
    gtk_label_set_text(GTK_LABEL(st->sim_label), buf);
    g_free(mode);
    g_free(json);
}

static void on_qs_wifi_en_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    st->wifi_on = (strcmp(txt, "1") == 0);
    gtk_button_set_label(GTK_BUTTON(st->wifi_btn), st->wifi_on ? "Wi-Fi: ON" : "Wi-Fi: OFF");
    g_free(txt);
}

static void on_qs_cell_en_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    st->cell_on = (strcmp(txt, "1") == 0);
    gtk_button_set_label(GTK_BUTTON(st->cell_btn), st->cell_on ? "Cellular: ON" : "Cellular: OFF");
    g_free(txt);
}

static void on_qs_bt_en_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    st->bt_on = (strcmp(txt, "1") == 0);
    gtk_button_set_label(GTK_BUTTON(st->bt_btn), st->bt_on ? "Bluetooth: ON" : "Bluetooth: OFF");
    g_free(txt);
}

static void on_qs_autobright_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    st->auto_brightness = (strcmp(txt, "1") == 0);
    gtk_button_set_label(GTK_BUTTON(st->autobright_btn),
                         st->auto_brightness ? "Auto-Bright: ON" : "Auto-Bright: OFF");
    g_free(txt);
}

static void on_qs_mic_mute_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    st->mic_muted = (strcmp(txt, "1") == 0);
    gtk_button_set_label(GTK_BUTTON(st->mic_mute_btn),
                         st->mic_muted ? "Mic: MUTED" : "Mic: LIVE");
    g_free(txt);
}

static void on_qs_brightness_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    int val = atoi(txt);
    if (val >= 0 && val <= 255) {
        st->updating_controls = TRUE;
        gtk_range_set_value(GTK_RANGE(st->brightness_scale), (double)val);
        st->updating_controls = FALSE;
    }
    g_free(txt);
}

static void on_qs_volume_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    int val = atoi(txt);
    if (val >= 0 && val <= 100) {
        st->updating_controls = TRUE;
        gtk_range_set_value(GTK_RANGE(st->volume_scale), (double)val);
        st->updating_controls = FALSE;
    }
    g_free(txt);
}

/* -------------------------------------------------------------------------
 * mlockall()-Resident RAM-Pill Task Killer
 * ------------------------------------------------------------------------- */

typedef struct {
    GArray *entries; /* ScopeEntry */
    gint64 total_mem_kb;
    gint64 avail_mem_kb;
    gint64 apps_current_bytes;
} RamPollResult;

static void ram_poll_result_free(gpointer p) {
    RamPollResult *r = (RamPollResult *)p;
    if (!r) return;
    if (r->entries) g_array_free(r->entries, TRUE);
    g_free(r);
}

static gint cmp_scope_desc(gconstpointer a, gconstpointer b) {
    const ScopeEntry *sa = (const ScopeEntry *)a;
    const ScopeEntry *sb = (const ScopeEntry *)b;
    if (sa->mem_bytes > sb->mem_bytes) return -1;
    if (sa->mem_bytes < sb->mem_bytes) return 1;
    return strcmp(sa->name, sb->name);
}

static gint64 read_sys_ll_worker(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return g_ascii_strtoll(buf, NULL, 10);
}

static void ram_poll_thread(GTask *task,
                            gpointer source_object G_GNUC_UNUSED,
                            gpointer task_data G_GNUC_UNUSED,
                            GCancellable *cancellable G_GNUC_UNUSED) {
    RamPollResult *res = g_new0(RamPollResult, 1);
    res->entries = g_array_new(FALSE, TRUE, sizeof(ScopeEntry));

    FILE *mf = fopen("/proc/meminfo", "re");
    if (mf) {
        char line[128];
        while (fgets(line, sizeof(line), mf)) {
            long long val = 0;
            if (sscanf(line, "MemTotal: %lld kB", &val) == 1) res->total_mem_kb = val;
            else if (sscanf(line, "MemAvailable: %lld kB", &val) == 1) res->avail_mem_kb = val;
        }
        fclose(mf);
    }

    gint64 apps_cur = read_sys_ll_worker(CG_APPS_DIR "/memory.current");
    if (apps_cur > 0) res->apps_current_bytes = apps_cur;

    DIR *d = opendir(CG_APPS_DIR);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (!g_str_has_suffix(de->d_name, ".scope")) continue;
            char mpath[PATH_MAX];
            g_snprintf(mpath, sizeof(mpath), "%s/%s/memory.current", CG_APPS_DIR, de->d_name);
            gint64 b = read_sys_ll_worker(mpath);
            if (b < 0) continue;

            ScopeEntry ent;
            memset(&ent, 0, sizeof(ent));
            g_strlcpy(ent.name, de->d_name, sizeof(ent.name));
            ent.mem_bytes = b;

            char lpath[PATH_MAX];
            g_snprintf(lpath, sizeof(lpath), "%s/%s/memory.low", CG_APPS_DIR, de->d_name);
            ent.focused = (read_sys_ll_worker(lpath) > 0);

            char fpath[PATH_MAX];
            g_snprintf(fpath, sizeof(fpath), "%s/%s/cgroup.freeze", CG_APPS_DIR, de->d_name);
            ent.frozen = (read_sys_ll_worker(fpath) > 0);

            g_array_append_val(res->entries, ent);
        }
        closedir(d);
    }

    if (res->entries->len > 1) {
        g_array_sort(res->entries, cmp_scope_desc);
    }

    g_task_return_pointer(task, res, ram_poll_result_free);
}

static void on_kill_scope_clicked(GtkButton *btn, gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    const char *scope = (const char *)g_object_get_data(G_OBJECT(btn), "scope-name");
    if (!scope || !scope[0]) return;
    char cmd[192];
    g_snprintf(cmd, sizeof(cmd), "KILL_SCOPE %s", scope);
    /* Zero-fault pre-opened non-blocking AF_UNIX datagram inside mlockall() drawer */
    substrate_initd_dgram_send(st->initd_dgram_fd, cmd);
    refresh_killer_scopes(st);
}

static void on_kill_scope_long_press(GtkGestureLongPress *gesture,
                                     double x G_GNUC_UNUSED,
                                     double y G_GNUC_UNUSED,
                                     gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GtkWidget *w = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(gesture));
    const char *scope = (const char *)g_object_get_data(G_OBJECT(w), "scope-name");
    if (!scope || !scope[0]) return;
    char cmd[192];
    g_snprintf(cmd, sizeof(cmd), "KILL_SCOPE %s", scope);
    substrate_initd_dgram_send(st->initd_dgram_fd, cmd);
    refresh_killer_scopes(st);
}

static void on_ram_poll_done(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    RamPollResult *r = (RamPollResult *)g_task_propagate_pointer(G_TASK(res), &err);
    g_clear_error(&err);
    if (!r) return;

    gint64 used_mb = (r->total_mem_kb > r->avail_mem_kb)
                     ? (r->total_mem_kb - r->avail_mem_kb) / 1024
                     : 0;
    gint64 tot_mb = r->total_mem_kb / 1024;
    char pill[64];
    g_snprintf(pill, sizeof(pill), "RAM %lld/%lldM", (long long)used_mb, (long long)tot_mb);
    gtk_label_set_text(GTK_LABEL(st->ram_pill_label), pill);

    if (st->killer_window && gtk_widget_get_visible(st->killer_window)) {
        char sum[128];
        g_snprintf(sum, sizeof(sum),
                   "apps.slice: %.1f MiB | Active scopes: %u (mlockall zero-fault killer)",
                   (double)r->apps_current_bytes / (1024.0 * 1024.0),
                   r->entries->len);
        gtk_label_set_text(GTK_LABEL(st->killer_summary_label), sum);

        gtk_list_box_remove_all(GTK_LIST_BOX(st->killer_list));
        if (r->entries->len == 0) {
            GtkWidget *empty = gtk_label_new("No active app scopes in /sys/fs/cgroup/apps.slice");
            gtk_widget_set_margin_top(empty, 12);
            gtk_widget_set_margin_bottom(empty, 12);
            gtk_list_box_append(GTK_LIST_BOX(st->killer_list), empty);
        } else {
            for (guint i = 0; i < r->entries->len; i++) {
                ScopeEntry *ent = &g_array_index(r->entries, ScopeEntry, i);
                GtkWidget *row_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
                gtk_widget_set_margin_top(row_box, 6);
                gtk_widget_set_margin_bottom(row_box, 6);
                gtk_widget_set_margin_start(row_box, 8);
                gtk_widget_set_margin_end(row_box, 8);

                char title[200];
                g_snprintf(title, sizeof(title), "%s%s%s",
                           ent->name,
                           ent->focused ? " [Focused]" : "",
                           ent->frozen ? " [Frozen]" : "");
                GtkWidget *name_lbl = gtk_label_new(title);
                gtk_label_set_ellipsize(GTK_LABEL(name_lbl), PANGO_ELLIPSIZE_MIDDLE);
                gtk_label_set_xalign(GTK_LABEL(name_lbl), 0.0f);
                gtk_widget_set_hexpand(name_lbl, TRUE);
                gtk_box_append(GTK_BOX(row_box), name_lbl);

                char mem_str[32];
                g_snprintf(mem_str, sizeof(mem_str), "%.1f MiB",
                           (double)ent->mem_bytes / (1024.0 * 1024.0));
                GtkWidget *mem_lbl = gtk_label_new(mem_str);
                gtk_box_append(GTK_BOX(row_box), mem_lbl);

                GtkWidget *kill_btn = gtk_button_new_with_label("Force Kill");
                gtk_widget_add_css_class(kill_btn, "destructive-action");
                g_object_set_data_full(G_OBJECT(kill_btn), "scope-name",
                                       g_strdup(ent->name), g_free);
                g_signal_connect(kill_btn, "clicked",
                                 G_CALLBACK(on_kill_scope_clicked), st);

                GtkGesture *lp = gtk_gesture_long_press_new();
                g_object_set_data_full(G_OBJECT(lp), "scope-name",
                                       g_strdup(ent->name), g_free);
                g_signal_connect(lp, "pressed", G_CALLBACK(on_kill_scope_long_press), st);
                gtk_widget_add_controller(kill_btn, GTK_EVENT_CONTROLLER(lp));

                gtk_box_append(GTK_BOX(row_box), kill_btn);
                gtk_list_box_append(GTK_LIST_BOX(st->killer_list), row_box);
            }
        }
    }

    ram_poll_result_free(r);
}

static void refresh_killer_scopes(ShellState *st) {
    GTask *t = g_task_new(NULL, st->cancellable, on_ram_poll_done, st);
    g_task_run_in_thread(t, ram_poll_thread);
    g_object_unref(t);
}

static gboolean ram_timer_cb(gpointer user_data) {
    refresh_killer_scopes((ShellState *)user_data);
    return G_SOURCE_CONTINUE;
}

static gboolean clock_timer_cb(gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char buf[32];
    strftime(buf, sizeof(buf), st->format_24h ? "%H:%M" : "%I:%M %p", &tm_now);
    gtk_label_set_text(GTK_LABEL(st->clock_label), buf);
    return G_SOURCE_CONTINUE;
}

/* -------------------------------------------------------------------------
 * Notifications + RemoteInput Inline Reply & Actions
 * ------------------------------------------------------------------------- */

typedef struct {
    ShellState *st;
    char *notif_id;
    int action_idx;
    GtkWidget *reply_entry;
} NotifActionCtx;

static void notif_action_ctx_free(gpointer p, GClosure *closure G_GNUC_UNUSED) {
    NotifActionCtx *ctx = (NotifActionCtx *)p;
    if (!ctx) return;
    g_free(ctx->notif_id);
    g_free(ctx);
}

static void on_notif_reply_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    NotifActionCtx *ctx = (NotifActionCtx *)user_data;
    const char *txt = gtk_editable_get_text(GTK_EDITABLE(ctx->reply_entry));
    if (!txt || !txt[0]) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/ui/notifications/items/%s/reply", ctx->notif_id);
    write_android_str(ctx->st, path, txt);
    gtk_editable_set_text(GTK_EDITABLE(ctx->reply_entry), "");
}

static void on_notif_action_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    NotifActionCtx *ctx = (NotifActionCtx *)user_data;
    char path[256];
    char val[16];
    g_snprintf(path, sizeof(path), "/android/ui/notifications/items/%s/action", ctx->notif_id);
    g_snprintf(val, sizeof(val), "%d", ctx->action_idx);
    write_android_str(ctx->st, path, val);
}

static void on_notif_dismiss_clicked(GtkButton *btn G_GNUC_UNUSED, gpointer user_data) {
    NotifActionCtx *ctx = (NotifActionCtx *)user_data;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/ui/notifications/items/%s/dismiss", ctx->notif_id);
    write_android_str(ctx->st, path, "1");
    refresh_notifications(ctx->st);
}

typedef struct {
    ShellState *st;
    char *notif_id;
    GtkWidget *actions_box;
    int idx;
} NotifButtonIter;

static void add_notif_action_btn_cb(const char *label, gpointer user_data) {
    NotifButtonIter *it = (NotifButtonIter *)user_data;
    GtkWidget *b = gtk_button_new_with_label(label);
    NotifActionCtx *ctx = g_new0(NotifActionCtx, 1);
    ctx->st = it->st;
    ctx->notif_id = g_strdup(it->notif_id);
    ctx->action_idx = it->idx++;
    g_signal_connect_data(b, "clicked", G_CALLBACK(on_notif_action_clicked),
                          ctx, notif_action_ctx_free, 0);
    gtk_box_append(GTK_BOX(it->actions_box), b);
}

static void add_notif_action_obj_cb(const char *obj_json, gpointer user_data) {
    NotifButtonIter *it = (NotifButtonIter *)user_data;
    char *title = substrate_json_get_string(obj_json, "title");
    int idx = (int)substrate_json_get_int64(obj_json, "index", it->idx);
    if (!title || !title[0]) {
        g_free(title);
        return;
    }
    GtkWidget *b = gtk_button_new_with_label(title);
    NotifActionCtx *ctx = g_new0(NotifActionCtx, 1);
    ctx->st = it->st;
    ctx->notif_id = g_strdup(it->notif_id);
    ctx->action_idx = idx;
    it->idx++;
    g_signal_connect_data(b, "clicked", G_CALLBACK(on_notif_action_clicked),
                          ctx, notif_action_ctx_free, 0);
    gtk_box_append(GTK_BOX(it->actions_box), b);
    g_free(title);
}

static void add_notif_card_cb(const char *obj_json, gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    char *id = substrate_json_get_string(obj_json, "id");
    if (!id) return;
    char *app = substrate_json_get_string(obj_json, "pkg");
    if (!app) app = substrate_json_get_string(obj_json, "app");
    char *title = substrate_json_get_string(obj_json, "title");
    char *text = substrate_json_get_string(obj_json, "text");
    if (!text) text = substrate_json_get_string(obj_json, "body");
    gboolean has_reply = substrate_json_get_bool(obj_json, "has_remote_input", FALSE) ||
                         substrate_json_get_bool(obj_json, "remote_input", FALSE) ||
                         substrate_json_get_bool(obj_json, "can_reply", FALSE);

    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_add_css_class(card, "card");
    gtk_widget_set_margin_top(card, 6);
    gtk_widget_set_margin_bottom(card, 6);
    gtk_widget_set_margin_start(card, 8);
    gtk_widget_set_margin_end(card, 8);

    GtkWidget *hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    char hdr_txt[256];
    g_snprintf(hdr_txt, sizeof(hdr_txt), "%s — %s",
               app ? app : "Android", title ? title : "Notification");
    GtkWidget *tlbl = gtk_label_new(hdr_txt);
    gtk_widget_add_css_class(tlbl, "heading");
    gtk_label_set_xalign(GTK_LABEL(tlbl), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(tlbl), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(tlbl, TRUE);
    gtk_box_append(GTK_BOX(hdr), tlbl);

    GtkWidget *dism = gtk_button_new_from_icon_name("window-close-symbolic");
    NotifActionCtx *dctx = g_new0(NotifActionCtx, 1);
    dctx->st = st;
    dctx->notif_id = g_strdup(id);
    g_signal_connect_data(dism, "clicked", G_CALLBACK(on_notif_dismiss_clicked),
                          dctx, notif_action_ctx_free, 0);
    gtk_box_append(GTK_BOX(hdr), dism);
    gtk_box_append(GTK_BOX(card), hdr);

    if (text && text[0] != '\0') {
        GtkWidget *blbl = gtk_label_new(text);
        gtk_label_set_wrap(GTK_LABEL(blbl), TRUE);
        gtk_label_set_xalign(GTK_LABEL(blbl), 0.0f);
        gtk_box_append(GTK_BOX(card), blbl);
    }

    char *actions_arr = substrate_json_find_field_raw(obj_json, "actions");
    if (actions_arr && actions_arr[0] == '[') {
        GtkWidget *abox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        NotifButtonIter it = { .st = st, .notif_id = id, .actions_box = abox, .idx = 0 };
        substrate_json_iter_array_objects(actions_arr, add_notif_action_obj_cb, &it);
        if (it.idx == 0) {
            substrate_json_iter_array_strings(actions_arr, add_notif_action_btn_cb, &it);
        }
        if (it.idx > 0) gtk_box_append(GTK_BOX(card), abox);
    }
    g_free(actions_arr);

    if (has_reply) {
        GtkWidget *rbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *rentry = gtk_entry_new();
        gtk_entry_set_placeholder_text(GTK_ENTRY(rentry), "Inline reply (RemoteInput)…");
        gtk_widget_set_hexpand(rentry, TRUE);
        GtkWidget *rbtn = gtk_button_new_with_label("Send");
        gtk_widget_add_css_class(rbtn, "suggested-action");

        NotifActionCtx *rctx = g_new0(NotifActionCtx, 1);
        rctx->st = st;
        rctx->notif_id = g_strdup(id);
        rctx->reply_entry = rentry;
        g_signal_connect_data(rbtn, "clicked", G_CALLBACK(on_notif_reply_clicked),
                              rctx, notif_action_ctx_free, 0);
        gtk_box_append(GTK_BOX(rbox), rentry);
        gtk_box_append(GTK_BOX(rbox), rbtn);
        gtk_box_append(GTK_BOX(card), rbox);
    }

    gtk_list_box_append(GTK_LIST_BOX(st->notif_list), card);

    g_free(id);
    g_free(app);
    g_free(title);
    g_free(text);
}

static void on_notifs_list_read(GObject *source G_GNUC_UNUSED,
                                GAsyncResult *res,
                                gpointer user_data) {
    ShellState *st = (ShellState *)user_data;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;

    gtk_list_box_remove_all(GTK_LIST_BOX(st->notif_list));
    substrate_json_iter_array_objects(json, add_notif_card_cb, st);
    g_free(json);
}

static void refresh_notifications(ShellState *st) {
    substrate_read_async("/android/ui/notifications/list.json", 262144,
                         st->cancellable, on_notifs_list_read, st);
}

/* -------------------------------------------------------------------------
 * Quick Settings Toggles & Sliders
 * ------------------------------------------------------------------------- */

static void on_qs_wifi_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->wifi_on = !st->wifi_on;
    write_android_str(st, "/android/net/wifi/enabled", st->wifi_on ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->wifi_btn), st->wifi_on ? "Wi-Fi: ON" : "Wi-Fi: OFF");
}

static void on_qs_cell_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->cell_on = !st->cell_on;
    write_android_str(st, "/android/net/cellular/enabled", st->cell_on ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->cell_btn), st->cell_on ? "Cellular: ON" : "Cellular: OFF");
}

static void on_qs_hotspot_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->hotspot_on = !st->hotspot_on;
    if (st->hotspot_on) write_android_str(st, "/android/net/hotspot/start", "wifi");
    else write_android_str(st, "/android/net/hotspot/stop", "wifi");
    gtk_button_set_label(GTK_BUTTON(st->hotspot_btn), st->hotspot_on ? "Hotspot: ON" : "Hotspot: OFF");
}

static void on_qs_bt_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->bt_on = !st->bt_on;
    write_android_str(st, "/android/bluetooth/enabled", st->bt_on ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->bt_btn), st->bt_on ? "Bluetooth: ON" : "Bluetooth: OFF");
}

static void on_qs_ext_mode_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->native_curtain = !st->native_curtain;
    const char *mode = st->native_curtain ? "native_curtain" : "mirror";
    write_android_str(st, "/android/ui/display/external_mode", mode);
    gtk_button_set_label(GTK_BUTTON(st->ext_mode_btn),
                         st->native_curtain ? "Monitor: native_curtain" : "Monitor: mirror");
}

static void on_qs_oled_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->oled_curtain = !st->oled_curtain;
    write_android_str(st, "/android/ui/display/oled_curtain", st->oled_curtain ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->oled_btn),
                         st->oled_curtain ? "OLED Curtain: ON" : "OLED Curtain: OFF");
}

static void on_qs_torch_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->torch_on = !st->torch_on;
    write_android_str(st, "/android/hw/feedback/torch", st->torch_on ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->torch_btn), st->torch_on ? "Torch: ON" : "Torch: OFF");
}

static void on_qs_autobright_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->auto_brightness = !st->auto_brightness;
    write_android_str(st, "/android/ui/display/auto_brightness",
                      st->auto_brightness ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->autobright_btn),
                         st->auto_brightness ? "Auto-Bright: ON" : "Auto-Bright: OFF");
}

static void on_qs_mic_mute_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    st->mic_muted = !st->mic_muted;
    write_android_str(st, "/android/ui/audio/mute_mic", st->mic_muted ? "1" : "0");
    gtk_button_set_label(GTK_BUTTON(st->mic_mute_btn),
                         st->mic_muted ? "Mic: MUTED" : "Mic: LIVE");
}

static void on_brightness_changed(GtkRange *range, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    if (st->updating_controls) return;
    int v = (int)gtk_range_get_value(range);
    char s[16];
    g_snprintf(s, sizeof(s), "%d", v);
    write_android_str(st, "/android/ui/display/brightness", s);
    char label[32];
    g_snprintf(label, sizeof(label), "Brightness %d%%", (v * 100) / 255);
    show_osd_pill(st, "display-brightness-symbolic", label, (double)v / 255.0);
}

static void on_volume_changed(GtkRange *range, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    if (st->updating_controls) return;
    int v = (int)gtk_range_get_value(range);
    char s[16];
    g_snprintf(s, sizeof(s), "%d", v);
    write_android_str(st, "/android/ui/audio/volume_media", s);
    char label[32];
    g_snprintf(label, sizeof(label), "Volume %d%%", v);
    show_osd_pill(st, "audio-volume-high-symbolic", label, (double)v / 100.0);
}

static void on_power_action_clicked(GtkButton *btn, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    const char *tok = (const char *)g_object_get_data(G_OBJECT(btn), "power-token");
    if (!tok) return;
    write_android_str(st, "/android/system/power_ctl", tok);
}

static void on_launch_tool_clicked(GtkButton *btn, gpointer ud G_GNUC_UNUSED) {
    const char *exe = (const char *)g_object_get_data(G_OBJECT(btn), "launch-exe");
    if (!exe) return;
    const char *argv[] = { exe, NULL };
    GError *err = NULL;
    GSubprocess *proc = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_NONE, &err);
    if (proc) g_object_unref(proc);
    g_clear_error(&err);
}

static void on_clear_notifs_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    write_android_str(st, "/android/ui/notifications/clear_all", "1");
    gtk_list_box_remove_all(GTK_LIST_BOX(st->notif_list));
}

static void on_answer_call_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    write_android_str(st, "/android/telephony/calls/answer",
                      st->incoming_call_id ? st->incoming_call_id : "current");
    gtk_widget_set_visible(st->incoming_call_box, FALSE);
}

static void on_reject_call_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    write_android_str(st, "/android/telephony/calls/stop",
                      st->incoming_call_id ? st->incoming_call_id : "all");
    gtk_widget_set_visible(st->incoming_call_box, FALSE);
}

/* -------------------------------------------------------------------------
 * Swipe-Down VTE Terminal Drawer
 * ------------------------------------------------------------------------- */

static void on_vte_spawned(VteTerminal *terminal G_GNUC_UNUSED,
                           GPid pid G_GNUC_UNUSED,
                           GError *error,
                           gpointer user_data G_GNUC_UNUSED) {
    g_clear_error(&error);
}

static void ensure_vte_spawned(ShellState *st) {
    if (st->term_spawned) return;
    st->term_spawned = TRUE;
    char *shell_argv[] = { "/bin/bash", "-l", NULL };
    const char *home = g_get_home_dir();
    vte_terminal_spawn_async(VTE_TERMINAL(st->vte_term),
                             VTE_PTY_DEFAULT,
                             home ? home : "/tmp",
                             shell_argv,
                             NULL,
                             G_SPAWN_DEFAULT,
                             NULL, NULL, NULL,
                             -1,
                             st->cancellable,
                             on_vte_spawned,
                             st);
}

static void toggle_term_drawer(ShellState *st) {
    gboolean vis = !gtk_widget_get_visible(st->term_window);
    if (vis) {
        ensure_vte_spawned(st);
        gtk_widget_set_visible(st->term_window, TRUE);
        gtk_window_present(GTK_WINDOW(st->term_window));
        gtk_widget_grab_focus(st->vte_term);
    } else {
        gtk_widget_set_visible(st->term_window, FALSE);
    }
}

static void on_extra_key_clicked(GtkButton *btn, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    const char *seq = (const char *)g_object_get_data(G_OBJECT(btn), "term-seq");
    if (!seq) return;
    if (strcmp(seq, "CTRL") == 0) {
        st->ctrl_armed = !st->ctrl_armed;
        return;
    }
    if (strcmp(seq, "ALT") == 0) {
        st->alt_armed = !st->alt_armed;
        return;
    }
    vte_terminal_feed_child(VTE_TERMINAL(st->vte_term), seq, (gssize)strlen(seq));
    gtk_widget_grab_focus(st->vte_term);
}

/* -------------------------------------------------------------------------
 * Passive JSONL Event Streams (FUSE_POLL)
 * ------------------------------------------------------------------------- */

static void on_clipboard_text_read(GObject *source G_GNUC_UNUSED,
                                   GAsyncResult *res,
                                   gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    if (g_strcmp0(st->last_clipboard_text, txt) != 0) {
        g_free(st->last_clipboard_text);
        st->last_clipboard_text = g_strdup(txt);
        GdkDisplay *disp = gdk_display_get_default();
        if (disp) {
            GdkClipboard *cb = gdk_display_get_clipboard(disp);
            if (cb) gdk_clipboard_set_text(cb, txt);
        }
    }
    g_free(txt);
}

static void on_wayland_clip_text_got(GObject *source, GAsyncResult *res, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    GError *err = NULL;
    char *txt = gdk_clipboard_read_text_finish(GDK_CLIPBOARD(source), res, &err);
    g_clear_error(&err);
    if (!txt) return;
    if (g_strcmp0(st->last_clipboard_text, txt) != 0) {
        g_free(st->last_clipboard_text);
        st->last_clipboard_text = g_strdup(txt);
        write_android_str(st, "/android/ui/clipboard/text", txt);
    }
    g_free(txt);
}

static void on_gdk_clipboard_changed(GdkClipboard *cb, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    gdk_clipboard_read_text_async(cb, st->cancellable, on_wayland_clip_text_got, st);
}

static void on_system_event_line(const char *line, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    char *ev = substrate_event_get_name(line);
    if (!ev) return;

    if (strcmp(ev, "VOLUME_CHANGED") == 0 || strcmp(ev, "VOLUME") == 0) {
        gint64 val = substrate_event_get_int64(line, "value", -1);
        if (val >= 0) {
            st->updating_controls = TRUE;
            gtk_range_set_value(GTK_RANGE(st->volume_scale), (double)val);
            st->updating_controls = FALSE;
            char lbl[32];
            g_snprintf(lbl, sizeof(lbl), "Volume %lld%%", (long long)val);
            show_osd_pill(st, "audio-volume-high-symbolic", lbl, (double)val / 100.0);
        }
    } else if (strcmp(ev, "BRIGHTNESS_CHANGED") == 0 || strcmp(ev, "BRIGHTNESS") == 0) {
        gint64 val = substrate_event_get_int64(line, "value", -1);
        if (val >= 0) {
            st->updating_controls = TRUE;
            gtk_range_set_value(GTK_RANGE(st->brightness_scale), (double)val);
            st->updating_controls = FALSE;
            char lbl[32];
            g_snprintf(lbl, sizeof(lbl), "Brightness %lld%%", (long long)((val * 100) / 255));
            show_osd_pill(st, "display-brightness-symbolic", lbl, (double)val / 255.0);
        }
    } else if (strcmp(ev, "CUTOUT_CHANGED") == 0 || strcmp(ev, "DISPLAY_CHANGED") == 0 ||
               strcmp(ev, "EXTERNAL_DISPLAY") == 0) {
        substrate_read_async("/android/settings/display/cutout_mode", 1024,
                             st->cancellable, on_cutout_read, st);
    } else if (strcmp(ev, "MEM_TRIM") == 0 || strcmp(ev, "SCREEN_ON") == 0 ||
               strcmp(ev, "UID2000_STATE") == 0) {
        refresh_killer_scopes(st);
        substrate_read_async("/android/hw/battery/info.json", 4096,
                             st->cancellable, on_battery_read, st);
    }
    g_free(ev);
}

static void on_net_event_line(const char *line G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    substrate_read_async("/android/net/wifi/state.json", 4096,
                         st->cancellable, on_wifi_state_read, st);
}

static void on_telephony_event_line(const char *line, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    char *ev = substrate_event_get_name(line);
    if (!ev) return;

    if (strcmp(ev, "RINGING") == 0) {
        char *num = substrate_event_get_string(line, "number");
        if (!num) num = substrate_event_get_string(line, "e164");
        if (!num) num = substrate_event_get_string(line, "remote");
        gint64 slot = substrate_event_get_int64(line, "slot", 1);
        g_free(st->incoming_call_id);
        st->incoming_call_id = substrate_event_get_string(line, "call_id");
        char msg[160];
        g_snprintf(msg, sizeof(msg), "Incoming Call (SIM %lld): %s",
                   (long long)slot, num ? num : "Unknown");
        gtk_label_set_text(GTK_LABEL(st->incoming_call_label), msg);
        gtk_widget_set_visible(st->incoming_call_box, TRUE);
        gtk_widget_set_visible(st->shade_window, TRUE);
        g_free(num);
    } else if (strcmp(ev, "ENDED") == 0 || strcmp(ev, "ACTIVE") == 0) {
        gtk_widget_set_visible(st->incoming_call_box, FALSE);
    }
    g_free(ev);
}

static void on_notif_event_line(const char *line G_GNUC_UNUSED, gpointer ud) {
    refresh_notifications((ShellState *)ud);
}

static void on_clip_event_line(const char *line G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    substrate_read_async("/android/ui/clipboard/text", 65536,
                         st->cancellable, on_clipboard_text_read, st);
}

static void on_apk_event_line(const char *line G_GNUC_UNUSED, gpointer ud) {
    refresh_killer_scopes((ShellState *)ud);
}

/* -------------------------------------------------------------------------
 * UI Builders
 * ------------------------------------------------------------------------- */

static void on_ram_pill_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    gboolean vis = !gtk_widget_get_visible(st->killer_window);
    gtk_widget_set_visible(st->killer_window, vis);
    if (vis) refresh_killer_scopes(st);
}

static void on_shade_toggle_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    gboolean vis = !gtk_widget_get_visible(st->shade_window);
    gtk_widget_set_visible(st->shade_window, vis);
    if (vis) refresh_notifications(st);
}

static void on_term_toggle_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    toggle_term_drawer((ShellState *)ud);
}

static void on_bar_swipe(GtkGestureSwipe *gesture G_GNUC_UNUSED,
                         double vx G_GNUC_UNUSED,
                         double vy,
                         gpointer ud) {
    ShellState *st = (ShellState *)ud;
    if (vy > 80.0) {
        toggle_term_drawer(st);
    }
}

static void on_kill_focused_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    substrate_initd_dgram_send(st->initd_dgram_fd, "KILL_FOCUSED");
    refresh_killer_scopes(st);
}

static void on_kill_heaviest_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    substrate_initd_dgram_send(st->initd_dgram_fd, "KILL_HEAVIEST");
    refresh_killer_scopes(st);
}

static void apply_shell_css(void) {
    static const char *css =
        ".shell-bar { background-color: rgba(12,12,16,0.92); color: #f4f4f6;"
        "  border-bottom: 1px solid #24242c; }"
        ".ram-pill { background-color: #24121b; color: #ff7ba6; border: 1px solid #D70A53;"
        "  border-radius: 999px; padding: 2px 10px; font-size: 11px; font-weight: 700; }"
        ".shell-drawer { background-color: rgba(18,18,24,0.96); color: #f4f4f6;"
        "  border-bottom: 1px solid #2d2d38; border-radius: 0 0 18px 18px; }"
        ".osd-pill { background-color: rgba(20,20,26,0.95); color: #ffffff;"
        "  border: 1px solid #353542; border-radius: 999px; padding: 10px 18px; }"
        ".call-banner { background-color: #163020; border: 1px solid #2e8540;"
        "  border-radius: 12px; padding: 10px; }";

    GtkCssProvider *prov = gtk_css_provider_new();
    gtk_css_provider_load_from_string(prov, css);
    GdkDisplay *disp = gdk_display_get_default();
    if (disp) {
        gtk_style_context_add_provider_for_display(
            disp, GTK_STYLE_PROVIDER(prov), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    g_object_unref(prov);
}

static GtkWidget *make_qs_btn(const char *label, GCallback cb, ShellState *st) {
    GtkWidget *b = gtk_button_new_with_label(label);
    gtk_widget_set_hexpand(b, TRUE);
    g_signal_connect(b, "clicked", cb, st);
    return b;
}

static void build_bar_window(ShellState *st) {
    st->bar_window = gtk_application_window_new(GTK_APPLICATION(st->app));
    gtk_window_set_decorated(GTK_WINDOW(st->bar_window), FALSE);
    gtk_widget_add_css_class(st->bar_window, "shell-bar");
    setup_layer_surface(GTK_WINDOW(st->bar_window),
                        GTK_LAYER_SHELL_LAYER_TOP, "substrate-topbar",
                        TRUE, FALSE, TRUE, TRUE, TRUE,
                        GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);

    st->bar_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_top(st->bar_box, 4);
    gtk_widget_set_margin_bottom(st->bar_box, 4);

    GtkGesture *swipe = gtk_gesture_swipe_new();
    g_signal_connect(swipe, "swipe", G_CALLBACK(on_bar_swipe), st);
    gtk_widget_add_controller(st->bar_box, GTK_EVENT_CONTROLLER(swipe));

    st->cutout_spacer_left = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_append(GTK_BOX(st->bar_box), st->cutout_spacer_left);

    st->clock_label = gtk_label_new("00:00");
    gtk_box_append(GTK_BOX(st->bar_box), st->clock_label);

    st->sim_label = gtk_label_new("SIM");
    gtk_box_append(GTK_BOX(st->bar_box), st->sim_label);

    st->cutout_spacer_center = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(st->cutout_spacer_center, TRUE);
    gtk_box_append(GTK_BOX(st->bar_box), st->cutout_spacer_center);

    st->net_label = gtk_label_new("Net");
    gtk_box_append(GTK_BOX(st->bar_box), st->net_label);

    st->batt_label = gtk_label_new("--%");
    gtk_box_append(GTK_BOX(st->bar_box), st->batt_label);

    st->ram_pill_btn = gtk_button_new();
    st->ram_pill_label = gtk_label_new("RAM --/--M");
    gtk_button_set_child(GTK_BUTTON(st->ram_pill_btn), st->ram_pill_label);
    gtk_widget_add_css_class(st->ram_pill_btn, "ram-pill");
    g_signal_connect(st->ram_pill_btn, "clicked", G_CALLBACK(on_ram_pill_clicked), st);
    gtk_box_append(GTK_BOX(st->bar_box), st->ram_pill_btn);

    GtkWidget *term_btn = gtk_button_new_with_label(">_");
    g_signal_connect(term_btn, "clicked", G_CALLBACK(on_term_toggle_clicked), st);
    gtk_box_append(GTK_BOX(st->bar_box), term_btn);

    GtkWidget *qs_btn = gtk_button_new_from_icon_name("open-menu-symbolic");
    g_signal_connect(qs_btn, "clicked", G_CALLBACK(on_shade_toggle_clicked), st);
    gtk_box_append(GTK_BOX(st->bar_box), qs_btn);

    st->cutout_spacer_right = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_append(GTK_BOX(st->bar_box), st->cutout_spacer_right);

    gtk_window_set_child(GTK_WINDOW(st->bar_window), st->bar_box);
    gtk_window_present(GTK_WINDOW(st->bar_window));
}

static void build_killer_window(ShellState *st) {
    st->killer_window = gtk_application_window_new(GTK_APPLICATION(st->app));
    gtk_window_set_decorated(GTK_WINDOW(st->killer_window), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(st->killer_window), 380, 420);
    gtk_widget_add_css_class(st->killer_window, "shell-drawer");
    setup_layer_surface(GTK_WINDOW(st->killer_window),
                        GTK_LAYER_SHELL_LAYER_OVERLAY, "substrate-ram-killer",
                        TRUE, FALSE, FALSE, TRUE, FALSE,
                        GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(vbox, 12);
    gtk_widget_set_margin_bottom(vbox, 12);
    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);

    GtkWidget *hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *title = gtk_label_new("RAM-Pill Task Killer");
    gtk_widget_add_css_class(title, "title-4");
    gtk_widget_set_hexpand(title, TRUE);
    gtk_label_set_xalign(GTK_LABEL(title), 0.0f);
    gtk_box_append(GTK_BOX(hdr), title);

    GtkWidget *kf = gtk_button_new_with_label("Kill Focused");
    g_signal_connect(kf, "clicked", G_CALLBACK(on_kill_focused_clicked), st);
    gtk_box_append(GTK_BOX(hdr), kf);

    GtkWidget *kh = gtk_button_new_with_label("Kill Heaviest");
    g_signal_connect(kh, "clicked", G_CALLBACK(on_kill_heaviest_clicked), st);
    gtk_box_append(GTK_BOX(hdr), kh);
    gtk_box_append(GTK_BOX(vbox), hdr);

    st->killer_summary_label = gtk_label_new("Loading apps.slice scopes…");
    gtk_label_set_xalign(GTK_LABEL(st->killer_summary_label), 0.0f);
    gtk_box_append(GTK_BOX(vbox), st->killer_summary_label);

    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(sc, TRUE);
    st->killer_list = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), st->killer_list);
    gtk_box_append(GTK_BOX(vbox), sc);

    gtk_window_set_child(GTK_WINDOW(st->killer_window), vbox);
    gtk_widget_set_visible(st->killer_window, FALSE);
}

static void build_shade_window(ShellState *st) {
    st->shade_window = gtk_application_window_new(GTK_APPLICATION(st->app));
    gtk_window_set_decorated(GTK_WINDOW(st->shade_window), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(st->shade_window), 420, 620);
    gtk_widget_add_css_class(st->shade_window, "shell-drawer");
    setup_layer_surface(GTK_WINDOW(st->shade_window),
                        GTK_LAYER_SHELL_LAYER_OVERLAY, "substrate-shade",
                        TRUE, FALSE, TRUE, TRUE, FALSE,
                        GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);

    GtkWidget *sc = gtk_scrolled_window_new();
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 14);
    gtk_widget_set_margin_bottom(vbox, 14);
    gtk_widget_set_margin_start(vbox, 14);
    gtk_widget_set_margin_end(vbox, 14);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), vbox);

    /* Incoming call banner */
    st->incoming_call_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_add_css_class(st->incoming_call_box, "call-banner");
    st->incoming_call_label = gtk_label_new("Incoming Call");
    gtk_widget_set_hexpand(st->incoming_call_label, TRUE);
    gtk_box_append(GTK_BOX(st->incoming_call_box), st->incoming_call_label);
    GtkWidget *ans_btn = gtk_button_new_with_label("Answer");
    gtk_widget_add_css_class(ans_btn, "suggested-action");
    g_signal_connect(ans_btn, "clicked", G_CALLBACK(on_answer_call_clicked), st);
    GtkWidget *rej_btn = gtk_button_new_with_label("Decline");
    gtk_widget_add_css_class(rej_btn, "destructive-action");
    g_signal_connect(rej_btn, "clicked", G_CALLBACK(on_reject_call_clicked), st);
    gtk_box_append(GTK_BOX(st->incoming_call_box), ans_btn);
    gtk_box_append(GTK_BOX(st->incoming_call_box), rej_btn);
    gtk_widget_set_visible(st->incoming_call_box, FALSE);
    gtk_box_append(GTK_BOX(vbox), st->incoming_call_box);

    /* Quick Settings Grid */
    GtkWidget *qs_grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(qs_grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(qs_grid), 8);
    gtk_grid_set_column_homogeneous(GTK_GRID(qs_grid), TRUE);

    st->wifi_btn = make_qs_btn("Wi-Fi: ON", G_CALLBACK(on_qs_wifi_clicked), st);
    st->cell_btn = make_qs_btn("Cellular: ON", G_CALLBACK(on_qs_cell_clicked), st);
    st->hotspot_btn = make_qs_btn("Hotspot: OFF", G_CALLBACK(on_qs_hotspot_clicked), st);
    st->bt_btn = make_qs_btn("Bluetooth: OFF", G_CALLBACK(on_qs_bt_clicked), st);
    st->ext_mode_btn = make_qs_btn("Monitor: native_curtain", G_CALLBACK(on_qs_ext_mode_clicked), st);
    st->oled_btn = make_qs_btn("OLED Curtain: OFF", G_CALLBACK(on_qs_oled_clicked), st);
    st->torch_btn = make_qs_btn("Torch: OFF", G_CALLBACK(on_qs_torch_clicked), st);
    st->autobright_btn = make_qs_btn("Auto-Bright: ON", G_CALLBACK(on_qs_autobright_clicked), st);
    st->mic_mute_btn = make_qs_btn("Mic: LIVE", G_CALLBACK(on_qs_mic_mute_clicked), st);

    gtk_grid_attach(GTK_GRID(qs_grid), st->wifi_btn, 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->cell_btn, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->hotspot_btn, 2, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->bt_btn, 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->ext_mode_btn, 1, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->oled_btn, 2, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->torch_btn, 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->autobright_btn, 1, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(qs_grid), st->mic_mute_btn, 2, 2, 1, 1);
    gtk_box_append(GTK_BOX(vbox), qs_grid);

    /* Brightness & Volume Sliders */
    GtkWidget *br_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(br_box), gtk_label_new("Brightness"));
    st->brightness_scale = gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, 0, 255, 5);
    gtk_range_set_value(GTK_RANGE(st->brightness_scale), 160);
    gtk_widget_set_hexpand(st->brightness_scale, TRUE);
    g_signal_connect(st->brightness_scale, "value-changed", G_CALLBACK(on_brightness_changed), st);
    gtk_box_append(GTK_BOX(br_box), st->brightness_scale);
    gtk_box_append(GTK_BOX(vbox), br_box);

    GtkWidget *vol_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(vol_box), gtk_label_new("Volume    "));
    st->volume_scale = gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, 0, 100, 2);
    gtk_range_set_value(GTK_RANGE(st->volume_scale), 65);
    gtk_widget_set_hexpand(st->volume_scale, TRUE);
    g_signal_connect(st->volume_scale, "value-changed", G_CALLBACK(on_volume_changed), st);
    gtk_box_append(GTK_BOX(vol_box), st->volume_scale);
    gtk_box_append(GTK_BOX(vbox), vol_box);

    /* Power & App Shortcuts */
    GtkWidget *pwr_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const struct { const char *lbl; const char *tok; } pwr[] = {
        { "Lock", "lock" },
        { "Punch RAM", "balloon_punch_now" },
        { "Reboot", "reboot_debian" },
        { "Recovery", "recovery" },
        { "Poweroff", "poweroff" }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(pwr); i++) {
        GtkWidget *b = gtk_button_new_with_label(pwr[i].lbl);
        g_object_set_data(G_OBJECT(b), "power-token", (gpointer)pwr[i].tok);
        g_signal_connect(b, "clicked", G_CALLBACK(on_power_action_clicked), st);
        gtk_box_append(GTK_BOX(pwr_box), b);
    }
    gtk_box_append(GTK_BOX(vbox), pwr_box);

    GtkWidget *apps_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const struct { const char *lbl; const char *exe; } apps[] = {
        { "Calls", "/usr/bin/workstation-calls" },
        { "Settings", "/usr/bin/workstation-settings" },
        { "Store", "/usr/bin/workstation-store" },
        { "Terminal", "/usr/bin/ptyxis" },
        { "Files", "/usr/bin/nautilus" }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(apps); i++) {
        GtkWidget *b = gtk_button_new_with_label(apps[i].lbl);
        g_object_set_data(G_OBJECT(b), "launch-exe", (gpointer)apps[i].exe);
        g_signal_connect(b, "clicked", G_CALLBACK(on_launch_tool_clicked), st);
        gtk_box_append(GTK_BOX(apps_box), b);
    }
    gtk_box_append(GTK_BOX(vbox), apps_box);

    /* Interactive Notifications */
    GtkWidget *nhdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *ntitle = gtk_label_new("Notifications");
    gtk_widget_add_css_class(ntitle, "title-4");
    gtk_widget_set_hexpand(ntitle, TRUE);
    gtk_label_set_xalign(GTK_LABEL(ntitle), 0.0f);
    gtk_box_append(GTK_BOX(nhdr), ntitle);
    GtkWidget *clr = gtk_button_new_with_label("Clear All");
    g_signal_connect(clr, "clicked", G_CALLBACK(on_clear_notifs_clicked), st);
    gtk_box_append(GTK_BOX(nhdr), clr);
    gtk_box_append(GTK_BOX(vbox), nhdr);

    st->notif_list = gtk_list_box_new();
    gtk_box_append(GTK_BOX(vbox), st->notif_list);

    gtk_window_set_child(GTK_WINDOW(st->shade_window), sc);
    gtk_widget_set_visible(st->shade_window, FALSE);
}

static void build_osd_window(ShellState *st) {
    st->osd_window = gtk_application_window_new(GTK_APPLICATION(st->app));
    gtk_window_set_decorated(GTK_WINDOW(st->osd_window), FALSE);
    gtk_widget_add_css_class(st->osd_window, "osd-pill");
    setup_layer_surface(GTK_WINDOW(st->osd_window),
                        GTK_LAYER_SHELL_LAYER_OVERLAY, "substrate-osd",
                        TRUE, FALSE, FALSE, FALSE, FALSE,
                        GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
    if (gtk_layer_is_supported()) {
        gtk_layer_set_margin(GTK_WINDOW(st->osd_window), GTK_LAYER_SHELL_EDGE_TOP, 52);
    }

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    st->osd_icon = gtk_image_new_from_icon_name("audio-volume-high-symbolic");
    st->osd_label = gtk_label_new("Volume");
    st->osd_bar = gtk_progress_bar_new();
    gtk_widget_set_size_request(st->osd_bar, 140, -1);
    gtk_widget_set_valign(st->osd_bar, GTK_ALIGN_CENTER);

    gtk_box_append(GTK_BOX(box), st->osd_icon);
    gtk_box_append(GTK_BOX(box), st->osd_label);
    gtk_box_append(GTK_BOX(box), st->osd_bar);

    gtk_window_set_child(GTK_WINDOW(st->osd_window), box);
    gtk_widget_set_visible(st->osd_window, FALSE);
}

static void build_term_window(ShellState *st) {
    st->term_window = gtk_application_window_new(GTK_APPLICATION(st->app));
    gtk_window_set_decorated(GTK_WINDOW(st->term_window), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(st->term_window), 420, 340);
    gtk_widget_add_css_class(st->term_window, "shell-drawer");
    setup_layer_surface(GTK_WINDOW(st->term_window),
                        GTK_LAYER_SHELL_LAYER_OVERLAY, "substrate-terminal-drawer",
                        TRUE, FALSE, TRUE, TRUE, FALSE,
                        GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *keys_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    const struct { const char *lbl; const char *seq; } xkeys[] = {
        { "Esc", "\x1b" },
        { "Tab", "\t" },
        { "Ctrl-C", "\x03" },
        { "Ctrl-D", "\x04" },
        { "Up", "\x1b[A" },
        { "Down", "\x1b[B" },
        { "Hide", NULL }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(xkeys); i++) {
        GtkWidget *b = gtk_button_new_with_label(xkeys[i].lbl);
        if (xkeys[i].seq) {
            g_object_set_data(G_OBJECT(b), "term-seq", (gpointer)xkeys[i].seq);
            g_signal_connect(b, "clicked", G_CALLBACK(on_extra_key_clicked), st);
        } else {
            g_signal_connect(b, "clicked", G_CALLBACK(on_term_toggle_clicked), st);
        }
        gtk_box_append(GTK_BOX(keys_bar), b);
    }
    gtk_box_append(GTK_BOX(vbox), keys_bar);

    st->vte_term = vte_terminal_new();
    vte_terminal_set_scrollback_lines(VTE_TERMINAL(st->vte_term), 4000);
    gtk_widget_set_vexpand(st->vte_term, TRUE);
    gtk_widget_set_hexpand(st->vte_term, TRUE);
    gtk_box_append(GTK_BOX(vbox), st->vte_term);

    gtk_window_set_child(GTK_WINDOW(st->term_window), vbox);
    gtk_widget_set_visible(st->term_window, FALSE);
}

static void on_activate(GtkApplication *app G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    if (st->bar_window) {
        gtk_window_present(GTK_WINDOW(st->bar_window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);
    apply_shell_css();

    build_bar_window(st);
    build_killer_window(st);
    build_shade_window(st);
    build_osd_window(st);
    build_term_window(st);

    clock_timer_cb(st);
    st->clock_timer_id = g_timeout_add_seconds(1, clock_timer_cb, st);
    refresh_killer_scopes(st);
    st->ram_timer_id = g_timeout_add_seconds(2, ram_timer_cb, st);

    /* Initial async FUSE3 reads */
    substrate_read_async("/android/settings/display/cutout_mode", 1024,
                         st->cancellable, on_cutout_read, st);
    substrate_read_async("/android/settings/datetime/format_24h", 16,
                         st->cancellable, on_format24_read, st);
    substrate_read_async("/android/hw/battery/info.json", 4096,
                         st->cancellable, on_battery_read, st);
    substrate_read_async("/android/net/wifi/state.json", 4096,
                         st->cancellable, on_wifi_state_read, st);
    substrate_read_async("/android/telephony/info.json", 4096,
                         st->cancellable, on_telephony_info_read, st);
    substrate_read_async("/android/net/wifi/enabled", 16,
                         st->cancellable, on_qs_wifi_en_read, st);
    substrate_read_async("/android/net/cellular/enabled", 16,
                         st->cancellable, on_qs_cell_en_read, st);
    substrate_read_async("/android/bluetooth/enabled", 16,
                         st->cancellable, on_qs_bt_en_read, st);
    substrate_read_async("/android/ui/display/auto_brightness", 16,
                         st->cancellable, on_qs_autobright_read, st);
    substrate_read_async("/android/ui/audio/mute_mic", 16,
                         st->cancellable, on_qs_mic_mute_read, st);
    substrate_read_async("/android/ui/display/brightness", 32,
                         st->cancellable, on_qs_brightness_read, st);
    substrate_read_async("/android/ui/audio/volume_media", 32,
                         st->cancellable, on_qs_volume_read, st);
    refresh_notifications(st);

    /* Passive FUSE_POLL JSONL streams */
    st->sys_events_w = substrate_watch_jsonl_stream(
        "/android/system/events", on_system_event_line, st, NULL);
    st->net_events_w = substrate_watch_jsonl_stream(
        "/android/net/events", on_net_event_line, st, NULL);
    st->tel_events_w = substrate_watch_jsonl_stream(
        "/android/telephony/events", on_telephony_event_line, st, NULL);
    st->notif_events_w = substrate_watch_jsonl_stream(
        "/android/ui/notifications/events", on_notif_event_line, st, NULL);
    st->clip_events_w = substrate_watch_jsonl_stream(
        "/android/ui/clipboard/events", on_clip_event_line, st, NULL);
    st->apk_events_w = substrate_watch_jsonl_stream(
        "/android/apk/events", on_apk_event_line, st, NULL);

    GdkDisplay *disp = gdk_display_get_default();
    if (disp) {
        GdkClipboard *cb = gdk_display_get_clipboard(disp);
        if (cb) g_signal_connect(cb, "changed", G_CALLBACK(on_gdk_clipboard_changed), st);
    }
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer ud) {
    ShellState *st = (ShellState *)ud;
    if (st->sys_events_w) substrate_jsonl_watcher_stop(st->sys_events_w);
    if (st->net_events_w) substrate_jsonl_watcher_stop(st->net_events_w);
    if (st->tel_events_w) substrate_jsonl_watcher_stop(st->tel_events_w);
    if (st->notif_events_w) substrate_jsonl_watcher_stop(st->notif_events_w);
    if (st->clip_events_w) substrate_jsonl_watcher_stop(st->clip_events_w);
    if (st->apk_events_w) substrate_jsonl_watcher_stop(st->apk_events_w);

    if (st->clock_timer_id) g_source_remove(st->clock_timer_id);
    if (st->ram_timer_id) g_source_remove(st->ram_timer_id);
    if (st->osd_hide_timer) g_source_remove(st->osd_hide_timer);

    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    if (st->initd_dgram_fd >= 0) close(st->initd_dgram_fd);
    g_free(st->incoming_call_id);
    g_free(st->last_clipboard_text);
}

int main(int argc, char **argv) {
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    ShellState st;
    memset(&st, 0, sizeof(st));
    st.format_24h = TRUE;
    st.wifi_on = TRUE;
    st.cell_on = TRUE;
    st.native_curtain = TRUE;
    st.auto_brightness = TRUE;
    st.initd_dgram_fd = substrate_initd_dgram_open();
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.shell", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(st.app, "activate", G_CALLBACK(on_activate), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
