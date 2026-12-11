/*
 * guest/desktop/workstation_settings.c
 *
 * GTK4 + Libadwaita AdwNavigationSplitView Unified Control Center.
 *
 * Categories:
 *   1. Network & DNS (Wi-Fi, Static IP, Ethernet, Hotspot, Captive Portal,
 *      parallel_dot vs unified_lan_vpn, passt port forwards)
 *   2. Bluetooth & USB OTG (pairing prompt, devices, USB claim/release)
 *   3. Locale, Time & Input (localedef, XKB, hostname, timezone, NTP, 24h)
 *   4. Security, Root CAs & Proxy (HTTP/PAC proxy, ca_certs, SUBPQC02)
 *   5. Display & Storage (brightness, refresh, scale, external_mode, sysdelta)
 *   6. Cellular & APNs (Dual-SIM defaults, roaming, override APNs)
 *   7. Governor, UID 2000 & Restore (APK governor, 6-digit Wireless Debugging
 *      pairing wizard, 1-Click Restore Stock Android)
 *
 * Strict Non-Blocking Contract:
 *   All /android/... I/O uses substrate_async_io.h exclusively.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <errno.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "substrate_async_io.h"

typedef struct {
    AdwApplication *app;
    GtkWidget *window;
    AdwToastOverlay *toast_overlay;
    AdwNavigationSplitView *split_view;
    GtkListBox *sidebar_list;
    GtkStack *content_stack;

    /* Network & DNS */
    GtkWidget *net_summary_lbl;
    GtkWidget *portal_group;
    GtkWidget *portal_info_lbl;
    GtkWidget *wifi_sw;
    GtkWidget *wifi_ssid_entry;
    GtkWidget *wifi_psk_entry;
    GtkWidget *wifi_nets_list;
    GtkWidget *static_ssid_entry;
    GtkWidget *static_ip_entry;
    GtkWidget *static_prefix_entry;
    GtkWidget *static_gw_entry;
    GtkWidget *static_dns_entry;
    GtkDropDown *static_mac_dd;
    GtkDropDown *eth_mode_dd;
    GtkWidget *eth_ip_entry;
    GtkWidget *eth_gw_entry;
    GtkWidget *hs_state_lbl;
    GtkWidget *hs_ssid_entry;
    GtkWidget *hs_psk_entry;
    GtkDropDown *hs_band_dd;
    GtkWidget *hs_max_entry;
    GtkDropDown *dns_mode_dd;
    GtkWidget *dns_upstreams_entry;
    GtkWidget *dns_hosts_entry;
    GtkWidget *fwd_list_lbl;
    GtkDropDown *fwd_proto_dd;
    GtkWidget *fwd_if_entry;
    GtkWidget *fwd_host_port_entry;
    GtkWidget *fwd_guest_port_entry;
    GtkWidget *fwd_mdns_entry;
    GString *forwards_json_buf;

    /* Bluetooth & USB */
    GtkWidget *bt_enable_sw;
    GtkWidget *bt_disc_sw;
    GtkWidget *bt_pairing_lbl;
    GtkWidget *bt_pin_entry;
    GtkWidget *bt_devices_lbl;
    GtkWidget *usb_list_box;

    /* Locale, Time & Input */
    GtkWidget *loc_lang_entry;
    GtkWidget *loc_time_entry;
    GtkWidget *loc_xkb_layout_entry;
    GtkWidget *loc_xkb_var_entry;
    GtkWidget *hostname_entry;
    GtkWidget *tz_entry;
    GtkWidget *auto_time_sw;
    GtkWidget *ntp_entry;
    GtkWidget *fmt24_sw;

    /* Security, Root CAs & Proxy */
    GtkDropDown *proxy_mode_dd;
    GtkWidget *proxy_host_entry;
    GtkWidget *proxy_port_entry;
    GtkWidget *proxy_pac_entry;
    GtkWidget *proxy_bypass_entry;
    GtkWidget *ca_list_lbl;
    GtkWidget *attest_lbl;

    /* Display & sysdelta */
    GtkWidget *disp_info_lbl;
    GtkWidget *disp_bright_entry;
    GtkWidget *disp_auto_sw;
    GtkDropDown *disp_hz_dd;
    GtkWidget *disp_dpi_entry;
    GtkDropDown *disp_ext_dd;
    GtkWidget *disp_oled_sw;
    GtkWidget *disp_cutout_entry;
    GtkWidget *disp_scale_entry;
    GtkDropDown *sync_mode_dd;
    GtkWidget *sync_zram_entry;
    GtkWidget *sync_psi_entry;

    /* Cellular & APNs */
    GtkDropDown *cell_voice_dd;
    GtkDropDown *cell_data_dd;
    GtkDropDown *cell_sms_dd;
    GtkWidget *cell_en_sw;
    GtkWidget *cell_roam_sw;
    GtkWidget *cell_usage_lbl;
    GtkTextView *apns_tv;

    /* Governor, UID 2000 & Restore */
    GtkWidget *gov_en_sw;
    GtkWidget *gov_procs_lbl;
    GtkWidget *gov_pkg_entry;
    GtkDropDown *gov_tier_dd;
    GtkWidget *uid2k_state_lbl;
    GtkWidget *uid2k_code_entry;
    GtkWidget *uid2k_port_entry;
    GtkWidget *oem_journal_lbl;

    gboolean syncing_ui;
    GCancellable *cancellable;
    SubstrateJsonlWatcher *sys_events_w;
    SubstrateJsonlWatcher *net_events_w;
    SubstrateJsonlWatcher *bt_events_w;
    SubstrateJsonlWatcher *usb_events_w;
} SettingsState;

static void toast_msg(SettingsState *st, const char *msg) {
    if (!st->toast_overlay || !msg) return;
    AdwToast *t = adw_toast_new(msg);
    adw_toast_set_timeout(t, 3);
    adw_toast_overlay_add_toast(st->toast_overlay, t);
}

static void on_write_done(GObject *source G_GNUC_UNUSED,
                          GAsyncResult *res,
                          gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    if (!substrate_write_finish(res, &err)) {
        toast_msg(st, err ? err->message : "Write failed");
        g_clear_error(&err);
    } else {
        toast_msg(st, "Saved");
    }
}

static void write_node(SettingsState *st, const char *path, const char *val) {
    substrate_write_async(path, val, -1, st->cancellable, on_write_done, st);
}

/* -------------------------------------------------------------------------
 * Async Loaders for Initial State & Event Refreshes
 * ------------------------------------------------------------------------- */

static void on_net_info_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->net_summary_lbl), json);
    g_free(json);
}

static void on_portal_active_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    gboolean act = (strcmp(txt, "1") == 0);
    g_free(txt);
    gtk_widget_set_visible(st->portal_group, act);
    if (act) {
        gtk_label_set_text(GTK_LABEL(st->portal_info_lbl),
                           "Captive Portal active — proxy at /android/net/captive_portal/proxy.sock");
    }
}

static void add_wifi_net_row(const char *obj_json, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    char *ssid = substrate_json_get_string(obj_json, "ssid");
    if (!ssid || !ssid[0]) { g_free(ssid); return; }
    gint64 rssi = substrate_json_get_int64(obj_json, "level", -999);
    if (rssi == -999) rssi = substrate_json_get_int64(obj_json, "rssi", -60);
    char sub[96];
    g_snprintf(sub, sizeof(sub), "Signal: %lld dBm", (long long)rssi);
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), ssid);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);
    gtk_list_box_append(GTK_LIST_BOX(st->wifi_nets_list), row);
    g_free(ssid);
}

static void on_wifi_nets_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_list_box_remove_all(GTK_LIST_BOX(st->wifi_nets_list));
    substrate_json_iter_array_objects(json, add_wifi_net_row, st);
    g_free(json);
}

static void on_hs_state_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    char lbl[96];
    g_snprintf(lbl, sizeof(lbl), "Hotspot state: %s", txt);
    gtk_label_set_text(GTK_LABEL(st->hs_state_lbl), lbl);
    g_free(txt);
}

static void on_dns_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    char *mode = substrate_json_get_string(json, "mode");
    st->syncing_ui = TRUE;
    if (mode && strcmp(mode, "unified_lan_vpn") == 0) {
        gtk_drop_down_set_selected(st->dns_mode_dd, 1);
    } else {
        gtk_drop_down_set_selected(st->dns_mode_dd, 0);
    }
    st->syncing_ui = FALSE;
    g_free(mode);
    g_free(json);
}

static void on_forwards_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    g_string_assign(st->forwards_json_buf, json);
    gtk_label_set_text(GTK_LABEL(st->fwd_list_lbl), json);
    g_free(json);
}

static void on_locale_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    char *lang = substrate_json_get_string(json, "lang");
    char *xkb = substrate_json_get_string(json, "xkb_layout");
    char *var = substrate_json_get_string(json, "xkb_variant");
    char *lc_raw = substrate_json_find_field_raw(json, "lc");
    char *lctime = lc_raw ? substrate_json_get_string(lc_raw, "time") : NULL;
    if (lang) gtk_editable_set_text(GTK_EDITABLE(st->loc_lang_entry), lang);
    if (lctime) gtk_editable_set_text(GTK_EDITABLE(st->loc_time_entry), lctime);
    if (xkb) gtk_editable_set_text(GTK_EDITABLE(st->loc_xkb_layout_entry), xkb);
    if (var) gtk_editable_set_text(GTK_EDITABLE(st->loc_xkb_var_entry), var);
    g_free(lang);
    g_free(xkb);
    g_free(var);
    g_free(lc_raw);
    g_free(lctime);
    g_free(json);
}

static void on_hostname_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    gtk_editable_set_text(GTK_EDITABLE(st->hostname_entry), txt);
    g_free(txt);
}

static void on_tz_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    gtk_editable_set_text(GTK_EDITABLE(st->tz_entry), txt);
    g_free(txt);
}

static void on_ntp_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    gtk_editable_set_text(GTK_EDITABLE(st->ntp_entry), txt);
    g_free(txt);
}

static void ca_list_dir_thread(GTask *task,
                               gpointer source_object G_GNUC_UNUSED,
                               gpointer task_data G_GNUC_UNUSED,
                               GCancellable *cancellable G_GNUC_UNUSED) {
    GDir *d = g_dir_open("/android/settings/security/ca_certs", 0, NULL);
    GString *arr = g_string_new("[");
    gboolean first = TRUE;
    if (d) {
        const char *name;
        while ((name = g_dir_read_name(d)) != NULL) {
            char *esc = substrate_json_escape(name);
            g_string_append_printf(arr, "%s\"%s\"", first ? "" : ",", esc);
            g_free(esc);
            first = FALSE;
        }
        g_dir_close(d);
    }
    g_string_append_c(arr, ']');
    g_task_return_pointer(task, g_string_free(arr, FALSE), g_free);
}

static void on_ca_dir_listed(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = (char *)g_task_propagate_pointer(G_TASK(res), &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->ca_list_lbl), json);
    g_free(json);
}

static void refresh_ca_certs_async(SettingsState *st) {
    GTask *t = g_task_new(NULL, st->cancellable, on_ca_dir_listed, st);
    g_task_run_in_thread(t, ca_list_dir_thread);
    g_object_unref(t);
}

static void on_attest_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->attest_lbl), json);
    g_free(json);
}

static void on_disp_info_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->disp_info_lbl), json);
    g_free(json);
}

static void on_uid2k_state_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;
    g_strstrip(txt);
    char buf[96];
    g_snprintf(buf, sizeof(buf), "UID 2000 State: %s", txt);
    gtk_label_set_text(GTK_LABEL(st->uid2k_state_lbl), buf);
    g_free(txt);
}

static void on_oem_journal_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->oem_journal_lbl), json);
    g_free(json);
}

static void on_gov_procs_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->gov_procs_lbl), json);
    g_free(json);
}

static void on_bt_pending_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_label_set_text(GTK_LABEL(st->bt_pairing_lbl), json);
    g_free(json);
}

static void on_usb_claim_clicked(GtkButton *b, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *dev = (const char *)g_object_get_data(G_OBJECT(b), "usb-dev");
    if (!dev) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/hw/usb/devices/%s/claim", dev);
    write_node(st, path, "1");
}

static void on_usb_release_clicked(GtkButton *b, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *dev = (const char *)g_object_get_data(G_OBJECT(b), "usb-dev");
    if (!dev) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/hw/usb/devices/%s/release", dev);
    write_node(st, path, "1");
}

static void add_usb_row(const char *obj_json, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    char *bus_dev = substrate_json_get_string(obj_json, "bus_dev");
    if (!bus_dev) bus_dev = substrate_json_get_string(obj_json, "id");
    char *name = substrate_json_get_string(obj_json, "product");
    if (!name) name = substrate_json_get_string(obj_json, "name");
    if (!bus_dev) { g_free(name); return; }

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_top(row, 4);
    gtk_widget_set_margin_bottom(row, 4);
    char lbl[192];
    g_snprintf(lbl, sizeof(lbl), "%s (%s)", name ? name : "USB Device", bus_dev);
    GtkWidget *l = gtk_label_new(lbl);
    gtk_widget_set_hexpand(l, TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_box_append(GTK_BOX(row), l);

    GtkWidget *cb = gtk_button_new_with_label("Claim");
    g_object_set_data_full(G_OBJECT(cb), "usb-dev", g_strdup(bus_dev), g_free);
    g_signal_connect(cb, "clicked", G_CALLBACK(on_usb_claim_clicked), st);
    gtk_box_append(GTK_BOX(row), cb);

    GtkWidget *rb = gtk_button_new_with_label("Release");
    g_object_set_data_full(G_OBJECT(rb), "usb-dev", g_strdup(bus_dev), g_free);
    g_signal_connect(rb, "clicked", G_CALLBACK(on_usb_release_clicked), st);
    gtk_box_append(GTK_BOX(row), rb);

    gtk_list_box_append(GTK_LIST_BOX(st->usb_list_box), row);
    g_free(bus_dev);
    g_free(name);
}

static void on_usb_list_read(GObject *s G_GNUC_UNUSED, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;
    gtk_list_box_remove_all(GTK_LIST_BOX(st->usb_list_box));
    substrate_json_iter_array_objects(json, add_usb_row, st);
    g_free(json);
}

/* -------------------------------------------------------------------------
 * Action Callbacks
 * ------------------------------------------------------------------------- */

static void on_wifi_sw_changed(GObject *obj, GParamSpec *p G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    if (st->syncing_ui) return;
    gboolean act = adw_switch_row_get_active(ADW_SWITCH_ROW(obj));
    write_node(st, "/android/net/wifi/enabled", act ? "1" : "0");
}

static void on_wifi_scan_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/net/wifi/scan", "1");
    substrate_read_async("/android/net/wifi/networks.json", 65536,
                         st->cancellable, on_wifi_nets_read, st);
}

static void on_wifi_connect_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *ssid = gtk_editable_get_text(GTK_EDITABLE(st->wifi_ssid_entry));
    const char *psk = gtk_editable_get_text(GTK_EDITABLE(st->wifi_psk_entry));
    if (!ssid || !ssid[0]) return;
    char *es = substrate_json_escape(ssid);
    char *ep = substrate_json_escape(psk ? psk : "");
    char *json = g_strdup_printf("{\"ssid\":\"%s\",\"psk\":\"%s\"}", es, ep);
    write_node(st, "/android/net/wifi/connect", json);
    g_free(json);
    g_free(es);
    g_free(ep);
}

static void on_wifi_disconnect_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/net/wifi/disconnect", "1");
}

static void on_static_ip_apply_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *ssid = gtk_editable_get_text(GTK_EDITABLE(st->static_ssid_entry));
    const char *ip = gtk_editable_get_text(GTK_EDITABLE(st->static_ip_entry));
    int prefix = atoi(gtk_editable_get_text(GTK_EDITABLE(st->static_prefix_entry)));
    const char *gw = gtk_editable_get_text(GTK_EDITABLE(st->static_gw_entry));
    const char *dns = gtk_editable_get_text(GTK_EDITABLE(st->static_dns_entry));
    guint mac_sel = gtk_drop_down_get_selected(st->static_mac_dd);
    const char *mac = (mac_sel == 1) ? "per_connection_random" : "persistent_per_ssid";
    char *es = substrate_json_escape(ssid ? ssid : "");
    char *ei = substrate_json_escape(ip ? ip : "");
    char *eg = substrate_json_escape(gw ? gw : "");
    char *ed = substrate_json_escape(dns ? dns : "");
    char *json = g_strdup_printf(
        "{\"ssid\":\"%s\",\"mode\":\"static\",\"ipv4_addr\":\"%s\","
        "\"prefix_len\":%d,\"gateway\":\"%s\",\"dns\":[\"%s\"],\"mac_policy\":\"%s\"}",
        es, ei, prefix > 0 ? prefix : 24, eg, ed, mac);
    write_node(st, "/android/net/wifi/static_ip.json", json);
    g_free(json);
    g_free(es); g_free(ei); g_free(eg); g_free(ed);
}

static void on_eth_apply_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    guint mode = gtk_drop_down_get_selected(st->eth_mode_dd);
    const char *ip = gtk_editable_get_text(GTK_EDITABLE(st->eth_ip_entry));
    const char *gw = gtk_editable_get_text(GTK_EDITABLE(st->eth_gw_entry));
    char *ei = substrate_json_escape(ip ? ip : "");
    char *eg = substrate_json_escape(gw ? gw : "");
    char *json = g_strdup_printf(
        "{\"mode\":\"%s\",\"ipv4_addr\":\"%s\",\"prefix_len\":24,\"gateway\":\"%s\"}",
        (mode == 1) ? "static" : "dhcp", ei, eg);
    write_node(st, "/android/net/ethernet/ip.json", json);
    g_free(json); g_free(ei); g_free(eg);
}

static void on_hs_save_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *ssid = gtk_editable_get_text(GTK_EDITABLE(st->hs_ssid_entry));
    const char *psk = gtk_editable_get_text(GTK_EDITABLE(st->hs_psk_entry));
    const char *band = (gtk_drop_down_get_selected(st->hs_band_dd) == 1) ? "5G" : "2.4G";
    int maxc = atoi(gtk_editable_get_text(GTK_EDITABLE(st->hs_max_entry)));
    char *es = substrate_json_escape(ssid ? ssid : "DebianHotspot");
    char *ep = substrate_json_escape(psk ? psk : "substrate123");
    char *json = g_strdup_printf(
        "{\"ssid\":\"%s\",\"passphrase\":\"%s\",\"band\":\"%s\",\"max_clients\":%d}",
        es, ep, band, maxc > 0 ? maxc : 8);
    write_node(st, "/android/net/hotspot/config.json", json);
    g_free(json); g_free(es); g_free(ep);
}

static void on_hs_start_wifi(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/net/hotspot/start", "wifi");
}
static void on_hs_stop_all(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/net/hotspot/stop", "all");
}

static void on_dns_apply_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *mode = (gtk_drop_down_get_selected(st->dns_mode_dd) == 1)
                       ? "unified_lan_vpn" : "parallel_dot";
    const char *up = gtk_editable_get_text(GTK_EDITABLE(st->dns_upstreams_entry));
    const char *hosts = gtk_editable_get_text(GTK_EDITABLE(st->dns_hosts_entry));
    char *eu = substrate_json_escape(up && up[0] ? up : "1.1.1.1#cloudflare-dns.com");
    const char *hjson = (hosts && hosts[0] == '{') ? hosts : "{\"workstation.lan\":\"127.0.0.1\"}";
    char *json = g_strdup_printf(
        "{\"mode\":\"%s\",\"upstreams\":[\"%s\"],\"hosts\":%s}", mode, eu, hjson);
    write_node(st, "/android/net/dns.json", json);
    g_free(json); g_free(eu);
}

static void on_fwd_add_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *proto = (gtk_drop_down_get_selected(st->fwd_proto_dd) == 1) ? "udp" : "tcp";
    const char *hif = gtk_editable_get_text(GTK_EDITABLE(st->fwd_if_entry));
    int hp = atoi(gtk_editable_get_text(GTK_EDITABLE(st->fwd_host_port_entry)));
    int gp = atoi(gtk_editable_get_text(GTK_EDITABLE(st->fwd_guest_port_entry)));
    const char *mdns = gtk_editable_get_text(GTK_EDITABLE(st->fwd_mdns_entry));
    if (hp < 1024 || gp <= 0) {
        toast_msg(st, "Host port must be >= 1024 and guest port > 0");
        return;
    }
    char *ei = substrate_json_escape(hif && hif[0] ? hif : "wlan0");
    char *em = substrate_json_escape(mdns ? mdns : "_http._tcp");
    char *entry = g_strdup_printf(
        "{\"proto\":\"%s\",\"host_if\":\"%s\",\"host_port\":%d,\"guest_port\":%d,\"mdns_service\":\"%s\"}",
        proto, ei, hp, gp, em);

    GString *arr = g_string_new("[");
    const char *cur = st->forwards_json_buf->str;
    const char *end = strrchr(cur, ']');
    if (cur[0] == '[' && end && end > cur + 1) {
        g_string_append_len(arr, cur + 1, (gssize)(end - (cur + 1)));
        g_string_append_c(arr, ',');
    }
    g_string_append(arr, entry);
    g_string_append_c(arr, ']');
    g_string_assign(st->forwards_json_buf, arr->str);
    gtk_label_set_text(GTK_LABEL(st->fwd_list_lbl), arr->str);
    write_node(st, "/android/net/ports/forward.json", arr->str);
    g_string_free(arr, TRUE);
    g_free(entry); g_free(ei); g_free(em);
}

static void on_bt_en_changed(GObject *obj, GParamSpec *p G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/bluetooth/enabled",
               adw_switch_row_get_active(ADW_SWITCH_ROW(obj)) ? "1" : "0");
}
static void on_bt_disc_changed(GObject *obj, GParamSpec *p G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/bluetooth/discoverable",
               adw_switch_row_get_active(ADW_SWITCH_ROW(obj)) ? "1" : "0");
}
static void on_bt_scan_start(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/bluetooth/scan", "start");
}
static void on_bt_scan_stop(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/bluetooth/scan", "stop");
}
static void on_bt_confirm(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/bluetooth/pairing/confirm", "1");
}
static void on_bt_reject(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/bluetooth/pairing/reject", "1");
}
static void on_bt_pin_send(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *pin = gtk_editable_get_text(GTK_EDITABLE(st->bt_pin_entry));
    if (pin && pin[0]) write_node(st, "/android/bluetooth/pairing/pin", pin);
}

static void on_locale_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *lang = gtk_editable_get_text(GTK_EDITABLE(st->loc_lang_entry));
    const char *lct = gtk_editable_get_text(GTK_EDITABLE(st->loc_time_entry));
    const char *xkb = gtk_editable_get_text(GTK_EDITABLE(st->loc_xkb_layout_entry));
    const char *var = gtk_editable_get_text(GTK_EDITABLE(st->loc_xkb_var_entry));
    char *el = substrate_json_escape(lang && lang[0] ? lang : "en_US.UTF-8");
    char *et = substrate_json_escape(lct && lct[0] ? lct : (lang && lang[0] ? lang : "en_US.UTF-8"));
    char *ex = substrate_json_escape(xkb && xkb[0] ? xkb : "us");
    char *ev = substrate_json_escape(var ? var : "");
    char *json = g_strdup_printf(
        "{\"lang\":\"%s\",\"lc\":{\"time\":\"%s\"},\"xkb_layout\":\"%s\",\"xkb_variant\":\"%s\"}",
        el, et, ex, ev);
    write_node(st, "/android/settings/locale.json", json);
    g_free(json); g_free(el); g_free(et); g_free(ex); g_free(ev);
}

static void on_hostname_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *h = gtk_editable_get_text(GTK_EDITABLE(st->hostname_entry));
    if (h && h[0]) write_node(st, "/android/settings/hostname", h);
}

static void on_datetime_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *tz = gtk_editable_get_text(GTK_EDITABLE(st->tz_entry));
    const char *ntp = gtk_editable_get_text(GTK_EDITABLE(st->ntp_entry));
    if (tz && tz[0]) write_node(st, "/android/settings/datetime/timezone", tz);
    if (ntp && ntp[0]) write_node(st, "/android/settings/datetime/ntp_server", ntp);
    write_node(st, "/android/settings/datetime/auto_time",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->auto_time_sw)) ? "1" : "0");
    write_node(st, "/android/settings/datetime/format_24h",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->fmt24_sw)) ? "1" : "0");
}

static void on_proxy_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    static const char *modes[3] = { "none", "manual", "pac" };
    guint m = gtk_drop_down_get_selected(st->proxy_mode_dd);
    const char *host = gtk_editable_get_text(GTK_EDITABLE(st->proxy_host_entry));
    int port = atoi(gtk_editable_get_text(GTK_EDITABLE(st->proxy_port_entry)));
    const char *pac = gtk_editable_get_text(GTK_EDITABLE(st->proxy_pac_entry));
    const char *byp = gtk_editable_get_text(GTK_EDITABLE(st->proxy_bypass_entry));
    char *eh = substrate_json_escape(host ? host : "");
    char *ep = substrate_json_escape(pac ? pac : "");
    char *eb = substrate_json_escape(byp && byp[0] ? byp : "127.0.0.1");
    char *json = g_strdup_printf(
        "{\"mode\":\"%s\",\"host\":\"%s\",\"port\":%d,\"pac_url\":\"%s\",\"bypass\":[\"%s\"]}",
        modes[m < 3 ? m : 0], eh, port > 0 ? port : 8080, ep, eb);
    write_node(st, "/android/settings/network/proxy.json", json);
    g_free(json); g_free(eh); g_free(ep); g_free(eb);
}

static void on_ca_written_done(GObject *source, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    on_write_done(source, res, st);
    refresh_ca_certs_async(st);
}

static void on_ca_file_loaded(GObject *source, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GFile *f = G_FILE(source);
    char *contents = NULL;
    gsize len = 0;
    GError *err = NULL;
    if (!g_file_load_contents_finish(f, res, &contents, &len, NULL, &err)) {
        toast_msg(st, err ? err->message : "Failed reading CA file");
        g_clear_error(&err);
        return;
    }
    char *base = g_file_get_basename(f);
    char *dest = g_strdup_printf("/android/settings/security/ca_certs/%s", base ? base : "custom.crt");
    substrate_write_create_async(dest, contents, (gssize)len, 0644,
                                 st->cancellable, on_ca_written_done, st);
    g_free(dest);
    g_free(base);
    g_free(contents);
}

static void on_ca_dialog_done(GObject *source, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GError *err = NULL;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, &err);
    g_clear_error(&err);
    if (!f) return;
    g_file_load_contents_async(f, st->cancellable, on_ca_file_loaded, st);
    g_object_unref(f);
}

static void on_install_ca_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GtkFileDialog *dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Select Root CA (.crt / .pem)");
    gtk_file_dialog_open(dlg, GTK_WINDOW(st->window), st->cancellable, on_ca_dialog_done, st);
    g_object_unref(dlg);
}

static void on_display_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    static const char *hzs[3] = { "60", "90", "120" };
    const char *br = gtk_editable_get_text(GTK_EDITABLE(st->disp_bright_entry));
    const char *dpi = gtk_editable_get_text(GTK_EDITABLE(st->disp_dpi_entry));
    const char *cut = gtk_editable_get_text(GTK_EDITABLE(st->disp_cutout_entry));
    const char *sc = gtk_editable_get_text(GTK_EDITABLE(st->disp_scale_entry));
    guint hzi = gtk_drop_down_get_selected(st->disp_hz_dd);
    guint exti = gtk_drop_down_get_selected(st->disp_ext_dd);

    if (br && br[0]) write_node(st, "/android/ui/display/brightness", br);
    write_node(st, "/android/ui/display/auto_brightness",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->disp_auto_sw)) ? "1" : "0");
    write_node(st, "/android/ui/display/refresh_rate", hzs[hzi < 3 ? hzi : 0]);
    if (dpi && dpi[0]) write_node(st, "/android/ui/display/dpi", dpi);
    write_node(st, "/android/ui/display/external_mode",
               (exti == 1) ? "mirror" : "native_curtain");
    write_node(st, "/android/ui/display/oled_curtain",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->disp_oled_sw)) ? "1" : "0");
    if (cut && cut[0]) write_node(st, "/android/settings/display/cutout_mode", cut);
    if (sc && sc[0]) write_node(st, "/android/settings/display/scale", sc);
}

static void on_sync_policy_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    static const char *modes[3] = { "5m", "15m", "manual" };
    static const int mins[3] = { 5, 15, 0 };
    guint m = gtk_drop_down_get_selected(st->sync_mode_dd);
    int zcap = atoi(gtk_editable_get_text(GTK_EDITABLE(st->sync_zram_entry)));
    double psi = g_ascii_strtod(gtk_editable_get_text(GTK_EDITABLE(st->sync_psi_entry)), NULL);
    char *json = g_strdup_printf(
        "{\"mode\":\"%s\",\"interval_min\":%d,\"zram_cap_pct\":%d,\"pause_on_io_psi_avg10\":%.1f}",
        modes[m < 3 ? m : 1], mins[m < 3 ? m : 1],
        zcap > 0 ? zcap : 30, psi > 0.1 ? psi : 10.0);
    write_node(st, "/android/settings/storage/sync_policy.json", json);
    g_free(json);
}

static void on_sync_now_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    substrate_dgram_transact_async(SUBSTRATE_INITD_SOCK, "APT_SYNC", TRUE,
                                   st->cancellable, NULL, NULL);
    toast_msg(st, "Triggered sysdelta sync check");
}

static void on_cellular_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/telephony/default_voice",
               gtk_drop_down_get_selected(st->cell_voice_dd) == 1 ? "2" : "1");
    write_node(st, "/android/telephony/default_data",
               gtk_drop_down_get_selected(st->cell_data_dd) == 1 ? "2" : "1");
    write_node(st, "/android/telephony/default_sms",
               gtk_drop_down_get_selected(st->cell_sms_dd) == 1 ? "2" : "1");
    write_node(st, "/android/net/cellular/enabled",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->cell_en_sw)) ? "1" : "0");
    write_node(st, "/android/net/cellular/roaming",
               adw_switch_row_get_active(ADW_SWITCH_ROW(st->cell_roam_sw)) ? "1" : "0");
}

static void on_apns_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(st->apns_tv);
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(buf, &s, &e);
    char *txt = gtk_text_buffer_get_text(buf, &s, &e, FALSE);
    if (txt && txt[0]) write_node(st, "/android/settings/cellular/apns.json", txt);
    g_free(txt);
}

static void on_gov_en_changed(GObject *obj, GParamSpec *p G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/apk/governor/enabled",
               adw_switch_row_get_active(ADW_SWITCH_ROW(obj)) ? "1" : "0");
}

static void on_gov_trim_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    write_node(st, "/android/apk/governor/trim_now", "1");
    substrate_read_async("/android/apk/governor/processes.json", 32768,
                         st->cancellable, on_gov_procs_read, st);
}

static void on_gov_tier_apply(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *pkg = gtk_editable_get_text(GTK_EDITABLE(st->gov_pkg_entry));
    if (!pkg || !pkg[0]) return;
    static const char *tiers[3] = { "firstclass", "policed", "immune" };
    guint t = gtk_drop_down_get_selected(st->gov_tier_dd);
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/tier", pkg);
    write_node(st, path, tiers[t < 3 ? t : 1]);
}

static void on_uid2k_wifi_pair(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/system/uid2000/start", "wifi_pair");
}
static void on_uid2k_reconnect(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/system/uid2000/start", "reconnect");
}
static void on_uid2k_tcp5555(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/system/uid2000/start", "tcp:5555");
}
static void on_uid2k_stop(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    write_node((SettingsState *)ud, "/android/system/uid2000/stop", "1");
}

static void on_uid2k_pair_submit(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *code = gtk_editable_get_text(GTK_EDITABLE(st->uid2k_code_entry));
    const char *port = gtk_editable_get_text(GTK_EDITABLE(st->uid2k_port_entry));
    if (!code || strlen(code) != 6 || !port || !port[0]) {
        toast_msg(st, "Enter 6-digit Wireless Debugging pairing code and port");
        return;
    }
    char payload[64];
    g_snprintf(payload, sizeof(payload), "%s %s", code, port);
    write_node(st, "/android/system/uid2000/pair_code", payload);
}

static void on_restore_confirm_response(GObject *source, GAsyncResult *res, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    const char *resp = adw_alert_dialog_choose_finish(ADW_ALERT_DIALOG(source), res);
    if (g_strcmp0(resp, "restore") == 0) {
        write_node(st, "/android/system/oem/restore", "confirm");
        toast_msg(st, "1-Click Restore Stock Android initiated");
    }
}

static void on_restore_stock_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    AdwDialog *dlg = adw_alert_dialog_new(
        "Restore Stock Android?",
        "This re-enables physical USB signaling, unhides all OEM packages recorded in "
        "oem/journal.json, restores the stock launcher, and clears Device Owner privileges.");
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg),
                                   "cancel", "Cancel",
                                   "restore", "Restore Stock Android",
                                   NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dlg), "restore",
                                             ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dlg), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dlg), "cancel");
    adw_alert_dialog_choose(ADW_ALERT_DIALOG(dlg), st->window, st->cancellable,
                            on_restore_confirm_response, st);
}

/* -------------------------------------------------------------------------
 * Passive JSONL Event Streams
 * ------------------------------------------------------------------------- */

static void on_sys_event(const char *line, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    if (strstr(line, "UID2000") != NULL) {
        substrate_read_async("/android/system/uid2000/state", 64,
                             st->cancellable, on_uid2k_state_read, st);
    }
}

static void on_net_event(const char *line G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    substrate_read_async("/android/net/info.json", 16384, st->cancellable, on_net_info_read, st);
    substrate_read_async("/android/net/captive_portal/active", 16,
                         st->cancellable, on_portal_active_read, st);
    substrate_read_async("/android/net/hotspot/state", 64,
                         st->cancellable, on_hs_state_read, st);
}

static void on_bt_event(const char *line G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    substrate_read_async("/android/bluetooth/pairing/pending.json", 4096,
                         st->cancellable, on_bt_pending_read, st);
}

static void on_usb_event(const char *line G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    substrate_read_async("/android/hw/usb/list.json", 16384,
                         st->cancellable, on_usb_list_read, st);
}

/* -------------------------------------------------------------------------
 * Navigation Pages Construction
 * ------------------------------------------------------------------------- */

static GtkWidget *wrap_prefs_page(GtkWidget *page) {
    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), page);
    return sc;
}

static GtkWidget *build_network_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();

    GtkWidget *g_sum = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_sum), "Uplinks & Captive Portal");
    st->net_summary_lbl = gtk_label_new("Querying /android/net/info.json…");
    gtk_label_set_wrap(GTK_LABEL(st->net_summary_lbl), TRUE);
    gtk_label_set_xalign(GTK_LABEL(st->net_summary_lbl), 0.0f);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_sum), st->net_summary_lbl);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_sum));

    st->portal_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(st->portal_group), "Quarantined Captive Portal");
    st->portal_info_lbl = gtk_label_new("Portal inactive");
    gtk_label_set_wrap(GTK_LABEL(st->portal_info_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(st->portal_group), st->portal_info_lbl);
    gtk_widget_set_visible(st->portal_group, FALSE);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(st->portal_group));

    GtkWidget *g_wifi = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_wifi), "Wi-Fi & Static IP");
    st->wifi_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->wifi_sw), "Wi-Fi Radio");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->wifi_sw), TRUE);
    g_signal_connect(st->wifi_sw, "notify::active", G_CALLBACK(on_wifi_sw_changed), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->wifi_sw);

    st->wifi_ssid_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->wifi_ssid_entry), "SSID");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->wifi_ssid_entry);
    st->wifi_psk_entry = adw_password_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->wifi_psk_entry), "Passphrase");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->wifi_psk_entry);

    GtkWidget *wbtns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_top(wbtns, 6);
    GtkWidget *scan_b = gtk_button_new_with_label("Scan");
    g_signal_connect(scan_b, "clicked", G_CALLBACK(on_wifi_scan_clicked), st);
    GtkWidget *conn_b = gtk_button_new_with_label("Connect");
    gtk_widget_add_css_class(conn_b, "suggested-action");
    g_signal_connect(conn_b, "clicked", G_CALLBACK(on_wifi_connect_clicked), st);
    GtkWidget *disc_b = gtk_button_new_with_label("Disconnect");
    g_signal_connect(disc_b, "clicked", G_CALLBACK(on_wifi_disconnect_clicked), st);
    gtk_box_append(GTK_BOX(wbtns), scan_b);
    gtk_box_append(GTK_BOX(wbtns), conn_b);
    gtk_box_append(GTK_BOX(wbtns), disc_b);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), wbtns);

    st->wifi_nets_list = gtk_list_box_new();
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->wifi_nets_list);

    st->static_ssid_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->static_ssid_entry), "Static SSID");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->static_ssid_entry);
    st->static_ip_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->static_ip_entry), "Static IPv4");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->static_ip_entry);
    st->static_prefix_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->static_prefix_entry), "Prefix (e.g. 24)");
    gtk_editable_set_text(GTK_EDITABLE(st->static_prefix_entry), "24");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->static_prefix_entry);
    st->static_gw_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->static_gw_entry), "Gateway");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->static_gw_entry);
    st->static_dns_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->static_dns_entry), "DNS");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), st->static_dns_entry);
    const char * const mac_opts[] = { "persistent_per_ssid", "per_connection_random", NULL };
    st->static_mac_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(mac_opts));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), GTK_WIDGET(st->static_mac_dd));
    GtkWidget *sip_btn = gtk_button_new_with_label("Apply Static IP");
    g_signal_connect(sip_btn, "clicked", G_CALLBACK(on_static_ip_apply_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_wifi), sip_btn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_wifi));

    /* Ethernet & Hotspot */
    GtkWidget *g_eth = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_eth), "USB-C Ethernet & Hotspot");
    const char * const eth_opts[] = { "dhcp", "static", NULL };
    st->eth_mode_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(eth_opts));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), GTK_WIDGET(st->eth_mode_dd));
    st->eth_ip_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->eth_ip_entry), "Ethernet IPv4");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->eth_ip_entry);
    st->eth_gw_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->eth_gw_entry), "Ethernet Gateway");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->eth_gw_entry);
    GtkWidget *ebtn = gtk_button_new_with_label("Apply Ethernet");
    g_signal_connect(ebtn, "clicked", G_CALLBACK(on_eth_apply_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), ebtn);

    st->hs_state_lbl = gtk_label_new("Hotspot state: off");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->hs_state_lbl);
    st->hs_ssid_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->hs_ssid_entry), "Hotspot SSID");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->hs_ssid_entry);
    st->hs_psk_entry = adw_password_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->hs_psk_entry), "Hotspot Passphrase");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->hs_psk_entry);
    const char * const bands[] = { "2.4G", "5G", NULL };
    st->hs_band_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(bands));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), GTK_WIDGET(st->hs_band_dd));
    st->hs_max_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->hs_max_entry), "Max Clients");
    gtk_editable_set_text(GTK_EDITABLE(st->hs_max_entry), "8");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), st->hs_max_entry);
    GtkWidget *hsb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *hs_save = gtk_button_new_with_label("Save Config");
    g_signal_connect(hs_save, "clicked", G_CALLBACK(on_hs_save_clicked), st);
    GtkWidget *hs_on = gtk_button_new_with_label("Start Wi-Fi AP");
    g_signal_connect(hs_on, "clicked", G_CALLBACK(on_hs_start_wifi), st);
    GtkWidget *hs_off = gtk_button_new_with_label("Stop Hotspot");
    g_signal_connect(hs_off, "clicked", G_CALLBACK(on_hs_stop_all), st);
    gtk_box_append(GTK_BOX(hsb), hs_save);
    gtk_box_append(GTK_BOX(hsb), hs_on);
    gtk_box_append(GTK_BOX(hsb), hs_off);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_eth), hsb);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_eth));

    /* Mutual-Exclusion DNS & passt Port Forwards */
    GtkWidget *g_dns = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_dns), "Mutual-Exclusion DNS & passt Forwards");
    const char * const dmodes[] = { "parallel_dot", "unified_lan_vpn", NULL };
    st->dns_mode_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(dmodes));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), GTK_WIDGET(st->dns_mode_dd));
    st->dns_upstreams_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->dns_upstreams_entry), "DoT Upstream");
    gtk_editable_set_text(GTK_EDITABLE(st->dns_upstreams_entry), "1.1.1.1#cloudflare-dns.com");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->dns_upstreams_entry);
    st->dns_hosts_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->dns_hosts_entry), "LAN Hosts JSON");
    gtk_editable_set_text(GTK_EDITABLE(st->dns_hosts_entry), "{\"workstation.lan\":\"127.0.0.1\"}");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->dns_hosts_entry);
    GtkWidget *dbtn = gtk_button_new_with_label("Apply DNS Mode");
    gtk_widget_add_css_class(dbtn, "suggested-action");
    g_signal_connect(dbtn, "clicked", G_CALLBACK(on_dns_apply_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), dbtn);

    st->fwd_list_lbl = gtk_label_new("[]");
    gtk_label_set_wrap(GTK_LABEL(st->fwd_list_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->fwd_list_lbl);
    const char * const protos[] = { "tcp", "udp", NULL };
    st->fwd_proto_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(protos));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), GTK_WIDGET(st->fwd_proto_dd));
    st->fwd_if_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->fwd_if_entry), "Host Interface (wlan0/eth0)");
    gtk_editable_set_text(GTK_EDITABLE(st->fwd_if_entry), "wlan0");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->fwd_if_entry);
    st->fwd_host_port_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->fwd_host_port_entry), "Host Port (>=1024)");
    gtk_editable_set_text(GTK_EDITABLE(st->fwd_host_port_entry), "2222");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->fwd_host_port_entry);
    st->fwd_guest_port_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->fwd_guest_port_entry), "Guest Port");
    gtk_editable_set_text(GTK_EDITABLE(st->fwd_guest_port_entry), "22");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->fwd_guest_port_entry);
    st->fwd_mdns_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->fwd_mdns_entry), "mDNS Service");
    gtk_editable_set_text(GTK_EDITABLE(st->fwd_mdns_entry), "_ssh._tcp");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), st->fwd_mdns_entry);
    GtkWidget *fbtn = gtk_button_new_with_label("Add passt Port Forward");
    g_signal_connect(fbtn, "clicked", G_CALLBACK(on_fwd_add_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dns), fbtn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_dns));

    return wrap_prefs_page(page);
}

static GtkWidget *build_bt_usb_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *g_bt = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_bt), "Bluetooth Classic & BLE");
    st->bt_enable_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->bt_enable_sw), "Bluetooth Enabled");
    g_signal_connect(st->bt_enable_sw, "notify::active", G_CALLBACK(on_bt_en_changed), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), st->bt_enable_sw);

    st->bt_disc_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->bt_disc_sw), "Discoverable");
    g_signal_connect(st->bt_disc_sw, "notify::active", G_CALLBACK(on_bt_disc_changed), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), st->bt_disc_sw);

    GtkWidget *sbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *s1 = gtk_button_new_with_label("Start Scan");
    g_signal_connect(s1, "clicked", G_CALLBACK(on_bt_scan_start), st);
    GtkWidget *s2 = gtk_button_new_with_label("Stop Scan");
    g_signal_connect(s2, "clicked", G_CALLBACK(on_bt_scan_stop), st);
    gtk_box_append(GTK_BOX(sbox), s1);
    gtk_box_append(GTK_BOX(sbox), s2);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), sbox);

    st->bt_pairing_lbl = gtk_label_new("No active pairing request");
    gtk_label_set_wrap(GTK_LABEL(st->bt_pairing_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), st->bt_pairing_lbl);

    st->bt_pin_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->bt_pin_entry), "Pairing PIN");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), st->bt_pin_entry);

    GtkWidget *pbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *pc = gtk_button_new_with_label("Confirm");
    g_signal_connect(pc, "clicked", G_CALLBACK(on_bt_confirm), st);
    GtkWidget *pp = gtk_button_new_with_label("Submit PIN");
    g_signal_connect(pp, "clicked", G_CALLBACK(on_bt_pin_send), st);
    GtkWidget *pr = gtk_button_new_with_label("Reject");
    g_signal_connect(pr, "clicked", G_CALLBACK(on_bt_reject), st);
    gtk_box_append(GTK_BOX(pbox), pc);
    gtk_box_append(GTK_BOX(pbox), pp);
    gtk_box_append(GTK_BOX(pbox), pr);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_bt), pbox);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_bt));

    GtkWidget *g_usb = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_usb), "USB OTG Devices");
    st->usb_list_box = gtk_list_box_new();
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_usb), st->usb_list_box);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_usb));
    return wrap_prefs_page(page);
}

static GtkWidget *build_locale_time_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *g_loc = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_loc), "Locale (localedef) & XKB Keyboard");
    st->loc_lang_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->loc_lang_entry), "LANG");
    gtk_editable_set_text(GTK_EDITABLE(st->loc_lang_entry), "en_US.UTF-8");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_loc), st->loc_lang_entry);

    st->loc_time_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->loc_time_entry), "LC_TIME");
    gtk_editable_set_text(GTK_EDITABLE(st->loc_time_entry), "en_US.UTF-8");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_loc), st->loc_time_entry);

    st->loc_xkb_layout_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->loc_xkb_layout_entry), "XKB Layout");
    gtk_editable_set_text(GTK_EDITABLE(st->loc_xkb_layout_entry), "us");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_loc), st->loc_xkb_layout_entry);

    st->loc_xkb_var_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->loc_xkb_var_entry), "XKB Variant");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_loc), st->loc_xkb_var_entry);

    GtkWidget *lbtn = gtk_button_new_with_label("Apply Locale & XKB");
    gtk_widget_add_css_class(lbtn, "suggested-action");
    g_signal_connect(lbtn, "clicked", G_CALLBACK(on_locale_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_loc), lbtn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_loc));

    GtkWidget *g_dt = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_dt), "Hostname, Timezone & NTP");
    st->hostname_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->hostname_entry), "Hostname");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), st->hostname_entry);
    GtkWidget *hbtn = gtk_button_new_with_label("Save Hostname");
    g_signal_connect(hbtn, "clicked", G_CALLBACK(on_hostname_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), hbtn);

    st->tz_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->tz_entry), "IANA Timezone");
    gtk_editable_set_text(GTK_EDITABLE(st->tz_entry), "UTC");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), st->tz_entry);

    st->ntp_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->ntp_entry), "NTP Server");
    gtk_editable_set_text(GTK_EDITABLE(st->ntp_entry), "pool.ntp.org");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), st->ntp_entry);

    st->auto_time_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->auto_time_sw), "Automatic Time (NTP/NITZ)");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->auto_time_sw), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), st->auto_time_sw);

    st->fmt24_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->fmt24_sw), "24-Hour Clock");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->fmt24_sw), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), st->fmt24_sw);

    GtkWidget *dtbtn = gtk_button_new_with_label("Apply Timezone & NTP");
    g_signal_connect(dtbtn, "clicked", G_CALLBACK(on_datetime_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_dt), dtbtn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_dt));
    return wrap_prefs_page(page);
}

static GtkWidget *build_security_proxy_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *g_prx = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_prx), "Global HTTP / PAC Proxy");
    const char * const pmodes[] = { "none", "manual", "pac", NULL };
    st->proxy_mode_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(pmodes));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), GTK_WIDGET(st->proxy_mode_dd));
    st->proxy_host_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->proxy_host_entry), "Proxy Host");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), st->proxy_host_entry);
    st->proxy_port_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->proxy_port_entry), "Proxy Port");
    gtk_editable_set_text(GTK_EDITABLE(st->proxy_port_entry), "8080");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), st->proxy_port_entry);
    st->proxy_pac_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->proxy_pac_entry), "PAC URL");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), st->proxy_pac_entry);
    st->proxy_bypass_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->proxy_bypass_entry), "Bypass");
    gtk_editable_set_text(GTK_EDITABLE(st->proxy_bypass_entry), "127.0.0.1");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), st->proxy_bypass_entry);
    GtkWidget *pbtn = gtk_button_new_with_label("Apply Global Proxy");
    g_signal_connect(pbtn, "clicked", G_CALLBACK(on_proxy_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_prx), pbtn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_prx));

    GtkWidget *g_ca = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_ca), "Root CA Certificates & Attestation");
    st->ca_list_lbl = gtk_label_new("Installed CAs: []");
    gtk_label_set_wrap(GTK_LABEL(st->ca_list_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_ca), st->ca_list_lbl);
    GtkWidget *ca_btn = gtk_button_new_with_label("Install Root CA (.crt/.pem)");
    g_signal_connect(ca_btn, "clicked", G_CALLBACK(on_install_ca_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_ca), ca_btn);

    st->attest_lbl = gtk_label_new("Attestation: loading…");
    gtk_label_set_wrap(GTK_LABEL(st->attest_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_ca), st->attest_lbl);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_ca));
    return wrap_prefs_page(page);
}

static GtkWidget *build_display_storage_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *g_d = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_d), "Display, Scale & External Monitor");
    st->disp_info_lbl = gtk_label_new("Querying /android/ui/display/info.json…");
    gtk_label_set_wrap(GTK_LABEL(st->disp_info_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_info_lbl);

    st->disp_bright_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_bright_entry), "Brightness (0..255)");
    gtk_editable_set_text(GTK_EDITABLE(st->disp_bright_entry), "180");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_bright_entry);

    st->disp_auto_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_auto_sw), "Auto-Brightness");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->disp_auto_sw), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_auto_sw);

    const char * const hzs[] = { "60 Hz", "90 Hz", "120 Hz", NULL };
    st->disp_hz_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(hzs));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), GTK_WIDGET(st->disp_hz_dd));

    st->disp_dpi_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_dpi_entry), "DPI");
    gtk_editable_set_text(GTK_EDITABLE(st->disp_dpi_entry), "420");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_dpi_entry);

    const char * const exts[] = { "native_curtain", "mirror", NULL };
    st->disp_ext_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(exts));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), GTK_WIDGET(st->disp_ext_dd));

    st->disp_oled_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_oled_sw), "OLED Curtain (#000000)");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_oled_sw);

    st->disp_cutout_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_cutout_entry), "Cutout Mode");
    gtk_editable_set_text(GTK_EDITABLE(st->disp_cutout_entry), "center_punch");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_cutout_entry);

    st->disp_scale_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->disp_scale_entry), "Unified UI Scale");
    gtk_editable_set_text(GTK_EDITABLE(st->disp_scale_entry), "1.0");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), st->disp_scale_entry);

    GtkWidget *db = gtk_button_new_with_label("Apply Display Settings");
    gtk_widget_add_css_class(db, "suggested-action");
    g_signal_connect(db, "clicked", G_CALLBACK(on_display_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_d), db);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_d));

    GtkWidget *g_s = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_s), "sysdelta Atomic Persistence Schedule");
    const char * const smodes[] = { "5m", "15m", "manual", NULL };
    st->sync_mode_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(smodes));
    gtk_drop_down_set_selected(st->sync_mode_dd, 1);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_s), GTK_WIDGET(st->sync_mode_dd));
    st->sync_zram_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->sync_zram_entry), "zram0 Cap (%)");
    gtk_editable_set_text(GTK_EDITABLE(st->sync_zram_entry), "30");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_s), st->sync_zram_entry);
    st->sync_psi_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->sync_psi_entry), "Pause IO PSI avg10 >");
    gtk_editable_set_text(GTK_EDITABLE(st->sync_psi_entry), "10.0");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_s), st->sync_psi_entry);

    GtkWidget *sb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *sa = gtk_button_new_with_label("Save sysdelta Policy");
    g_signal_connect(sa, "clicked", G_CALLBACK(on_sync_policy_apply), st);
    GtkWidget *sn = gtk_button_new_with_label("Sync sysdelta Now");
    g_signal_connect(sn, "clicked", G_CALLBACK(on_sync_now_clicked), st);
    gtk_box_append(GTK_BOX(sb), sa);
    gtk_box_append(GTK_BOX(sb), sn);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_s), sb);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_s));
    return wrap_prefs_page(page);
}

static GtkWidget *build_cellular_apns_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();
    GtkWidget *g_c = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_c), "Dual-SIM Defaults & Roaming");
    const char * const sims[] = { "SIM 1", "SIM 2", NULL };
    st->cell_voice_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sims));
    st->cell_data_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sims));
    st->cell_sms_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sims));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), GTK_WIDGET(st->cell_voice_dd));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), GTK_WIDGET(st->cell_data_dd));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), GTK_WIDGET(st->cell_sms_dd));

    st->cell_en_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->cell_en_sw), "Cellular Data Enabled");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->cell_en_sw), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), st->cell_en_sw);

    st->cell_roam_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->cell_roam_sw), "Data Roaming");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), st->cell_roam_sw);

    st->cell_usage_lbl = gtk_label_new("Usage: --");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), st->cell_usage_lbl);

    GtkWidget *cb = gtk_button_new_with_label("Apply Cellular Defaults");
    g_signal_connect(cb, "clicked", G_CALLBACK(on_cellular_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_c), cb);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_c));

    GtkWidget *g_a = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_a), "Custom Carrier / MVNO Override APNs");
    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_widget_set_size_request(sc, -1, 140);
    st->apns_tv = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_monospace(st->apns_tv, TRUE);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(st->apns_tv),
        "[{\"name\":\"Substrate\",\"apn\":\"internet\",\"mcc\":\"724\",\"mnc\":\"05\"}]", -1);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), GTK_WIDGET(st->apns_tv));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_a), sc);
    GtkWidget *ab = gtk_button_new_with_label("Install Override APNs");
    g_signal_connect(ab, "clicked", G_CALLBACK(on_apns_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_a), ab);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_a));
    return wrap_prefs_page(page);
}

static GtkWidget *build_privs_restore_page(SettingsState *st) {
    GtkWidget *page = adw_preferences_page_new();

    GtkWidget *g_gov = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_gov), "APK Governor");
    st->gov_en_sw = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->gov_en_sw), "Governor Enabled");
    adw_switch_row_set_active(ADW_SWITCH_ROW(st->gov_en_sw), TRUE);
    g_signal_connect(st->gov_en_sw, "notify::active", G_CALLBACK(on_gov_en_changed), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), st->gov_en_sw);

    st->gov_procs_lbl = gtk_label_new("Processes: loading…");
    gtk_label_set_wrap(GTK_LABEL(st->gov_procs_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), st->gov_procs_lbl);

    GtkWidget *trim_b = gtk_button_new_with_label("Trim Policed APKs Now");
    g_signal_connect(trim_b, "clicked", G_CALLBACK(on_gov_trim_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), trim_b);

    st->gov_pkg_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->gov_pkg_entry), "Package ID");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), st->gov_pkg_entry);
    const char * const tiers[] = { "firstclass", "policed", "immune", NULL };
    st->gov_tier_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(tiers));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), GTK_WIDGET(st->gov_tier_dd));
    GtkWidget *gt_b = gtk_button_new_with_label("Set Package Governor Tier");
    g_signal_connect(gt_b, "clicked", G_CALLBACK(on_gov_tier_apply), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_gov), gt_b);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_gov));

    GtkWidget *g_u2k = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_u2k),
                                    "Wireless Debugging (UID 2000) Pairing Wizard");
    st->uid2k_state_lbl = gtk_label_new("UID 2000 State: checking…");
    gtk_label_set_xalign(GTK_LABEL(st->uid2k_state_lbl), 0.0f);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_u2k), st->uid2k_state_lbl);

    GtkWidget *ubox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *u_pair = gtk_button_new_with_label("1. Start Wi-Fi Pair");
    g_signal_connect(u_pair, "clicked", G_CALLBACK(on_uid2k_wifi_pair), st);
    GtkWidget *u_rec = gtk_button_new_with_label("Reconnect");
    g_signal_connect(u_rec, "clicked", G_CALLBACK(on_uid2k_reconnect), st);
    GtkWidget *u_tcp = gtk_button_new_with_label("TCP:5555");
    g_signal_connect(u_tcp, "clicked", G_CALLBACK(on_uid2k_tcp5555), st);
    GtkWidget *u_stop = gtk_button_new_with_label("Stop");
    g_signal_connect(u_stop, "clicked", G_CALLBACK(on_uid2k_stop), st);
    gtk_box_append(GTK_BOX(ubox), u_pair);
    gtk_box_append(GTK_BOX(ubox), u_rec);
    gtk_box_append(GTK_BOX(ubox), u_tcp);
    gtk_box_append(GTK_BOX(ubox), u_stop);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_u2k), ubox);

    st->uid2k_code_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->uid2k_code_entry), "6-Digit Pairing Code");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_u2k), st->uid2k_code_entry);
    st->uid2k_port_entry = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(st->uid2k_port_entry), "Pairing Port");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_u2k), st->uid2k_port_entry);
    GtkWidget *u_sub = gtk_button_new_with_label("2. Pair & Elevate UID 2000");
    gtk_widget_add_css_class(u_sub, "suggested-action");
    g_signal_connect(u_sub, "clicked", G_CALLBACK(on_uid2k_pair_submit), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_u2k), u_sub);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_u2k));

    GtkWidget *g_oem = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(g_oem), "OEM Takeover & 1-Click Restore");
    st->oem_journal_lbl = gtk_label_new("Journal: loading…");
    gtk_label_set_wrap(GTK_LABEL(st->oem_journal_lbl), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_oem), st->oem_journal_lbl);
    GtkWidget *rst_btn = gtk_button_new_with_label("1-Click Restore Stock Android");
    gtk_widget_add_css_class(rst_btn, "destructive-action");
    g_signal_connect(rst_btn, "clicked", G_CALLBACK(on_restore_stock_clicked), st);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(g_oem), rst_btn);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(g_oem));

    return wrap_prefs_page(page);
}

static void on_sidebar_row_selected(GtkListBox *box G_GNUC_UNUSED,
                                    GtkListBoxRow *row,
                                    gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    if (!row) return;
    const char *name = (const char *)g_object_get_data(G_OBJECT(row), "page-id");
    if (name) {
        gtk_stack_set_visible_child_name(st->content_stack, name);
        adw_navigation_split_view_set_show_content(st->split_view, TRUE);
    }
}

static void add_sidebar_item(SettingsState *st, const char *id, const char *title) {
    GtkWidget *lbl = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
    gtk_widget_set_margin_top(lbl, 10);
    gtk_widget_set_margin_bottom(lbl, 10);
    gtk_widget_set_margin_start(lbl, 10);
    gtk_widget_set_margin_end(lbl, 10);
    GtkWidget *row = gtk_list_box_row_new();
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), lbl);
    g_object_set_data(G_OBJECT(row), "page-id", (gpointer)id);
    gtk_list_box_append(st->sidebar_list, row);
}

static void on_activate(GtkApplication *app, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    if (st->window) {
        gtk_window_present(GTK_WINDOW(st->window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);

    st->window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(st->window), "Workstation Settings");
    gtk_window_set_default_size(GTK_WINDOW(st->window), 920, 680);

    st->toast_overlay = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(st->window),
                                       GTK_WIDGET(st->toast_overlay));

    st->split_view = ADW_NAVIGATION_SPLIT_VIEW(adw_navigation_split_view_new());
    adw_toast_overlay_set_child(st->toast_overlay, GTK_WIDGET(st->split_view));

    /* Sidebar NavigationPage */
    GtkWidget *side_tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(side_tv), adw_header_bar_new());
    st->sidebar_list = GTK_LIST_BOX(gtk_list_box_new());
    gtk_widget_add_css_class(GTK_WIDGET(st->sidebar_list), "navigation-sidebar");
    g_signal_connect(st->sidebar_list, "row-selected",
                     G_CALLBACK(on_sidebar_row_selected), st);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(side_tv), GTK_WIDGET(st->sidebar_list));
    AdwNavigationPage *side_page = adw_navigation_page_new(side_tv, "Settings");
    adw_navigation_split_view_set_sidebar(st->split_view, side_page);

    /* Content NavigationPage */
    GtkWidget *cont_tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(cont_tv), adw_header_bar_new());
    st->content_stack = GTK_STACK(gtk_stack_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(cont_tv), GTK_WIDGET(st->content_stack));
    AdwNavigationPage *cont_page = adw_navigation_page_new(cont_tv, "Configuration");
    adw_navigation_split_view_set_content(st->split_view, cont_page);

    const struct {
        const char *id;
        const char *title;
        GtkWidget *(*builder)(SettingsState *);
    } cats[] = {
        { "net",      "Network & DNS",          build_network_page },
        { "bt_usb",   "Bluetooth & USB OTG",    build_bt_usb_page },
        { "locale",   "Locale, Time & Input",   build_locale_time_page },
        { "security", "Security, CAs & Proxy",  build_security_proxy_page },
        { "display",  "Display & sysdelta",     build_display_storage_page },
        { "cellular", "Cellular & APNs",        build_cellular_apns_page },
        { "privs",    "Governor, UID 2000 & OEM", build_privs_restore_page }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(cats); i++) {
        add_sidebar_item(st, cats[i].id, cats[i].title);
        gtk_stack_add_named(st->content_stack, cats[i].builder(st), cats[i].id);
    }
    gtk_list_box_select_row(st->sidebar_list,
                            gtk_list_box_get_row_at_index(st->sidebar_list, 0));

    /* Initial async reads */
    substrate_read_async("/android/net/info.json", 16384, st->cancellable, on_net_info_read, st);
    substrate_read_async("/android/net/captive_portal/active", 16,
                         st->cancellable, on_portal_active_read, st);
    substrate_read_async("/android/net/hotspot/state", 64,
                         st->cancellable, on_hs_state_read, st);
    substrate_read_async("/android/net/dns.json", 8192, st->cancellable, on_dns_read, st);
    substrate_read_async("/android/net/ports/forward.json", 16384,
                         st->cancellable, on_forwards_read, st);
    substrate_read_async("/android/settings/locale.json", 4096,
                         st->cancellable, on_locale_read, st);
    substrate_read_async("/android/settings/hostname", 256,
                         st->cancellable, on_hostname_read, st);
    substrate_read_async("/android/settings/datetime/timezone", 128,
                         st->cancellable, on_tz_read, st);
    substrate_read_async("/android/settings/datetime/ntp_server", 256,
                         st->cancellable, on_ntp_read, st);
    refresh_ca_certs_async(st);
    substrate_read_async("/android/security/attestation.json", 8192,
                         st->cancellable, on_attest_read, st);
    substrate_read_async("/android/ui/display/info.json", 8192,
                         st->cancellable, on_disp_info_read, st);
    substrate_read_async("/android/apk/governor/processes.json", 32768,
                         st->cancellable, on_gov_procs_read, st);
    substrate_read_async("/android/system/uid2000/state", 64,
                         st->cancellable, on_uid2k_state_read, st);
    substrate_read_async("/android/system/oem/journal.json", 32768,
                         st->cancellable, on_oem_journal_read, st);
    substrate_read_async("/android/hw/usb/list.json", 16384,
                         st->cancellable, on_usb_list_read, st);

    /* Passive FUSE_POLL watchers */
    st->sys_events_w = substrate_watch_jsonl_stream(
        "/android/system/events", on_sys_event, st, NULL);
    st->net_events_w = substrate_watch_jsonl_stream(
        "/android/net/events", on_net_event, st, NULL);
    st->bt_events_w = substrate_watch_jsonl_stream(
        "/android/bluetooth/events", on_bt_event, st, NULL);
    st->usb_events_w = substrate_watch_jsonl_stream(
        "/android/hw/usb/events", on_usb_event, st, NULL);

    gtk_window_present(GTK_WINDOW(st->window));
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer ud) {
    SettingsState *st = (SettingsState *)ud;
    if (st->sys_events_w) substrate_jsonl_watcher_stop(st->sys_events_w);
    if (st->net_events_w) substrate_jsonl_watcher_stop(st->net_events_w);
    if (st->bt_events_w) substrate_jsonl_watcher_stop(st->bt_events_w);
    if (st->usb_events_w) substrate_jsonl_watcher_stop(st->usb_events_w);
    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    if (st->forwards_json_buf) g_string_free(st->forwards_json_buf, TRUE);
}

int main(int argc, char **argv) {
    SettingsState st;
    memset(&st, 0, sizeof(st));
    st.forwards_json_buf = g_string_new("[]");
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.settings", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(st.app, "activate", G_CALLBACK(on_activate), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
