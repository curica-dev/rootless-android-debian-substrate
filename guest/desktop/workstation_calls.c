/*
 * guest/desktop/workstation_calls.c
 *
 * GTK4 + Libadwaita Dual-SIM (DSDS/DSDA) cellular telephony, call control,
 * audio routing, audio_rx.pcm downlink capture, USSD runner, and E.164 SMS chat.
 *
 * Strict Non-Blocking Contract:
 *   All /android/... operations execute strictly via substrate_async_io.h.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "substrate_async_io.h"

typedef struct {
    AdwApplication *app;
    GtkWidget *window;
    AdwToastOverlay *toast_overlay;
    AdwViewStack *stack;

    /* Incoming call banner */
    GtkWidget *incoming_box;
    GtkWidget *incoming_label;
    char *ringing_call_id;

    /* Active call controls */
    GtkWidget *active_box;
    GtkWidget *active_label;
    GtkWidget *hold_btn;
    GtkWidget *mute_btn;
    GtkDropDown *route_dropdown;
    GtkWidget *rx_pcm_toggle;
    GtkWidget *rx_pcm_status;
    char *active_call_id;

    /* Dialer & SIM cards */
    GtkWidget *modem_info_label;
    GtkWidget *sim1_info_label;
    GtkWidget *sim2_info_label;
    GtkDropDown *dial_sim_dd;
    GtkDropDown *def_voice_dd;
    GtkDropDown *def_data_dd;
    GtkDropDown *def_sms_dd;
    GtkWidget *number_entry;

    /* USSD */
    GtkDropDown *ussd_sim_dd;
    GtkWidget *ussd_entry;
    GtkWidget *ussd_output;

    /* SMS */
    GtkDropDown *sms_sim_dd;
    GtkWidget *sms_to_entry;
    GtkWidget *sms_msg_entry;
    GtkWidget *sms_list;

    /* State */
    gboolean voice_pcm_rx;
    gboolean held;
    gboolean muted;
    gboolean rx_capturing;
    gboolean updating_ui;
    guint64 rx_bytes_total;
    char *rx_out_path;
    guint call_timer_id;
    gint64 call_start_us;

    GCancellable *cancellable;
    SubstrateJsonlWatcher *tel_events_w;
    SubstrateJsonlWatcher *sms1_w;
    SubstrateJsonlWatcher *sms2_w;
    SubstrateRawWatcher *rx_pcm_w;
} CallsState;

static void show_toast(CallsState *st, const char *msg) {
    if (!st->toast_overlay || !msg) return;
    AdwToast *t = adw_toast_new(msg);
    adw_toast_set_timeout(t, 3);
    adw_toast_overlay_add_toast(st->toast_overlay, t);
}

static void on_write_toast_done(GObject *source G_GNUC_UNUSED,
                                GAsyncResult *res,
                                gpointer ud) {
    CallsState *st = (CallsState *)ud;
    GError *err = NULL;
    if (!substrate_write_finish(res, &err)) {
        if (err) show_toast(st, err->message);
    }
    g_clear_error(&err);
}

static void refresh_calls_list(CallsState *st);

/* -------------------------------------------------------------------------
 * Telephony Metadata & Dual-SIM Info
 * ------------------------------------------------------------------------- */

static void on_tel_info_read(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer ud) {
    CallsState *st = (CallsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;

    char *mode = substrate_json_get_string(json, "mode");
    gint64 modems = substrate_json_get_int64(json, "modems", 1);
    st->voice_pcm_rx = substrate_json_get_bool(json, "voice_pcm_rx", FALSE);

    char info[160];
    g_snprintf(info, sizeof(info), "Modems: %lld (%s) | Downlink PCM: %s",
               (long long)modems,
               mode ? mode : "DSDS",
               st->voice_pcm_rx ? "Supported (16 kHz s16le)" : "Unavailable");
    gtk_label_set_text(GTK_LABEL(st->modem_info_label), info);
    gtk_widget_set_sensitive(st->rx_pcm_toggle, st->voice_pcm_rx);

    g_free(mode);
    g_free(json);
}

typedef struct {
    CallsState *st;
    int slot;
} SimReadCtx;

static void on_sim_info_read(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer ud) {
    SimReadCtx *ctx = (SimReadCtx *)ud;
    CallsState *st = ctx->st;
    int slot = ctx->slot;
    g_free(ctx);

    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;

    char *carrier = substrate_json_get_string(json, "carrier");
    char *e164 = substrate_json_get_string(json, "e164");
    char *mcc = substrate_json_get_string(json, "mcc_mnc");
    char *rat = substrate_json_get_string(json, "network");
    if (!rat) rat = substrate_json_get_string(json, "rat");
    gint64 dbm = substrate_json_get_int64(json, "signal_dbm", 0);
    gboolean volte = substrate_json_get_bool(json, "volte", FALSE);

    char buf[256];
    g_snprintf(buf, sizeof(buf), "SIM %d: %s (%s) | %s %lld dBm%s",
               slot,
               carrier ? carrier : "No Carrier",
               e164 ? e164 : (mcc ? mcc : "--"),
               rat ? rat : "LTE/5G",
               (long long)dbm,
               volte ? " [VoLTE]" : "");

    GtkWidget *lbl = (slot == 1) ? st->sim1_info_label : st->sim2_info_label;
    if (lbl) gtk_label_set_text(GTK_LABEL(lbl), buf);

    g_free(carrier);
    g_free(e164);
    g_free(mcc);
    g_free(rat);
    g_free(json);
}

typedef struct {
    CallsState *st;
    GtkDropDown *dd;
} DefSlotCtx;

static void on_default_slot_read(GObject *source G_GNUC_UNUSED,
                                 GAsyncResult *res,
                                 gpointer ud) {
    DefSlotCtx *ctx = (DefSlotCtx *)ud;
    CallsState *st = ctx->st;
    GtkDropDown *dd = ctx->dd;
    g_free(ctx);

    GError *err = NULL;
    char *val = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!val) return;
    g_strstrip(val);
    int slot = atoi(val);
    g_free(val);

    if (slot == 1 || slot == 2) {
        st->updating_ui = TRUE;
        gtk_drop_down_set_selected(dd, (guint)(slot - 1));
        st->updating_ui = FALSE;
    }
}

/* -------------------------------------------------------------------------
 * Calls List, Incoming Banner & Active Controls
 * ------------------------------------------------------------------------- */

static gboolean call_elapsed_cb(gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (!st->active_call_id) {
        st->call_timer_id = 0;
        return G_SOURCE_REMOVE;
    }
    gint64 sec = (g_get_monotonic_time() - st->call_start_us) / 1000000;
    char buf[128];
    g_snprintf(buf, sizeof(buf), "Call %s — %02lld:%02lld%s%s",
               st->active_call_id,
               (long long)(sec / 60), (long long)(sec % 60),
               st->held ? " [HELD]" : "",
               st->muted ? " [MUTED]" : "");
    gtk_label_set_text(GTK_LABEL(st->active_label), buf);
    return G_SOURCE_CONTINUE;
}

static void inspect_call_obj_cb(const char *obj_json, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    char *id = substrate_json_get_string(obj_json, "id");
    if (!id) id = substrate_json_get_string(obj_json, "call_id");
    char *state = substrate_json_get_string(obj_json, "state");
    char *num = substrate_json_get_string(obj_json, "e164");
    if (!num) num = substrate_json_get_string(obj_json, "number");
    gint64 slot = substrate_json_get_int64(obj_json, "slot", 1);

    if (state && (g_ascii_strcasecmp(state, "RINGING") == 0 ||
                  g_ascii_strcasecmp(state, "INCOMING") == 0)) {
        g_free(st->ringing_call_id);
        st->ringing_call_id = g_strdup(id ? id : "current");
        char msg[160];
        g_snprintf(msg, sizeof(msg), "Incoming Call on SIM %lld: %s",
                   (long long)slot, num ? num : "Unknown");
        gtk_label_set_text(GTK_LABEL(st->incoming_label), msg);
        gtk_widget_set_visible(st->incoming_box, TRUE);
    } else if (state && (g_ascii_strcasecmp(state, "ACTIVE") == 0 ||
                         g_ascii_strcasecmp(state, "HOLDING") == 0 ||
                         g_ascii_strcasecmp(state, "DIALING") == 0)) {
        gboolean was_active = (st->active_call_id != NULL);
        g_free(st->active_call_id);
        st->active_call_id = g_strdup(id ? id : "current");
        st->held = (g_ascii_strcasecmp(state, "HOLDING") == 0);
        if (!was_active) {
            st->call_start_us = g_get_monotonic_time();
            if (!st->call_timer_id) {
                st->call_timer_id = g_timeout_add_seconds(1, call_elapsed_cb, st);
            }
        }
        char msg[160];
        g_snprintf(msg, sizeof(msg), "%s (SIM %lld) — %s",
                   num ? num : "Active Call", (long long)slot, state);
        gtk_label_set_text(GTK_LABEL(st->active_label), msg);
        gtk_widget_set_visible(st->active_box, TRUE);
    }

    g_free(id);
    g_free(state);
    g_free(num);
}

static void on_calls_list_read(GObject *source G_GNUC_UNUSED,
                               GAsyncResult *res,
                               gpointer ud) {
    CallsState *st = (CallsState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;

    g_clear_pointer(&st->ringing_call_id, g_free);
    g_clear_pointer(&st->active_call_id, g_free);
    gtk_widget_set_visible(st->incoming_box, FALSE);
    gtk_widget_set_visible(st->active_box, FALSE);

    substrate_json_iter_array_objects(json, inspect_call_obj_cb, st);
    g_free(json);
}

static void refresh_calls_list(CallsState *st) {
    substrate_read_async("/android/telephony/calls/list.json", 32768,
                         st->cancellable, on_calls_list_read, st);
}

/* -------------------------------------------------------------------------
 * audio_rx.pcm 16 kHz s16le Downlink Capture (FUSE_POLL + GTask sink)
 * ------------------------------------------------------------------------- */

typedef struct {
    char *path;
    guint8 *bytes;
    gsize len;
} PcmWriteReq;

static void pcm_write_req_free(gpointer p) {
    PcmWriteReq *r = (PcmWriteReq *)p;
    if (!r) return;
    g_free(r->path);
    g_free(r->bytes);
    g_free(r);
}

static void pcm_append_thread(GTask *task,
                              gpointer source_object G_GNUC_UNUSED,
                              gpointer task_data,
                              GCancellable *cancellable G_GNUC_UNUSED) {
    PcmWriteReq *r = (PcmWriteReq *)task_data;
    int fd = open(r->path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
        gsize off = 0;
        while (off < r->len) {
            ssize_t n = write(fd, r->bytes + off, r->len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            off += (gsize)n;
        }
        close(fd);
    }
    g_task_return_boolean(task, TRUE);
}

static void on_pcm_rx_chunk(const guint8 *data, gsize len, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (!st->rx_capturing || len == 0) return;
    st->rx_bytes_total += len;

    char status[96];
    g_snprintf(status, sizeof(status), "Capturing 16 kHz s16le -> %s (%.1f KB)",
               st->rx_out_path, (double)st->rx_bytes_total / 1024.0);
    gtk_label_set_text(GTK_LABEL(st->rx_pcm_status), status);

    GTask *t = g_task_new(NULL, st->cancellable, NULL, NULL);
    PcmWriteReq *r = g_new0(PcmWriteReq, 1);
    r->path = g_strdup(st->rx_out_path);
    r->bytes = (guint8 *)g_memdup2(data, len);
    r->len = len;
    g_task_set_task_data(t, r, pcm_write_req_free);
    g_task_run_in_thread(t, pcm_append_thread);
    g_object_unref(t);
}

static void on_rx_pcm_toggled(GtkCheckButton *btn, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    gboolean active = gtk_check_button_get_active(btn);
    st->rx_capturing = active;
    if (active) {
        st->rx_bytes_total = 0;
        if (!st->rx_pcm_w) {
            st->rx_pcm_w = substrate_watch_raw_stream(
                "/android/telephony/calls/audio_rx.pcm",
                on_pcm_rx_chunk, st, NULL);
        }
        gtk_label_set_text(GTK_LABEL(st->rx_pcm_status), "Listening on audio_rx.pcm…");
    } else {
        if (st->rx_pcm_w) {
            substrate_raw_watcher_stop(st->rx_pcm_w);
            st->rx_pcm_w = NULL;
        }
        gtk_label_set_text(GTK_LABEL(st->rx_pcm_status), "Downlink PCM capture idle");
    }
}

/* -------------------------------------------------------------------------
 * Call Control Button Callbacks
 * ------------------------------------------------------------------------- */

static void on_dial_pad_clicked(GtkButton *btn, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *lbl = gtk_button_get_label(btn);
    const char *cur = gtk_editable_get_text(GTK_EDITABLE(st->number_entry));
    if (!lbl) return;

    if (strcmp(lbl, "⌫") == 0) {
        gsize len = cur ? strlen(cur) : 0;
        if (len > 0) {
            char *next = g_strndup(cur, len - 1);
            gtk_editable_set_text(GTK_EDITABLE(st->number_entry), next);
            g_free(next);
        }
    } else {
        char *next = g_strdup_printf("%s%s", cur ? cur : "", lbl);
        gtk_editable_set_text(GTK_EDITABLE(st->number_entry), next);
        g_free(next);
    }
}

static void on_call_start_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *num = gtk_editable_get_text(GTK_EDITABLE(st->number_entry));
    if (!num || !num[0]) {
        show_toast(st, "Enter an E.164 phone number");
        return;
    }
    int slot = (int)gtk_drop_down_get_selected(st->dial_sim_dd) + 1;
    char payload[128];
    g_snprintf(payload, sizeof(payload), "%d %s", slot, num);
    substrate_write_async("/android/telephony/calls/start", payload, -1,
                          st->cancellable, on_write_toast_done, st);
    show_toast(st, "Dialing…");
    refresh_calls_list(st);
}

static void on_answer_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *cid = st->ringing_call_id ? st->ringing_call_id : "current";
    substrate_write_async("/android/telephony/calls/answer", cid, -1,
                          st->cancellable, on_write_toast_done, st);
    gtk_widget_set_visible(st->incoming_box, FALSE);
    refresh_calls_list(st);
}

static void on_reject_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *cid = st->ringing_call_id ? st->ringing_call_id : "all";
    substrate_write_async("/android/telephony/calls/stop", cid, -1,
                          st->cancellable, on_write_toast_done, st);
    gtk_widget_set_visible(st->incoming_box, FALSE);
}

static void on_hangup_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *cid = st->active_call_id ? st->active_call_id : "all";
    substrate_write_async("/android/telephony/calls/stop", cid, -1,
                          st->cancellable, on_write_toast_done, st);
    g_clear_pointer(&st->active_call_id, g_free);
    gtk_widget_set_visible(st->active_box, FALSE);
}

static void on_hold_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    st->held = !st->held;
    substrate_write_async("/android/telephony/calls/hold", st->held ? "1" : "0", 1,
                          st->cancellable, on_write_toast_done, st);
    gtk_button_set_label(GTK_BUTTON(st->hold_btn), st->held ? "Resume" : "Hold");
}

static void on_mute_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    st->muted = !st->muted;
    substrate_write_async("/android/telephony/calls/mute", st->muted ? "1" : "0", 1,
                          st->cancellable, on_write_toast_done, st);
    gtk_button_set_label(GTK_BUTTON(st->mute_btn), st->muted ? "Unmute" : "Mute");
}

static void on_route_selected(GObject *obj, GParamSpec *pspec G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->updating_ui) return;
    static const char *routes[4] = { "earpiece", "speaker", "bluetooth", "wired" };
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(obj));
    if (sel < 4) {
        substrate_write_async("/android/telephony/calls/route", routes[sel], -1,
                              st->cancellable, on_write_toast_done, st);
    }
}

static void on_dtmf_clicked(GtkButton *btn, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *d = gtk_button_get_label(btn);
    if (!d) return;
    substrate_write_async("/android/telephony/calls/dtmf", d, 1,
                          st->cancellable, on_write_toast_done, st);
}

static void on_def_voice_changed(GObject *obj, GParamSpec *pspec G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->updating_ui) return;
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(obj));
    substrate_write_async("/android/telephony/default_voice", (sel == 1) ? "2" : "1", 1,
                          st->cancellable, on_write_toast_done, st);
}

static void on_def_data_changed(GObject *obj, GParamSpec *pspec G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->updating_ui) return;
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(obj));
    substrate_write_async("/android/telephony/default_data", (sel == 1) ? "2" : "1", 1,
                          st->cancellable, on_write_toast_done, st);
}

static void on_def_sms_changed(GObject *obj, GParamSpec *pspec G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->updating_ui) return;
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(obj));
    substrate_write_async("/android/telephony/default_sms", (sel == 1) ? "2" : "1", 1,
                          st->cancellable, on_write_toast_done, st);
}

/* -------------------------------------------------------------------------
 * USSD Runner
 * ------------------------------------------------------------------------- */

static void on_ussd_done(GObject *source G_GNUC_UNUSED,
                         GAsyncResult *res,
                         gpointer ud) {
    CallsState *st = (CallsState *)ud;
    GError *err = NULL;
    char *reply = substrate_transact_finish(res, NULL, &err);
    if (!reply) {
        gtk_label_set_text(GTK_LABEL(st->ussd_output),
                           err ? err->message : "USSD request failed");
        g_clear_error(&err);
        return;
    }
    g_strstrip(reply);
    gtk_label_set_text(GTK_LABEL(st->ussd_output),
                       reply[0] ? reply : "(Empty carrier USSD response)");
    g_free(reply);
}

static void on_ussd_run_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *code = gtk_editable_get_text(GTK_EDITABLE(st->ussd_entry));
    if (!code || !code[0]) {
        show_toast(st, "Enter a USSD short code (e.g. *8000#)");
        return;
    }
    int slot = (int)gtk_drop_down_get_selected(st->ussd_sim_dd) + 1;
    char path[128];
    g_snprintf(path, sizeof(path), "/android/telephony/sims/%d/ussd", slot);
    gtk_label_set_text(GTK_LABEL(st->ussd_output), "Sending USSD over baseband…");
    substrate_transact_async(path, code, -1, 8192,
                             st->cancellable, on_ussd_done, st);
}

/* -------------------------------------------------------------------------
 * E.164 SMS Chat
 * ------------------------------------------------------------------------- */

static void append_sms_bubble(CallsState *st, int slot, const char *peer,
                              const char *body, const char *dir_tag) {
    if (!st->sms_list || !body) return;
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(row, "card");
    gtk_widget_set_margin_top(row, 4);
    gtk_widget_set_margin_bottom(row, 4);
    gtk_widget_set_margin_start(row, 6);
    gtk_widget_set_margin_end(row, 6);

    char hdr[160];
    g_snprintf(hdr, sizeof(hdr), "SIM %d | %s: %s",
               slot, dir_tag, peer ? peer : "Unknown");
    GtkWidget *hl = gtk_label_new(hdr);
    gtk_widget_add_css_class(hl, "caption");
    gtk_label_set_xalign(GTK_LABEL(hl), 0.0f);
    gtk_box_append(GTK_BOX(row), hl);

    GtkWidget *bl = gtk_label_new(body);
    gtk_label_set_wrap(GTK_LABEL(bl), TRUE);
    gtk_label_set_xalign(GTK_LABEL(bl), 0.0f);
    gtk_box_append(GTK_BOX(row), bl);

    gtk_list_box_append(GTK_LIST_BOX(st->sms_list), row);
}

static void handle_sms_jsonl_line(CallsState *st, int slot, const char *line) {
    if (!line || !line[0]) return;
    char *from = substrate_json_get_string(line, "from");
    char *to = substrate_json_get_string(line, "to");
    char *body = substrate_json_get_string(line, "body");
    if (!body) body = substrate_json_get_string(line, "text");
    const char *peer = from ? from : (to ? to : "Unknown");
    const char *tag = from ? "From" : "To";
    if (body) append_sms_bubble(st, slot, peer, body, tag);
    g_free(from);
    g_free(to);
    g_free(body);
}

static void on_sms1_line(const char *line, gpointer ud) {
    handle_sms_jsonl_line((CallsState *)ud, 1, line);
}

static void on_sms2_line(const char *line, gpointer ud) {
    handle_sms_jsonl_line((CallsState *)ud, 2, line);
}

typedef struct {
    CallsState *st;
    int slot;
} SmsReadCtx;

static void on_sms_inbox_read(GObject *source G_GNUC_UNUSED,
                              GAsyncResult *res,
                              gpointer ud) {
    SmsReadCtx *ctx = (SmsReadCtx *)ud;
    CallsState *st = ctx->st;
    int slot = ctx->slot;
    g_free(ctx);

    GError *err = NULL;
    char *txt = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!txt) return;

    char **lines = g_strsplit(txt, "\n", -1);
    for (int i = 0; lines && lines[i]; i++) {
        g_strstrip(lines[i]);
        if (lines[i][0] == '{') {
            handle_sms_jsonl_line(st, slot, lines[i]);
        }
    }
    g_strfreev(lines);
    g_free(txt);
}

static void on_sms_send_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    const char *to = gtk_editable_get_text(GTK_EDITABLE(st->sms_to_entry));
    const char *body = gtk_editable_get_text(GTK_EDITABLE(st->sms_msg_entry));
    if (!to || !to[0] || !body || !body[0]) {
        show_toast(st, "Enter E.164 recipient and message text");
        return;
    }

    int slot = (int)gtk_drop_down_get_selected(st->sms_sim_dd) + 1;
    char *esc_to = substrate_json_escape(to);
    char *esc_body = substrate_json_escape(body);
    char *payload = g_strdup_printf("{\"to\":\"%s\",\"body\":\"%s\"}", esc_to, esc_body);
    char path[128];
    g_snprintf(path, sizeof(path), "/android/telephony/sims/%d/sms_send", slot);

    substrate_write_async(path, payload, -1, st->cancellable, on_write_toast_done, st);
    append_sms_bubble(st, slot, to, body, "Sent");
    gtk_editable_set_text(GTK_EDITABLE(st->sms_msg_entry), "");

    g_free(payload);
    g_free(esc_to);
    g_free(esc_body);
}

static void on_telephony_event_line(const char *line, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    char *ev = substrate_json_get_string(line, "event");
    if (!ev) return;

    if (strcmp(ev, "RINGING") == 0 || strcmp(ev, "ACTIVE") == 0 || strcmp(ev, "ENDED") == 0) {
        refresh_calls_list(st);
    } else if (strcmp(ev, "SMS_RECEIVED") == 0) {
        int slot = (int)substrate_json_get_int64(line, "slot", 1);
        handle_sms_jsonl_line(st, slot, line);
    }
    g_free(ev);
}

/* -------------------------------------------------------------------------
 * UI Construction
 * ------------------------------------------------------------------------- */

static GtkWidget *build_dialer_page(CallsState *st) {
    GtkWidget *sc = gtk_scrolled_window_new();
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 14);
    gtk_widget_set_margin_bottom(vbox, 14);
    gtk_widget_set_margin_start(vbox, 14);
    gtk_widget_set_margin_end(vbox, 14);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), vbox);

    st->modem_info_label = gtk_label_new("Querying /android/telephony/info.json…");
    gtk_label_set_xalign(GTK_LABEL(st->modem_info_label), 0.0f);
    gtk_box_append(GTK_BOX(vbox), st->modem_info_label);

    st->sim1_info_label = gtk_label_new("SIM 1: Checking…");
    gtk_label_set_xalign(GTK_LABEL(st->sim1_info_label), 0.0f);
    gtk_box_append(GTK_BOX(vbox), st->sim1_info_label);

    st->sim2_info_label = gtk_label_new("SIM 2: Checking…");
    gtk_label_set_xalign(GTK_LABEL(st->sim2_info_label), 0.0f);
    gtk_box_append(GTK_BOX(vbox), st->sim2_info_label);

    const char * const sim_opts[] = { "SIM 1", "SIM 2", NULL };
    GtkWidget *def_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(def_box), gtk_label_new("Voice:"));
    st->def_voice_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    g_signal_connect(st->def_voice_dd, "notify::selected", G_CALLBACK(on_def_voice_changed), st);
    gtk_box_append(GTK_BOX(def_box), GTK_WIDGET(st->def_voice_dd));

    gtk_box_append(GTK_BOX(def_box), gtk_label_new("Data:"));
    st->def_data_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    g_signal_connect(st->def_data_dd, "notify::selected", G_CALLBACK(on_def_data_changed), st);
    gtk_box_append(GTK_BOX(def_box), GTK_WIDGET(st->def_data_dd));

    gtk_box_append(GTK_BOX(def_box), gtk_label_new("SMS:"));
    st->def_sms_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    g_signal_connect(st->def_sms_dd, "notify::selected", G_CALLBACK(on_def_sms_changed), st);
    gtk_box_append(GTK_BOX(def_box), GTK_WIDGET(st->def_sms_dd));
    gtk_box_append(GTK_BOX(vbox), def_box);

    GtkWidget *dial_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    st->dial_sim_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    gtk_box_append(GTK_BOX(dial_row), GTK_WIDGET(st->dial_sim_dd));
    st->number_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->number_entry), "+15550100 (E.164)");
    gtk_widget_set_hexpand(st->number_entry, TRUE);
    gtk_box_append(GTK_BOX(dial_row), st->number_entry);
    gtk_box_append(GTK_BOX(vbox), dial_row);

    GtkWidget *pad = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(pad), 8);
    gtk_grid_set_column_spacing(GTK_GRID(pad), 8);
    gtk_grid_set_column_homogeneous(GTK_GRID(pad), TRUE);
    const char *keys[15] = {
        "1", "2", "3",
        "4", "5", "6",
        "7", "8", "9",
        "*", "0", "#",
        "+", "⌫", ""
    };
    for (int i = 0; i < 14; i++) {
        GtkWidget *b = gtk_button_new_with_label(keys[i]);
        g_signal_connect(b, "clicked", G_CALLBACK(on_dial_pad_clicked), st);
        gtk_grid_attach(GTK_GRID(pad), b, i % 3, i / 3, 1, 1);
    }
    GtkWidget *call_btn = gtk_button_new_with_label("Call");
    gtk_widget_add_css_class(call_btn, "suggested-action");
    g_signal_connect(call_btn, "clicked", G_CALLBACK(on_call_start_clicked), st);
    gtk_grid_attach(GTK_GRID(pad), call_btn, 2, 4, 1, 1);
    gtk_box_append(GTK_BOX(vbox), pad);

    return sc;
}

static GtkWidget *build_sms_page(CallsState *st) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(vbox, 10);
    gtk_widget_set_margin_bottom(vbox, 10);
    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);

    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(sc, TRUE);
    st->sms_list = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), st->sms_list);
    gtk_box_append(GTK_BOX(vbox), sc);

    GtkWidget *to_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const char * const sim_opts[] = { "SIM 1", "SIM 2", NULL };
    st->sms_sim_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    gtk_box_append(GTK_BOX(to_row), GTK_WIDGET(st->sms_sim_dd));
    st->sms_to_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->sms_to_entry), "Recipient E.164 (+55...)");
    gtk_widget_set_hexpand(st->sms_to_entry, TRUE);
    gtk_box_append(GTK_BOX(to_row), st->sms_to_entry);
    gtk_box_append(GTK_BOX(vbox), to_row);

    GtkWidget *msg_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    st->sms_msg_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->sms_msg_entry), "SMS message…");
    gtk_widget_set_hexpand(st->sms_msg_entry, TRUE);
    g_signal_connect(st->sms_msg_entry, "activate", G_CALLBACK(on_sms_send_clicked), st);
    GtkWidget *send_btn = gtk_button_new_with_label("Send");
    gtk_widget_add_css_class(send_btn, "suggested-action");
    g_signal_connect(send_btn, "clicked", G_CALLBACK(on_sms_send_clicked), st);
    gtk_box_append(GTK_BOX(msg_row), st->sms_msg_entry);
    gtk_box_append(GTK_BOX(msg_row), send_btn);
    gtk_box_append(GTK_BOX(vbox), msg_row);

    return vbox;
}

static GtkWidget *build_ussd_page(CallsState *st) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 14);
    gtk_widget_set_margin_bottom(vbox, 14);
    gtk_widget_set_margin_start(vbox, 14);
    gtk_widget_set_margin_end(vbox, 14);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    const char * const sim_opts[] = { "SIM 1", "SIM 2", NULL };
    st->ussd_sim_dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(sim_opts));
    gtk_box_append(GTK_BOX(row), GTK_WIDGET(st->ussd_sim_dd));

    st->ussd_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st->ussd_entry), "*8000# or *#06#");
    gtk_widget_set_hexpand(st->ussd_entry, TRUE);
    gtk_box_append(GTK_BOX(row), st->ussd_entry);

    GtkWidget *run_btn = gtk_button_new_with_label("Run USSD");
    gtk_widget_add_css_class(run_btn, "suggested-action");
    g_signal_connect(run_btn, "clicked", G_CALLBACK(on_ussd_run_clicked), st);
    gtk_box_append(GTK_BOX(row), run_btn);
    gtk_box_append(GTK_BOX(vbox), row);

    st->ussd_output = gtk_label_new("Carrier USSD response appears here.");
    gtk_label_set_wrap(GTK_LABEL(st->ussd_output), TRUE);
    gtk_label_set_xalign(GTK_LABEL(st->ussd_output), 0.0f);
    gtk_widget_add_css_class(st->ussd_output, "card");
    gtk_box_append(GTK_BOX(vbox), st->ussd_output);

    return vbox;
}

static void on_activate(GtkApplication *app, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->window) {
        gtk_window_present(GTK_WINDOW(st->window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);

    st->window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(st->window), "Workstation Calls & SMS");
    gtk_window_set_default_size(GTK_WINDOW(st->window), 460, 740);

    st->toast_overlay = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(st->window),
                                       GTK_WIDGET(st->toast_overlay));

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toast_overlay_set_child(st->toast_overlay, tv);

    GtkWidget *hb = adw_header_bar_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), hb);

    GtkWidget *main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), main_box);

    /* Incoming call banner */
    st->incoming_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_start(st->incoming_box, 12);
    gtk_widget_set_margin_end(st->incoming_box, 12);
    gtk_widget_add_css_class(st->incoming_box, "card");
    st->incoming_label = gtk_label_new("Incoming Call");
    gtk_widget_set_hexpand(st->incoming_label, TRUE);
    gtk_box_append(GTK_BOX(st->incoming_box), st->incoming_label);
    GtkWidget *ans_b = gtk_button_new_with_label("Answer");
    gtk_widget_add_css_class(ans_b, "suggested-action");
    g_signal_connect(ans_b, "clicked", G_CALLBACK(on_answer_clicked), st);
    GtkWidget *rej_b = gtk_button_new_with_label("Decline");
    gtk_widget_add_css_class(rej_b, "destructive-action");
    g_signal_connect(rej_b, "clicked", G_CALLBACK(on_reject_clicked), st);
    gtk_box_append(GTK_BOX(st->incoming_box), ans_b);
    gtk_box_append(GTK_BOX(st->incoming_box), rej_b);
    gtk_widget_set_visible(st->incoming_box, FALSE);
    gtk_box_append(GTK_BOX(main_box), st->incoming_box);

    /* Active call control panel */
    st->active_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(st->active_box, 12);
    gtk_widget_set_margin_end(st->active_box, 12);
    gtk_widget_add_css_class(st->active_box, "card");
    st->active_label = gtk_label_new("Active Call");
    gtk_box_append(GTK_BOX(st->active_box), st->active_label);

    GtkWidget *ctl_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    st->hold_btn = gtk_button_new_with_label("Hold");
    g_signal_connect(st->hold_btn, "clicked", G_CALLBACK(on_hold_clicked), st);
    st->mute_btn = gtk_button_new_with_label("Mute");
    g_signal_connect(st->mute_btn, "clicked", G_CALLBACK(on_mute_clicked), st);
    const char * const routes[] = { "earpiece", "speaker", "bluetooth", "wired", NULL };
    st->route_dropdown = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(routes));
    g_signal_connect(st->route_dropdown, "notify::selected", G_CALLBACK(on_route_selected), st);
    GtkWidget *hang_btn = gtk_button_new_with_label("Hangup");
    gtk_widget_add_css_class(hang_btn, "destructive-action");
    g_signal_connect(hang_btn, "clicked", G_CALLBACK(on_hangup_clicked), st);

    gtk_box_append(GTK_BOX(ctl_row), st->hold_btn);
    gtk_box_append(GTK_BOX(ctl_row), st->mute_btn);
    gtk_box_append(GTK_BOX(ctl_row), GTK_WIDGET(st->route_dropdown));
    gtk_box_append(GTK_BOX(ctl_row), hang_btn);
    gtk_box_append(GTK_BOX(st->active_box), ctl_row);

    /* In-call DTMF row */
    GtkWidget *dtmf_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 2);
    const char *dtmf_syms[12] = { "1","2","3","4","5","6","7","8","9","*","0","#" };
    for (int i = 0; i < 12; i++) {
        GtkWidget *db = gtk_button_new_with_label(dtmf_syms[i]);
        g_signal_connect(db, "clicked", G_CALLBACK(on_dtmf_clicked), st);
        gtk_box_append(GTK_BOX(dtmf_row), db);
    }
    gtk_box_append(GTK_BOX(st->active_box), dtmf_row);

    /* audio_rx.pcm Downlink Toggle */
    GtkWidget *pcm_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    st->rx_pcm_toggle = gtk_check_button_new_with_label("Record audio_rx.pcm (16 kHz s16le)");
    gtk_widget_set_sensitive(st->rx_pcm_toggle, FALSE);
    g_signal_connect(st->rx_pcm_toggle, "toggled", G_CALLBACK(on_rx_pcm_toggled), st);
    st->rx_pcm_status = gtk_label_new("Idle");
    gtk_box_append(GTK_BOX(pcm_row), st->rx_pcm_toggle);
    gtk_box_append(GTK_BOX(pcm_row), st->rx_pcm_status);
    gtk_box_append(GTK_BOX(st->active_box), pcm_row);

    gtk_widget_set_visible(st->active_box, FALSE);
    gtk_box_append(GTK_BOX(main_box), st->active_box);

    /* ViewStack: Dialer / SMS / USSD */
    st->stack = ADW_VIEW_STACK(adw_view_stack_new());
    gtk_widget_set_vexpand(GTK_WIDGET(st->stack), TRUE);
    adw_view_stack_add_titled_with_icon(st->stack, build_dialer_page(st),
                                        "dialer", "Dialer", "call-start-symbolic");
    adw_view_stack_add_titled_with_icon(st->stack, build_sms_page(st),
                                        "sms", "SMS", "mail-unread-symbolic");
    adw_view_stack_add_titled_with_icon(st->stack, build_ussd_page(st),
                                        "ussd", "USSD", "utilities-terminal-symbolic");
    gtk_box_append(GTK_BOX(main_box), GTK_WIDGET(st->stack));

    GtkWidget *switcher = adw_view_switcher_bar_new();
    adw_view_switcher_bar_set_stack(ADW_VIEW_SWITCHER_BAR(switcher), st->stack);
    adw_view_switcher_bar_set_reveal(ADW_VIEW_SWITCHER_BAR(switcher), TRUE);
    adw_toolbar_view_add_bottom_bar(ADW_TOOLBAR_VIEW(tv), switcher);

    /* Async reads & FUSE_POLL watchers */
    substrate_read_async("/android/telephony/info.json", 4096,
                         st->cancellable, on_tel_info_read, st);

    SimReadCtx *s1 = g_new0(SimReadCtx, 1); s1->st = st; s1->slot = 1;
    substrate_read_async("/android/telephony/sims/1/info.json", 4096,
                         st->cancellable, on_sim_info_read, s1);
    SimReadCtx *s2 = g_new0(SimReadCtx, 1); s2->st = st; s2->slot = 2;
    substrate_read_async("/android/telephony/sims/2/info.json", 4096,
                         st->cancellable, on_sim_info_read, s2);

    DefSlotCtx *dv = g_new0(DefSlotCtx, 1); dv->st = st; dv->dd = st->def_voice_dd;
    substrate_read_async("/android/telephony/default_voice", 16,
                         st->cancellable, on_default_slot_read, dv);
    DefSlotCtx *dd = g_new0(DefSlotCtx, 1); dd->st = st; dd->dd = st->def_data_dd;
    substrate_read_async("/android/telephony/default_data", 16,
                         st->cancellable, on_default_slot_read, dd);
    DefSlotCtx *ds = g_new0(DefSlotCtx, 1); ds->st = st; ds->dd = st->def_sms_dd;
    substrate_read_async("/android/telephony/default_sms", 16,
                         st->cancellable, on_default_slot_read, ds);

    SmsReadCtx *r1 = g_new0(SmsReadCtx, 1); r1->st = st; r1->slot = 1;
    substrate_read_async("/android/telephony/sims/1/sms_inbox.jsonl", 65536,
                         st->cancellable, on_sms_inbox_read, r1);
    SmsReadCtx *r2 = g_new0(SmsReadCtx, 1); r2->st = st; r2->slot = 2;
    substrate_read_async("/android/telephony/sims/2/sms_inbox.jsonl", 65536,
                         st->cancellable, on_sms_inbox_read, r2);

    refresh_calls_list(st);

    st->tel_events_w = substrate_watch_jsonl_stream(
        "/android/telephony/events", on_telephony_event_line, st, NULL);
    st->sms1_w = substrate_watch_jsonl_stream(
        "/android/telephony/sims/1/sms_inbox.jsonl", on_sms1_line, st, NULL);
    st->sms2_w = substrate_watch_jsonl_stream(
        "/android/telephony/sims/2/sms_inbox.jsonl", on_sms2_line, st, NULL);

    gtk_window_present(GTK_WINDOW(st->window));
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer ud) {
    CallsState *st = (CallsState *)ud;
    if (st->tel_events_w) substrate_jsonl_watcher_stop(st->tel_events_w);
    if (st->sms1_w) substrate_jsonl_watcher_stop(st->sms1_w);
    if (st->sms2_w) substrate_jsonl_watcher_stop(st->sms2_w);
    if (st->rx_pcm_w) substrate_raw_watcher_stop(st->rx_pcm_w);
    if (st->call_timer_id) g_source_remove(st->call_timer_id);
    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    g_free(st->ringing_call_id);
    g_free(st->active_call_id);
    g_free(st->rx_out_path);
}

int main(int argc, char **argv) {
    CallsState st;
    memset(&st, 0, sizeof(st));
    st.rx_out_path = g_strdup("/tmp/substrate-call-rx.pcm");
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.calls", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(st.app, "activate", G_CALLBACK(on_activate), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
