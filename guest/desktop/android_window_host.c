/*
 * guest/desktop/android_window_host.c
 *
 * Resizable GTK4 + Libadwaita [APK] VirtualDisplay host window inside Phoc.
 *
 * Features:
 *   - Presents Android VirtualDisplay shared-memory framebuffer via GdkMemoryTexture
 *   - Forwards pointer/touch, scroll, and keyboard input asynchronously
 *   - Sends debounced live "WxH@DPI" writes to /android/apk/packages/<pkg>/resize
 *   - Watches /android/apk/events for VDM_FALLBACK (LockTask) and WINDOW_CLOSE
 *   - Watches /android/apk/packages/<pkg>/io/{stdout,stderr} in toggleable log pane
 *
 * Strict Non-Blocking Contract:
 *   All /android/... operations execute strictly via substrate_async_io.h.
 */
#define _GNU_SOURCE

#include <adwaita.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "substrate_async_io.h"

#define VD_SHM_MAGIC 0x53564446U /* "SVDF" */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format; /* 0 = BGRA8888, 1 = RGBA8888 */
    _Atomic uint32_t seq;
    uint32_t data_offset;
    uint8_t reserved[32];
} SubstrateVdShmHeader;

typedef struct {
    AdwApplication *app;
    GtkWidget *window;
    GtkWidget *main_stack;
    GtkWidget *viewport_area;
    GtkWidget *picture;
    GtkWidget *status_bar;
    GtkWidget *locktask_page;
    GtkWidget *log_revealer;
    GtkTextView *log_view;
    GtkDropDown *tier_dropdown;
    GtkWidget *freeze_btn;

    char *pkg_name;
    char *app_label;
    char *stdin_mode;
    char *shm_path;
    int shm_fd;
    void *shm_map;
    gsize shm_size;
    uint32_t last_seq;
    GdkTexture *current_tex;

    int req_width;
    int req_height;
    int req_dpi;
    int cur_width;
    int cur_height;
    guint resize_timer_id;
    guint tick_id;
    guint fb_poll_timer_id;
    gboolean fb_poll_inflight;
    int fb_width;
    int fb_height;
    gint64 last_motion_us;
    gboolean pointer_down;
    gboolean frozen;
    gboolean stop_on_close;
    gboolean closing;
    gboolean updating_tier;

    GCancellable *cancellable;
    SubstrateJsonlWatcher *apk_events_w;
    SubstrateJsonlWatcher *stdout_w;
    SubstrateJsonlWatcher *stderr_w;
} HostWinState;

static void on_simple_write_done(GObject *source G_GNUC_UNUSED,
                                 GAsyncResult *res,
                                 gpointer ud G_GNUC_UNUSED) {
    GError *err = NULL;
    (void)substrate_write_finish(res, &err);
    g_clear_error(&err);
}

static void append_log_line(HostWinState *st, const char *prefix, const char *line) {
    if (!st->log_view || !line) return;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(st->log_view);
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);
    char *full = g_strdup_printf("[%s] %s\n", prefix, line);
    gtk_text_buffer_insert(buf, &end, full, -1);
    g_free(full);

    if (gtk_text_buffer_get_line_count(buf) > 500) {
        GtkTextIter start, cut;
        gtk_text_buffer_get_start_iter(buf, &start);
        gtk_text_buffer_get_iter_at_line(buf, &cut, 100);
        gtk_text_buffer_delete(buf, &start, &cut);
    }
}

static void unmap_shm(HostWinState *st) {
    if (st->shm_map && st->shm_map != MAP_FAILED && st->shm_size > 0) {
        munmap(st->shm_map, st->shm_size);
    }
    st->shm_map = NULL;
    st->shm_size = 0;
    if (st->shm_fd >= 0) {
        close(st->shm_fd);
        st->shm_fd = -1;
    }
}

typedef struct {
    int fd;
    char *shm_path;
} ShmOpenReq;

typedef struct {
    int fd;
    void *map;
    gsize size;
} ShmOpenRes;

static void shm_open_req_free(gpointer p) {
    ShmOpenReq *r = (ShmOpenReq *)p;
    if (!r) return;
    if (r->fd >= 0) close(r->fd);
    g_free(r->shm_path);
    g_free(r);
}

static void shm_open_res_free(gpointer p) {
    ShmOpenRes *r = (ShmOpenRes *)p;
    if (!r) return;
    if (r->map && r->map != MAP_FAILED && r->size > 0) munmap(r->map, r->size);
    if (r->fd >= 0) close(r->fd);
    g_free(r);
}

static void shm_map_thread(GTask *task,
                           gpointer source_object G_GNUC_UNUSED,
                           gpointer task_data,
                           GCancellable *cancellable G_GNUC_UNUSED) {
    ShmOpenReq *req = (ShmOpenReq *)task_data;
    int fd = req->fd;
    req->fd = -1;

    if (fd < 0 && req->shm_path && req->shm_path[0] != '\0') {
        fd = open(req->shm_path, O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                                "VirtualDisplay shm not present");
        return;
    }

    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size <= 0) {
        int err = errno;
        close(fd);
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "Invalid shm size");
        return;
    }

    gsize sz = (gsize)sb.st_size;
    void *m = mmap(NULL, sz, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        int err = errno;
        close(fd);
        g_task_return_new_error(task, G_IO_ERROR, g_io_error_from_errno(err),
                                "mmap shm failed");
        return;
    }

    ShmOpenRes *res = g_new0(ShmOpenRes, 1);
    res->fd = fd;
    res->map = m;
    res->size = sz;
    g_task_return_pointer(task, res, shm_open_res_free);
}

static void present_svdf_bytes(HostWinState *st, const uint8_t *buf, gsize sz) {
    if (!buf || sz < 16) return;
    const SubstrateVdShmHeader *hdr = (const SubstrateVdShmHeader *)buf;
    uint32_t w = 0, h = 0, stride = 0, seq = 0, off = 0, fmt = 0;
    if (hdr->magic == VD_SHM_MAGIC && sz >= sizeof(*hdr)) {
        seq = hdr->seq;
        if (seq == st->last_seq) return;
        w = hdr->width;
        h = hdr->height;
        stride = hdr->stride ? hdr->stride : (w * 4U);
        fmt = hdr->format;
        off = hdr->data_offset ? hdr->data_offset : (uint32_t)sizeof(*hdr);
    } else {
        w = (uint32_t)(st->cur_width > 0 ? st->cur_width : st->req_width);
        h = (uint32_t)(st->cur_height > 0 ? st->cur_height : st->req_height);
        stride = w * 4U;
        off = 0;
        seq = st->last_seq + 1;
    }

    if (w == 0 || h == 0 || (gsize)off + (gsize)stride * (gsize)h > sz) {
        return;
    }

    st->fb_width = (int)w;
    st->fb_height = (int)h;
    const uint8_t *px = buf + off;
    GBytes *bytes = g_bytes_new(px, (gsize)stride * (gsize)h);
    GdkMemoryFormat gfmt = (fmt == 1) ? GDK_MEMORY_R8G8B8A8 : GDK_MEMORY_B8G8R8A8;
    GdkTexture *tex = gdk_memory_texture_new((int)w, (int)h, gfmt, bytes, (gsize)stride);
    g_bytes_unref(bytes);

    if (tex) {
        g_clear_object(&st->current_tex);
        st->current_tex = tex;
        st->last_seq = seq;
        gtk_picture_set_paintable(GTK_PICTURE(st->picture), GDK_PAINTABLE(tex));
        gtk_widget_queue_draw(st->viewport_area);
    }
}

static void on_fb_fuse_read(GObject *source G_GNUC_UNUSED,
                            GAsyncResult *res,
                            gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    st->fb_poll_inflight = FALSE;
    GError *err = NULL;
    gsize len = 0;
    char *raw = substrate_read_finish(res, &len, &err);
    g_clear_error(&err);
    if (!raw) return;
    present_svdf_bytes(st, (const uint8_t *)raw, len);
    g_free(raw);
}

static gboolean fb_poll_timer_cb(gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (st->closing || st->shm_map || !st->pkg_name) return G_SOURCE_REMOVE;
    if (st->fb_poll_inflight) return G_SOURCE_CONTINUE;
    st->fb_poll_inflight = TRUE;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/fb", st->pkg_name);
    substrate_read_async(path, 16 * 1024 * 1024, st->cancellable, on_fb_fuse_read, st);
    return G_SOURCE_CONTINUE;
}

static void start_fb_fuse_fallback(HostWinState *st) {
    if (st->fb_poll_timer_id == 0 && !st->closing && !st->shm_map) {
        st->fb_poll_timer_id = g_timeout_add(33, fb_poll_timer_cb, st);
        gtk_label_set_text(GTK_LABEL(st->status_bar),
                           "VirtualDisplay active (FUSE framebuffer stream)");
    }
}

static void on_shm_mapped(GObject *source G_GNUC_UNUSED,
                          GAsyncResult *res,
                          gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    GError *err = NULL;
    ShmOpenRes *r = (ShmOpenRes *)g_task_propagate_pointer(G_TASK(res), &err);
    g_clear_error(&err);
    if (!r) {
        start_fb_fuse_fallback(st);
        return;
    }

    if (st->fb_poll_timer_id) {
        g_source_remove(st->fb_poll_timer_id);
        st->fb_poll_timer_id = 0;
    }
    unmap_shm(st);
    st->shm_fd = r->fd;
    st->shm_map = r->map;
    st->shm_size = r->size;
    r->fd = -1;
    r->map = NULL;
    r->size = 0;
    g_free(r);
    gtk_label_set_text(GTK_LABEL(st->status_bar), "VirtualDisplay shared-memory framebuffer active");
}

static void attach_shm_async(HostWinState *st, int fd, const char *path) {
    GTask *t = g_task_new(NULL, st->cancellable, on_shm_mapped, st);
    ShmOpenReq *req = g_new0(ShmOpenReq, 1);
    req->fd = fd;
    req->shm_path = g_strdup(path);
    g_task_set_task_data(t, req, shm_open_req_free);
    g_task_run_in_thread(t, shm_map_thread);
    g_object_unref(t);
}

static gboolean vd_tick_cb(GtkWidget *widget G_GNUC_UNUSED,
                           GdkFrameClock *frame_clock G_GNUC_UNUSED,
                           gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (!st->shm_map || st->shm_size < 16) return G_SOURCE_CONTINUE;

    const SubstrateVdShmHeader *hdr = (const SubstrateVdShmHeader *)st->shm_map;
    uint32_t w = 0, h = 0, stride = 0, seq = 0, off = 0, fmt = 0;
    if (hdr->magic == VD_SHM_MAGIC && st->shm_size >= sizeof(*hdr)) {
        seq = atomic_load_explicit(&((SubstrateVdShmHeader *)st->shm_map)->seq,
                                   memory_order_acquire);
        if (seq == st->last_seq) return G_SOURCE_CONTINUE;
        w = hdr->width;
        h = hdr->height;
        stride = hdr->stride ? hdr->stride : (w * 4U);
        fmt = hdr->format;
        off = hdr->data_offset ? hdr->data_offset : (uint32_t)sizeof(*hdr);
    } else {
        w = (uint32_t)(st->cur_width > 0 ? st->cur_width : st->req_width);
        h = (uint32_t)(st->cur_height > 0 ? st->cur_height : st->req_height);
        stride = w * 4U;
        off = 0;
        seq = st->last_seq + 1;
    }

    if (w == 0 || h == 0 || (gsize)off + (gsize)stride * (gsize)h > st->shm_size) {
        return G_SOURCE_CONTINUE;
    }

    st->fb_width = (int)w;
    st->fb_height = (int)h;
    const uint8_t *px = (const uint8_t *)st->shm_map + off;
    GBytes *bytes = g_bytes_new(px, (gsize)stride * (gsize)h);
    GdkMemoryFormat gfmt = (fmt == 1) ? GDK_MEMORY_R8G8B8A8 : GDK_MEMORY_B8G8R8A8;
    GdkTexture *tex = gdk_memory_texture_new((int)w, (int)h, gfmt, bytes, (gsize)stride);
    g_bytes_unref(bytes);

    if (tex) {
        g_clear_object(&st->current_tex);
        st->current_tex = tex;
        st->last_seq = seq;
        gtk_picture_set_paintable(GTK_PICTURE(st->picture), GDK_PAINTABLE(tex));
        gtk_widget_queue_draw(st->viewport_area);
    }
    return G_SOURCE_CONTINUE;
}

static void on_fallback_draw(GtkDrawingArea *area G_GNUC_UNUSED,
                             cairo_t *cr,
                             int width,
                             int height,
                             gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (st->current_tex) {
        /* GtkPicture renders the live texture; DrawingArea acts as fallback backdrop */
        cairo_set_source_rgb(cr, 0.0, 0.0, 0.0);
        cairo_paint(cr);
        return;
    }
    cairo_set_source_rgb(cr, 0.06, 0.06, 0.08);
    cairo_paint(cr);
    cairo_set_source_rgb(cr, 0.84, 0.04, 0.33);
    cairo_rectangle(cr, 16, 16, MAX(10, width - 32), MAX(10, height - 32));
    cairo_set_line_width(cr, 1.5);
    cairo_stroke(cr);

    cairo_set_source_rgb(cr, 0.92, 0.92, 0.95);
    cairo_select_font_face(cr, "sans-serif", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 16.0);
    cairo_move_to(cr, 32, height / 2.0 - 10.0);
    char hdr[160];
    g_snprintf(hdr, sizeof(hdr), "[APK] %s", st->app_label ? st->app_label : st->pkg_name);
    cairo_show_text(cr, hdr);

    cairo_set_source_rgb(cr, 0.68, 0.68, 0.74);
    cairo_set_font_size(cr, 12.0);
    cairo_move_to(cr, 32, height / 2.0 + 16.0);
    char sub[160];
    g_snprintf(sub, sizeof(sub), "VirtualDisplay %dx%d @ %d DPI (awaiting framebuffer)",
               width, height, st->req_dpi);
    cairo_show_text(cr, sub);
}

/* -------------------------------------------------------------------------
 * Input Forwarding & Live WxH@DPI Resize
 * ------------------------------------------------------------------------- */

static void send_apk_stdin_event(HostWinState *st, const char *json_line) {
    if (!st->pkg_name || !json_line) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/io/stdin", st->pkg_name);
    substrate_write_async(path, json_line, -1, st->cancellable, on_simple_write_done, st);
}

static void map_widget_to_vd(HostWinState *st, double wx, double wy, double *out_x, double *out_y) {
    int vw = st->fb_width > 0 ? st->fb_width : st->req_width;
    int vh = st->fb_height > 0 ? st->fb_height : st->req_height;
    int cw = st->cur_width > 0 ? st->cur_width : vw;
    int ch = st->cur_height > 0 ? st->cur_height : vh;
    *out_x = (wx * (double)vw) / (double)cw;
    *out_y = (wy * (double)vh) / (double)ch;
}

static void on_pointer_pressed(GtkGestureClick *g G_GNUC_UNUSED,
                               int n_press G_GNUC_UNUSED,
                               double x,
                               double y,
                               gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    st->pointer_down = TRUE;
    double vx, vy;
    map_widget_to_vd(st, x, y, &vx, &vy);
    char msg[128];
    g_snprintf(msg, sizeof(msg),
               "{\"type\":\"touch\",\"action\":\"down\",\"x\":%.1f,\"y\":%.1f}\n", vx, vy);
    send_apk_stdin_event(st, msg);
}

static void on_pointer_released(GtkGestureClick *g G_GNUC_UNUSED,
                                int n_press G_GNUC_UNUSED,
                                double x,
                                double y,
                                gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    st->pointer_down = FALSE;
    double vx, vy;
    map_widget_to_vd(st, x, y, &vx, &vy);
    char msg[128];
    g_snprintf(msg, sizeof(msg),
               "{\"type\":\"touch\",\"action\":\"up\",\"x\":%.1f,\"y\":%.1f}\n", vx, vy);
    send_apk_stdin_event(st, msg);
}

static void on_pointer_motion(GtkEventControllerMotion *m G_GNUC_UNUSED,
                              double x,
                              double y,
                              gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (!st->pointer_down) return;
    gint64 now = g_get_monotonic_time();
    if (now - st->last_motion_us < 16000) return; /* Coalesce to ~60 Hz */
    st->last_motion_us = now;
    double vx, vy;
    map_widget_to_vd(st, x, y, &vx, &vy);
    char msg[128];
    g_snprintf(msg, sizeof(msg),
               "{\"type\":\"touch\",\"action\":\"move\",\"x\":%.1f,\"y\":%.1f}\n", vx, vy);
    send_apk_stdin_event(st, msg);
}

static gboolean on_scroll(GtkEventControllerScroll *s G_GNUC_UNUSED,
                          double dx,
                          double dy,
                          gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    char msg[128];
    g_snprintf(msg, sizeof(msg),
               "{\"type\":\"scroll\",\"dx\":%.2f,\"dy\":%.2f}\n", dx, dy);
    send_apk_stdin_event(st, msg);
    return TRUE;
}

static gboolean on_key_pressed(GtkEventControllerKey *k G_GNUC_UNUSED,
                               guint keyval,
                               guint keycode,
                               GdkModifierType state,
                               gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    char msg[160];
    g_snprintf(msg, sizeof(msg),
               "{\"type\":\"key\",\"action\":\"down\",\"keyval\":%u,\"keycode\":%u,\"mod\":%u}\n",
               keyval, keycode, (unsigned)state);
    send_apk_stdin_event(st, msg);
    return FALSE;
}

static gboolean resize_debounce_cb(gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    st->resize_timer_id = 0;
    if (st->cur_width <= 0 || st->cur_height <= 0 || !st->pkg_name) return G_SOURCE_REMOVE;

    char path[256];
    char val[64];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/resize", st->pkg_name);
    g_snprintf(val, sizeof(val), "%dx%d@%d", st->cur_width, st->cur_height, st->req_dpi);
    substrate_write_async(path, val, -1, st->cancellable, on_simple_write_done, st);

    char msg[128];
    g_snprintf(msg, sizeof(msg), "VirtualDisplay %s", val);
    gtk_label_set_text(GTK_LABEL(st->status_bar), msg);
    return G_SOURCE_REMOVE;
}

static void on_viewport_resize(GtkDrawingArea *area G_GNUC_UNUSED,
                               int width,
                               int height,
                               gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (width <= 0 || height <= 0) return;
    if (width == st->cur_width && height == st->cur_height) return;
    st->cur_width = width;
    st->cur_height = height;
    if (st->resize_timer_id) g_source_remove(st->resize_timer_id);
    st->resize_timer_id = g_timeout_add(80, resize_debounce_cb, st);
}

/* -------------------------------------------------------------------------
 * APK Lifecycle, Events (VDM_FALLBACK / WINDOW_CLOSE), Tier & Freeze
 * ------------------------------------------------------------------------- */

static void switch_to_locktask_fallback(HostWinState *st, const char *reason) {
    gtk_stack_set_visible_child_name(GTK_STACK(st->main_stack), "locktask");
    if (reason && reason[0] != '\0') {
        adw_status_page_set_description(ADW_STATUS_PAGE(st->locktask_page), reason);
    }
    gtk_label_set_text(GTK_LABEL(st->status_bar), "VDM_FALLBACK: Running in LockTask mode");
}

static void on_apk_start_done(GObject *source G_GNUC_UNUSED,
                              GAsyncResult *res,
                              gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    GError *err = NULL;
    char *reply = substrate_transact_finish(res, NULL, &err);
    if (!reply) {
        gtk_label_set_text(GTK_LABEL(st->status_bar),
                           err ? err->message : "Failed to start VirtualDisplay");
        g_clear_error(&err);
        return;
    }

    char *mode = substrate_json_get_string(reply, "mode");
    if ((mode && g_ascii_strcasecmp(mode, "locktask") == 0) ||
        strstr(reply, "VDM_FALLBACK") != NULL) {
        switch_to_locktask_fallback(st, "Host enforced LockTask fullscreen fallback");
    } else {
        char *sp = substrate_json_get_string(reply, "shm_path");
        if (sp && sp[0] != '\0') {
            g_free(st->shm_path);
            st->shm_path = sp;
            attach_shm_async(st, -1, st->shm_path);
        } else {
            g_free(sp);
            start_fb_fuse_fallback(st);
        }
    }
    g_free(mode);
    g_free(reply);
}

static void on_apk_state_read(GObject *source G_GNUC_UNUSED,
                              GAsyncResult *res,
                              gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    GError *err = NULL;
    char *state = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (state) {
        g_strstrip(state);
        if (strcmp(state, "running_locktask") == 0) {
            switch_to_locktask_fallback(st, "Package is active in Android LockTask fullscreen");
            g_free(state);
            return;
        }
        if (strcmp(state, "running_windowed") == 0) {
            g_free(state);
            if (st->shm_fd >= 0 || (st->shm_path && st->shm_path[0] != '\0')) {
                attach_shm_async(st, st->shm_fd, st->shm_path);
                st->shm_fd = -1;
            } else {
                start_fb_fuse_fallback(st);
            }
            return;
        }
        g_free(state);
    }

    if (st->shm_fd >= 0 || (st->shm_path && st->shm_path[0] != '\0')) {
        attach_shm_async(st, st->shm_fd, st->shm_path);
        st->shm_fd = -1;
        return;
    }

    char path[256];
    char payload[128];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/start", st->pkg_name);
    if (st->stdin_mode && st->stdin_mode[0] != '\0') {
        g_snprintf(payload, sizeof(payload), "%dx%d@%d %s",
                   st->req_width, st->req_height, st->req_dpi, st->stdin_mode);
    } else {
        g_snprintf(payload, sizeof(payload), "%dx%d@%d",
                   st->req_width, st->req_height, st->req_dpi);
    }
    substrate_transact_async(path, payload, -1, 4096,
                             st->cancellable, on_apk_start_done, st);
}

static void on_apk_info_read(GObject *source G_GNUC_UNUSED,
                             GAsyncResult *res,
                             gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    GError *err = NULL;
    char *json = substrate_read_finish(res, NULL, &err);
    g_clear_error(&err);
    if (!json) return;

    char *lbl = substrate_json_get_string(json, "label");
    if (lbl && lbl[0] != '\0') {
        g_free(st->app_label);
        st->app_label = lbl;
        char title[256];
        g_snprintf(title, sizeof(title), "[APK] %s", st->app_label);
        gtk_window_set_title(GTK_WINDOW(st->window), title);
    } else {
        g_free(lbl);
    }

    if (!st->shm_path || st->shm_path[0] == '\0') {
        char *sp = substrate_json_get_string(json, "shm_path");
        if (sp && sp[0] != '\0') {
            g_free(st->shm_path);
            st->shm_path = sp;
            attach_shm_async(st, -1, st->shm_path);
        } else {
            g_free(sp);
        }
    }

    if (substrate_json_get_bool(json, "flag_secure", FALSE)) {
        switch_to_locktask_fallback(st,
            "Package sets FLAG_SECURE; VirtualDisplay capture disallowed — handed off to LockTask");
    }

    char *tier = substrate_json_get_string(json, "tier");
    if (tier) {
        st->updating_tier = TRUE;
        if (strcmp(tier, "firstclass") == 0) gtk_drop_down_set_selected(st->tier_dropdown, 0);
        else if (strcmp(tier, "policed") == 0) gtk_drop_down_set_selected(st->tier_dropdown, 1);
        else if (strcmp(tier, "immune") == 0) gtk_drop_down_set_selected(st->tier_dropdown, 2);
        st->updating_tier = FALSE;
        g_free(tier);
    }
    g_free(json);
}

static void on_apk_event_line(const char *line, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    char *pkg = substrate_event_get_string(line, "pkg");
    if (!pkg) pkg = substrate_event_get_string(line, "package");
    if (pkg && st->pkg_name && strcmp(pkg, st->pkg_name) != 0) {
        g_free(pkg);
        return;
    }

    char *ev = substrate_event_get_name(line);
    if (ev) {
        if (strcmp(ev, "VDM_FALLBACK") == 0) {
            char *reason = substrate_event_get_string(line, "reason");
            switch_to_locktask_fallback(st, reason ? reason :
                "VirtualDisplay transitioned to Android LockTask fullscreen");
            g_free(reason);
        } else if (strcmp(ev, "WINDOW_CLOSE") == 0) {
            st->stop_on_close = FALSE;
            st->closing = TRUE;
            gtk_window_close(GTK_WINDOW(st->window));
        } else if (strcmp(ev, "CRASH") == 0) {
            append_log_line(st, "CRASH", line);
            gtk_label_set_text(GTK_LABEL(st->status_bar), "APK crashed — inspect STDIO log");
        }
        g_free(ev);
    }
    g_free(pkg);
}

static void on_stdout_line(const char *line, gpointer ud) {
    append_log_line((HostWinState *)ud, "OUT", line);
}

static void on_stderr_line(const char *line, gpointer ud) {
    append_log_line((HostWinState *)ud, "ERR", line);
}

static void on_tier_selected(GObject *obj, GParamSpec *pspec G_GNUC_UNUSED, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (st->updating_tier || !st->pkg_name) return;
    guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(obj));
    static const char *tiers[3] = { "firstclass", "policed", "immune" };
    if (sel >= 3) return;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/tier", st->pkg_name);
    substrate_write_async(path, tiers[sel], -1, st->cancellable, on_simple_write_done, st);
}

static void on_freeze_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    st->frozen = !st->frozen;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/freeze", st->pkg_name);
    substrate_write_async(path, st->frozen ? "1" : "0", 1,
                          st->cancellable, on_simple_write_done, st);
    gtk_button_set_label(GTK_BUTTON(st->freeze_btn), st->frozen ? "Unfreeze" : "Freeze");
}

static void on_logs_toggled(GtkToggleButton *b, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    gtk_revealer_set_reveal_child(GTK_REVEALER(st->log_revealer),
                                  gtk_toggle_button_get_active(b));
}

static void on_stop_written_close(GObject *source G_GNUC_UNUSED,
                                  GAsyncResult *res,
                                  gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    GError *err = NULL;
    (void)substrate_write_finish(res, &err);
    g_clear_error(&err);
    st->closing = TRUE;
    gtk_window_destroy(GTK_WINDOW(st->window));
}

static void on_stop_clicked(GtkButton *b G_GNUC_UNUSED, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/stop", st->pkg_name);
    substrate_write_async(path, "1", 1, st->cancellable, on_stop_written_close, st);
}

static gboolean on_close_request(GtkWindow *win G_GNUC_UNUSED, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (st->closing || !st->stop_on_close || !st->pkg_name) {
        return FALSE;
    }
    st->closing = TRUE;
    char path[256];
    g_snprintf(path, sizeof(path), "/android/apk/packages/%s/stop", st->pkg_name);
    substrate_write_async(path, "1", 1, NULL, on_stop_written_close, st);
    return TRUE;
}

static void build_window(HostWinState *st) {
    if (st->window) {
        gtk_window_present(GTK_WINDOW(st->window));
        return;
    }

    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       ADW_COLOR_SCHEME_FORCE_DARK);

    st->window = adw_application_window_new(GTK_APPLICATION(st->app));
    char title[256];
    g_snprintf(title, sizeof(title), "[APK] %s",
               st->app_label ? st->app_label : st->pkg_name);
    gtk_window_set_title(GTK_WINDOW(st->window), title);
    gtk_window_set_default_size(GTK_WINDOW(st->window), st->req_width, st->req_height + 64);
    g_signal_connect(st->window, "close-request", G_CALLBACK(on_close_request), st);

    GtkWidget *tv = adw_toolbar_view_new();
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(st->window), tv);

    GtkWidget *hb = adw_header_bar_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), hb);

    const char * const tiers[] = { "firstclass", "policed", "immune", NULL };
    st->tier_dropdown = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(tiers));
    g_signal_connect(st->tier_dropdown, "notify::selected", G_CALLBACK(on_tier_selected), st);
    adw_header_bar_pack_start(ADW_HEADER_BAR(hb), GTK_WIDGET(st->tier_dropdown));

    GtkWidget *log_btn = gtk_toggle_button_new_with_label("Logs");
    g_signal_connect(log_btn, "toggled", G_CALLBACK(on_logs_toggled), st);
    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), log_btn);

    st->freeze_btn = gtk_button_new_with_label("Freeze");
    g_signal_connect(st->freeze_btn, "clicked", G_CALLBACK(on_freeze_clicked), st);
    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), st->freeze_btn);

    GtkWidget *stop_btn = gtk_button_new_with_label("Stop");
    gtk_widget_add_css_class(stop_btn, "destructive-action");
    g_signal_connect(stop_btn, "clicked", G_CALLBACK(on_stop_clicked), st);
    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), stop_btn);

    GtkWidget *root_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), root_box);

    st->main_stack = gtk_stack_new();
    gtk_widget_set_vexpand(st->main_stack, TRUE);
    gtk_widget_set_hexpand(st->main_stack, TRUE);
    gtk_box_append(GTK_BOX(root_box), st->main_stack);

    /* Surface view: overlay GtkDrawingArea + GtkPicture */
    GtkWidget *overlay = gtk_overlay_new();
    st->viewport_area = gtk_drawing_area_new();
    gtk_widget_set_vexpand(st->viewport_area, TRUE);
    gtk_widget_set_hexpand(st->viewport_area, TRUE);
    gtk_widget_set_focusable(st->viewport_area, TRUE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(st->viewport_area),
                                   on_fallback_draw, st, NULL);
    g_signal_connect(st->viewport_area, "resize", G_CALLBACK(on_viewport_resize), st);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), st->viewport_area);

    st->picture = gtk_picture_new();
    gtk_picture_set_content_fit(GTK_PICTURE(st->picture), GTK_CONTENT_FIT_CONTAIN);
    gtk_widget_set_can_target(st->picture, FALSE);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), st->picture);

    /* Input controllers */
    GtkGesture *click = gtk_gesture_click_new();
    g_signal_connect(click, "pressed", G_CALLBACK(on_pointer_pressed), st);
    g_signal_connect(click, "released", G_CALLBACK(on_pointer_released), st);
    gtk_widget_add_controller(st->viewport_area, GTK_EVENT_CONTROLLER(click));

    GtkEventController *motion = gtk_event_controller_motion_new();
    g_signal_connect(motion, "motion", G_CALLBACK(on_pointer_motion), st);
    gtk_widget_add_controller(st->viewport_area, motion);

    GtkEventController *scroll =
        gtk_event_controller_scroll_new(GTK_EVENT_CONTROLLER_SCROLL_BOTH_AXES);
    g_signal_connect(scroll, "scroll", G_CALLBACK(on_scroll), st);
    gtk_widget_add_controller(st->viewport_area, scroll);

    GtkEventController *key = gtk_event_controller_key_new();
    g_signal_connect(key, "key-pressed", G_CALLBACK(on_key_pressed), st);
    gtk_widget_add_controller(st->viewport_area, key);

    gtk_stack_add_named(GTK_STACK(st->main_stack), overlay, "surface");

    /* LockTask Fallback page */
    st->locktask_page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(st->locktask_page),
                                  "view-fullscreen-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(st->locktask_page),
                              "Android LockTask Fallback");
    adw_status_page_set_description(ADW_STATUS_PAGE(st->locktask_page),
        "Package handed off to temporary Android LockTask fullscreen.");
    GtkWidget *lt_stop = gtk_button_new_with_label("Stop APK & Return to Debian");
    gtk_widget_add_css_class(lt_stop, "pill");
    gtk_widget_add_css_class(lt_stop, "destructive-action");
    g_signal_connect(lt_stop, "clicked", G_CALLBACK(on_stop_clicked), st);
    adw_status_page_set_child(ADW_STATUS_PAGE(st->locktask_page), lt_stop);
    gtk_stack_add_named(GTK_STACK(st->main_stack), st->locktask_page, "locktask");

    /* Collapsible stdout/stderr drawer */
    st->log_revealer = gtk_revealer_new();
    GtkWidget *lsc = gtk_scrolled_window_new();
    gtk_widget_set_size_request(lsc, -1, 160);
    st->log_view = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_editable(st->log_view, FALSE);
    gtk_text_view_set_monospace(st->log_view, TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(lsc), GTK_WIDGET(st->log_view));
    gtk_revealer_set_child(GTK_REVEALER(st->log_revealer), lsc);
    gtk_box_append(GTK_BOX(root_box), st->log_revealer);

    st->status_bar = gtk_label_new("Initializing VirtualDisplay…");
    gtk_label_set_xalign(GTK_LABEL(st->status_bar), 0.0f);
    gtk_widget_set_margin_start(st->status_bar, 8);
    gtk_widget_set_margin_end(st->status_bar, 8);
    gtk_widget_set_margin_top(st->status_bar, 4);
    gtk_widget_set_margin_bottom(st->status_bar, 4);
    adw_toolbar_view_add_bottom_bar(ADW_TOOLBAR_VIEW(tv), st->status_bar);

    st->tick_id = gtk_widget_add_tick_callback(st->viewport_area, vd_tick_cb, st, NULL);

    /* All /android/... reads & watchers via substrate_async_io.h */
    char info_p[256], state_p[256], out_p[256], err_p[256];
    g_snprintf(info_p, sizeof(info_p), "/android/apk/packages/%s/info.json", st->pkg_name);
    g_snprintf(state_p, sizeof(state_p), "/android/apk/packages/%s/state", st->pkg_name);
    g_snprintf(out_p, sizeof(out_p), "/android/apk/packages/%s/io/stdout", st->pkg_name);
    g_snprintf(err_p, sizeof(err_p), "/android/apk/packages/%s/io/stderr", st->pkg_name);

    substrate_read_async(info_p, 32768, st->cancellable, on_apk_info_read, st);
    substrate_read_async(state_p, 64, st->cancellable, on_apk_state_read, st);

    st->apk_events_w = substrate_watch_jsonl_stream(
        "/android/apk/events", on_apk_event_line, st, NULL);
    st->stdout_w = substrate_watch_jsonl_stream(out_p, on_stdout_line, st, NULL);
    st->stderr_w = substrate_watch_jsonl_stream(err_p, on_stderr_line, st, NULL);

    gtk_window_present(GTK_WINDOW(st->window));
}

static int on_command_line(GApplication *app G_GNUC_UNUSED,
                           GApplicationCommandLine *cmdline,
                           gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    int argc = 0;
    char **argv = g_application_command_line_get_arguments(cmdline, &argc);

    for (int i = 1; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "--width=")) {
            st->req_width = MAX(240, atoi(argv[i] + 8));
        } else if (g_str_has_prefix(argv[i], "--height=")) {
            st->req_height = MAX(320, atoi(argv[i] + 9));
        } else if (g_str_has_prefix(argv[i], "--dpi=")) {
            st->req_dpi = MAX(120, atoi(argv[i] + 6));
        } else if (g_str_has_prefix(argv[i], "--shm-fd=")) {
            st->shm_fd = atoi(argv[i] + 9);
        } else if (g_str_has_prefix(argv[i], "--shm-path=")) {
            g_free(st->shm_path);
            st->shm_path = g_strdup(argv[i] + 11);
        } else if (g_str_has_prefix(argv[i], "--stdin-mode=")) {
            g_free(st->stdin_mode);
            st->stdin_mode = g_strdup(argv[i] + 13);
        } else if (g_str_has_prefix(argv[i], "--pkg=")) {
            g_free(st->pkg_name);
            st->pkg_name = g_strdup(argv[i] + 6);
        } else if (argv[i][0] != '-' && !st->pkg_name) {
            st->pkg_name = g_strdup(argv[i]);
        }
    }
    g_strfreev(argv);

    if (!st->pkg_name) {
        st->pkg_name = g_strdup("org.videolan.vlc");
    }
    build_window(st);
    return 0;
}

static void on_shutdown(GApplication *app G_GNUC_UNUSED, gpointer ud) {
    HostWinState *st = (HostWinState *)ud;
    if (st->apk_events_w) substrate_jsonl_watcher_stop(st->apk_events_w);
    if (st->stdout_w) substrate_jsonl_watcher_stop(st->stdout_w);
    if (st->stderr_w) substrate_jsonl_watcher_stop(st->stderr_w);
    if (st->resize_timer_id) g_source_remove(st->resize_timer_id);
    if (st->fb_poll_timer_id) g_source_remove(st->fb_poll_timer_id);
    if (st->cancellable) {
        g_cancellable_cancel(st->cancellable);
        g_clear_object(&st->cancellable);
    }
    unmap_shm(st);
    g_clear_object(&st->current_tex);
    g_free(st->pkg_name);
    g_free(st->app_label);
    g_free(st->stdin_mode);
    g_free(st->shm_path);
}

int main(int argc, char **argv) {
    HostWinState st;
    memset(&st, 0, sizeof(st));
    st.req_width = 480;
    st.req_height = 800;
    st.req_dpi = 320;
    st.shm_fd = -1;
    st.stop_on_close = TRUE;
    st.cancellable = g_cancellable_new();

    st.app = adw_application_new("dev.substrate.apkhost",
                                 G_APPLICATION_HANDLES_COMMAND_LINE | G_APPLICATION_NON_UNIQUE);
    g_signal_connect(st.app, "command-line", G_CALLBACK(on_command_line), &st);
    g_signal_connect(st.app, "shutdown", G_CALLBACK(on_shutdown), &st);

    int rc = g_application_run(G_APPLICATION(st.app), argc, argv);
    g_object_unref(st.app);
    return rc;
}
