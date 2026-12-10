#define _GNU_SOURCE
#include "substrate_jni_compat.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define SPLASH_MAX_LOGS       64U
#define SPLASH_LOG_LEN        160U
#define SPLASH_CROSSFADE_NS   150000000ULL /* 150 ms */

/* RGBA_8888 little-endian: byte0=R, byte1=G, byte2=B, byte3=A */
#define RGBA_PX(r, g, b, a) \
    ((uint32_t)(r) | ((uint32_t)(g) << 8) | ((uint32_t)(b) << 16) | ((uint32_t)(a) << 24))

#define COLOR_OLED_BLACK      RGBA_PX(0x00, 0x00, 0x00, 0xFF) /* #000000 */
#define COLOR_DEBIAN_CRIMSON  RGBA_PX(0xD7, 0x0A, 0x53, 0xFF) /* #D70A53 */
#define COLOR_TRACK_GRAY      RGBA_PX(0x26, 0x10, 0x18, 0xFF)
#define COLOR_CONSOLE_TEXT    RGBA_PX(0xE6, 0xE6, 0xE6, 0xFF)
#define COLOR_CONSOLE_DIM     RGBA_PX(0x90, 0x90, 0x90, 0xFF)
#define COLOR_CONSOLE_OK      RGBA_PX(0x3D, 0xDC, 0x84, 0xFF)
#define COLOR_CONSOLE_WARN    RGBA_PX(0xFF, 0xB7, 0x4D, 0xFF)
#define COLOR_CONSOLE_ERR     RGBA_PX(0xFF, 0x52, 0x52, 0xFF)

enum {
    SUBSTRATE_TIER_B_DIRTY_RECT = 0,
    SUBSTRATE_TIER_A_VENUS_AHB  = 1
};

/* Minimal NDK ABI definitions for dynamic libandroid.so loading */
typedef struct ANativeWindow ANativeWindow;
typedef struct AHardwareBuffer AHardwareBuffer;

typedef struct ARect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
} ARect;

typedef struct ANativeWindow_Buffer {
    int32_t width;
    int32_t height;
    int32_t stride;
    int32_t format;
    void   *bits;
    uint32_t reserved[6];
} ANativeWindow_Buffer;

typedef struct AHardwareBuffer_Desc {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint64_t usage;
    uint32_t stride;
    uint32_t rfu0;
    uint64_t rfu1;
} AHardwareBuffer_Desc;

typedef ANativeWindow *(*fn_ANativeWindow_fromSurface)(JNIEnv *, jobject);
typedef void (*fn_ANativeWindow_release)(ANativeWindow *);
typedef int32_t (*fn_ANativeWindow_setBuffersGeometry)(ANativeWindow *, int32_t, int32_t, int32_t);
typedef int32_t (*fn_ANativeWindow_lock)(ANativeWindow *, ANativeWindow_Buffer *, ARect *);
typedef int32_t (*fn_ANativeWindow_unlockAndPost)(ANativeWindow *);
typedef int32_t (*fn_ANativeWindow_getWidth)(ANativeWindow *);
typedef int32_t (*fn_ANativeWindow_getHeight)(ANativeWindow *);
typedef int (*fn_AHardwareBuffer_lock)(AHardwareBuffer *, uint64_t, int32_t, const ARect *, void **);
typedef int (*fn_AHardwareBuffer_unlock)(AHardwareBuffer *, int32_t *);
typedef void (*fn_AHardwareBuffer_describe)(const AHardwareBuffer *, AHardwareBuffer_Desc *);

typedef struct {
    void *libandroid;
    fn_ANativeWindow_fromSurface        fromSurface;
    fn_ANativeWindow_release            release;
    fn_ANativeWindow_setBuffersGeometry setBuffersGeometry;
    fn_ANativeWindow_lock               lock;
    fn_ANativeWindow_unlockAndPost      unlockAndPost;
    fn_ANativeWindow_getWidth           getWidth;
    fn_ANativeWindow_getHeight          getHeight;
    fn_AHardwareBuffer_lock             ahbLock;
    fn_AHardwareBuffer_unlock           ahbUnlock;
    fn_AHardwareBuffer_describe         ahbDescribe;
} android_win_api_t;

typedef struct {
    uint8_t *base;
    size_t   mapped_bytes;
    int32_t  width;
    int32_t  height;
    int32_t  stride_px;
} tier_b_slot_t;

typedef struct {
    android_win_api_t api;
    ANativeWindow    *window;
    int32_t           width;
    int32_t           height;
    int32_t           refresh_hz;
    int32_t           tier;

    pthread_t         thread;
    pthread_mutex_t   mu;
    pthread_cond_t    cv;
    int               running;
    int               tid_ready;
    _Atomic int       render_tid;

    _Atomic int       stage;            /* 0..5 */
    _Atomic int       console_visible;  /* toggled by Volume Down */
    uint64_t          crossfade_start_ns;
    int               crossfade_active;
    int               crossfade_done;

    char              logs[SPLASH_MAX_LOGS][SPLASH_LOG_LEN];
    uint32_t          log_head;
    uint32_t          log_count;

    /* Tier B: triple-buffered ASharedMemory + dirty rect state */
    tier_b_slot_t     tier_b[3];
    int               active_slot;
    int               has_dirty;
    ARect             dirty_rect;

    /* Tier A: pending Venus AHardwareBuffer frame */
    AHardwareBuffer  *pending_ahb;
} splash_ctx_t;

/* Compact 5x7 uppercase/ASCII bitmap glyph helper (procedural + table for printable ASCII 32..126) */
static const uint8_t s_font5x7[95][5] = {
    {0x00,0x00,0x00,0x00,0x00}, /* ' ' */
    {0x00,0x00,0x5F,0x00,0x00}, /* '!' */
    {0x00,0x07,0x00,0x07,0x00}, /* '"' */
    {0x14,0x7F,0x14,0x7F,0x14}, /* '#' */
    {0x24,0x2A,0x7F,0x2A,0x12}, /* '$' */
    {0x23,0x13,0x08,0x64,0x62}, /* '%' */
    {0x36,0x49,0x55,0x22,0x50}, /* '&' */
    {0x00,0x05,0x03,0x00,0x00}, /* ''' */
    {0x00,0x1C,0x22,0x41,0x00}, /* '(' */
    {0x00,0x41,0x22,0x1C,0x00}, /* ')' */
    {0x14,0x08,0x3E,0x08,0x14}, /* '*' */
    {0x08,0x08,0x3E,0x08,0x08}, /* '+' */
    {0x00,0x50,0x30,0x00,0x00}, /* ',' */
    {0x08,0x08,0x08,0x08,0x08}, /* '-' */
    {0x00,0x60,0x60,0x00,0x00}, /* '.' */
    {0x20,0x10,0x08,0x04,0x02}, /* '/' */
    {0x3E,0x51,0x49,0x45,0x3E}, /* '0' */
    {0x00,0x42,0x7F,0x40,0x00}, /* '1' */
    {0x42,0x61,0x51,0x49,0x46}, /* '2' */
    {0x21,0x41,0x45,0x4B,0x31}, /* '3' */
    {0x18,0x14,0x12,0x7F,0x10}, /* '4' */
    {0x27,0x45,0x45,0x45,0x39}, /* '5' */
    {0x3C,0x4A,0x49,0x49,0x30}, /* '6' */
    {0x01,0x71,0x09,0x05,0x03}, /* '7' */
    {0x36,0x49,0x49,0x49,0x36}, /* '8' */
    {0x06,0x49,0x49,0x29,0x1E}, /* '9' */
    {0x00,0x36,0x36,0x00,0x00}, /* ':' */
    {0x00,0x56,0x36,0x00,0x00}, /* ';' */
    {0x08,0x14,0x22,0x41,0x00}, /* '<' */
    {0x14,0x14,0x14,0x14,0x14}, /* '=' */
    {0x00,0x41,0x22,0x14,0x08}, /* '>' */
    {0x02,0x01,0x51,0x09,0x06}, /* '?' */
    {0x32,0x49,0x79,0x41,0x3E}, /* '@' */
    {0x7E,0x11,0x11,0x11,0x7E}, /* 'A' */
    {0x7F,0x49,0x49,0x49,0x36}, /* 'B' */
    {0x3E,0x41,0x41,0x41,0x22}, /* 'C' */
    {0x7F,0x41,0x41,0x22,0x1C}, /* 'D' */
    {0x7F,0x49,0x49,0x49,0x41}, /* 'E' */
    {0x7F,0x09,0x09,0x09,0x01}, /* 'F' */
    {0x3E,0x41,0x49,0x49,0x7A}, /* 'G' */
    {0x7F,0x08,0x08,0x08,0x7F}, /* 'H' */
    {0x00,0x41,0x7F,0x41,0x00}, /* 'I' */
    {0x20,0x40,0x41,0x3F,0x01}, /* 'J' */
    {0x7F,0x08,0x14,0x22,0x41}, /* 'K' */
    {0x7F,0x40,0x40,0x40,0x40}, /* 'L' */
    {0x7F,0x02,0x0C,0x02,0x7F}, /* 'M' */
    {0x7F,0x04,0x08,0x10,0x7F}, /* 'N' */
    {0x3E,0x41,0x41,0x41,0x3E}, /* 'O' */
    {0x7F,0x09,0x09,0x09,0x06}, /* 'P' */
    {0x3E,0x41,0x51,0x21,0x5E}, /* 'Q' */
    {0x7F,0x09,0x19,0x29,0x46}, /* 'R' */
    {0x46,0x49,0x49,0x49,0x31}, /* 'S' */
    {0x01,0x01,0x7F,0x01,0x01}, /* 'T' */
    {0x3F,0x40,0x40,0x40,0x3F}, /* 'U' */
    {0x1F,0x20,0x40,0x20,0x1F}, /* 'V' */
    {0x3F,0x40,0x38,0x40,0x3F}, /* 'W' */
    {0x63,0x14,0x08,0x14,0x63}, /* 'X' */
    {0x07,0x08,0x70,0x08,0x07}, /* 'Y' */
    {0x61,0x51,0x49,0x45,0x43}, /* 'Z' */
    {0x00,0x7F,0x41,0x41,0x00}, /* '[' */
    {0x02,0x04,0x08,0x10,0x20}, /* '\' */
    {0x00,0x41,0x41,0x7F,0x00}, /* ']' */
    {0x04,0x02,0x01,0x02,0x04}, /* '^' */
    {0x40,0x40,0x40,0x40,0x40}, /* '_' */
    {0x00,0x01,0x02,0x04,0x00}, /* '`' */
    {0x20,0x54,0x54,0x54,0x78}, /* 'a' */
    {0x7F,0x48,0x44,0x44,0x38}, /* 'b' */
    {0x38,0x44,0x44,0x44,0x20}, /* 'c' */
    {0x38,0x44,0x44,0x48,0x7F}, /* 'd' */
    {0x38,0x54,0x54,0x54,0x18}, /* 'e' */
    {0x08,0x7E,0x09,0x01,0x02}, /* 'f' */
    {0x0C,0x52,0x52,0x52,0x3E}, /* 'g' */
    {0x7F,0x08,0x04,0x04,0x78}, /* 'h' */
    {0x00,0x44,0x7D,0x40,0x00}, /* 'i' */
    {0x20,0x40,0x44,0x3D,0x00}, /* 'j' */
    {0x7F,0x10,0x28,0x44,0x00}, /* 'k' */
    {0x00,0x41,0x7F,0x40,0x00}, /* 'l' */
    {0x7C,0x04,0x18,0x04,0x78}, /* 'm' */
    {0x7C,0x08,0x04,0x04,0x78}, /* 'n' */
    {0x38,0x44,0x44,0x44,0x38}, /* 'o' */
    {0x7C,0x14,0x14,0x14,0x08}, /* 'p' */
    {0x08,0x14,0x14,0x18,0x7C}, /* 'q' */
    {0x7C,0x08,0x04,0x04,0x08}, /* 'r' */
    {0x48,0x54,0x54,0x54,0x20}, /* 's' */
    {0x04,0x3F,0x44,0x40,0x20}, /* 't' */
    {0x3C,0x40,0x40,0x20,0x7C}, /* 'u' */
    {0x1C,0x20,0x40,0x20,0x1C}, /* 'v' */
    {0x3C,0x40,0x30,0x40,0x3C}, /* 'w' */
    {0x44,0x28,0x10,0x28,0x44}, /* 'x' */
    {0x0C,0x50,0x50,0x50,0x3C}, /* 'y' */
    {0x44,0x64,0x54,0x4C,0x44}, /* 'z' */
    {0x00,0x08,0x36,0x41,0x00}, /* '{' */
    {0x00,0x00,0x7F,0x00,0x00}, /* '|' */
    {0x00,0x41,0x36,0x08,0x00}, /* '}' */
    {0x10,0x08,0x08,0x10,0x08}  /* '~' */
};

static uint64_t mono_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t blend_argb(uint32_t bg, uint32_t fg, uint8_t fg_alpha) {
    if (fg_alpha == 255U) return fg;
    if (fg_alpha == 0U) return bg;
    uint32_t inv = 255U - fg_alpha;
    uint32_t r = (((fg & 0xFFU) * fg_alpha) + ((bg & 0xFFU) * inv)) / 255U;
    uint32_t g = ((((fg >> 8) & 0xFFU) * fg_alpha) + (((bg >> 8) & 0xFFU) * inv)) / 255U;
    uint32_t b = ((((fg >> 16) & 0xFFU) * fg_alpha) + (((bg >> 16) & 0xFFU) * inv)) / 255U;
    return RGBA_PX(r, g, b, 0xFF);
}

static void fill_rect(uint32_t *dst, int32_t stride, int32_t w, int32_t h,
                      int32_t x0, int32_t y0, int32_t rw, int32_t rh, uint32_t px) {
    if (!dst || rw <= 0 || rh <= 0) return;
    int32_t x1 = x0 + rw;
    int32_t y1 = y0 + rh;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > w) x1 = w;
    if (y1 > h) y1 = h;
    for (int32_t y = y0; y < y1; y++) {
        uint32_t *row = dst + (size_t)y * (size_t)stride;
        for (int32_t x = x0; x < x1; x++) {
            row[x] = px;
        }
    }
}

static void draw_glyph(uint32_t *dst, int32_t stride, int32_t w, int32_t h,
                       int32_t x, int32_t y, char ch, int32_t scale, uint32_t fg) {
    if (ch < 32 || ch > 126) ch = '?';
    const uint8_t *cols = s_font5x7[(int)ch - 32];
    for (int col = 0; col < 5; col++) {
        uint8_t bits = cols[col];
        for (int row = 0; row < 7; row++) {
            if (bits & (1U << row)) {
                fill_rect(dst, stride, w, h,
                          x + col * scale, y + row * scale,
                          scale, scale, fg);
            }
        }
    }
}

static void draw_text_line(uint32_t *dst, int32_t stride, int32_t w, int32_t h,
                           int32_t x, int32_t y, const char *line, int32_t scale,
                           uint8_t splash_alpha) {
    if (!line) return;
    int32_t cx = x;
    int32_t adv = 6 * scale;
    uint32_t ok_col = blend_argb(COLOR_OLED_BLACK, COLOR_CONSOLE_OK, splash_alpha);
    uint32_t warn_col = blend_argb(COLOR_OLED_BLACK, COLOR_CONSOLE_WARN, splash_alpha);
    uint32_t err_col = blend_argb(COLOR_OLED_BLACK, COLOR_CONSOLE_ERR, splash_alpha);
    uint32_t txt_col = blend_argb(COLOR_OLED_BLACK, COLOR_CONSOLE_TEXT, splash_alpha);

    size_t len = strlen(line);
    for (size_t i = 0; i < len && cx + adv <= w; i++) {
        uint32_t color = txt_col;
        if (i < 8U && strncmp(line, "[  OK  ]", 8) == 0) {
            color = (i == 0 || i == 7) ? txt_col : ok_col;
        } else if (i < 8U && strncmp(line, "[ WARN ]", 8) == 0) {
            color = (i == 0 || i == 7) ? txt_col : warn_col;
        } else if (i < 8U && strncmp(line, "[ FAIL ]", 8) == 0) {
            color = (i == 0 || i == 7) ? txt_col : err_col;
        }
        draw_glyph(dst, stride, w, h, cx, y, line[i], scale, color);
        cx += adv;
    }
}

static void load_libandroid(android_win_api_t *api) {
    memset(api, 0, sizeof(*api));
    api->libandroid = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    if (!api->libandroid) return;
    api->fromSurface = (fn_ANativeWindow_fromSurface)dlsym(api->libandroid, "ANativeWindow_fromSurface");
    api->release = (fn_ANativeWindow_release)dlsym(api->libandroid, "ANativeWindow_release");
    api->setBuffersGeometry = (fn_ANativeWindow_setBuffersGeometry)dlsym(api->libandroid, "ANativeWindow_setBuffersGeometry");
    api->lock = (fn_ANativeWindow_lock)dlsym(api->libandroid, "ANativeWindow_lock");
    api->unlockAndPost = (fn_ANativeWindow_unlockAndPost)dlsym(api->libandroid, "ANativeWindow_unlockAndPost");
    api->getWidth = (fn_ANativeWindow_getWidth)dlsym(api->libandroid, "ANativeWindow_getWidth");
    api->getHeight = (fn_ANativeWindow_getHeight)dlsym(api->libandroid, "ANativeWindow_getHeight");
    api->ahbLock = (fn_AHardwareBuffer_lock)dlsym(api->libandroid, "AHardwareBuffer_lock");
    api->ahbUnlock = (fn_AHardwareBuffer_unlock)dlsym(api->libandroid, "AHardwareBuffer_unlock");
    api->ahbDescribe = (fn_AHardwareBuffer_describe)dlsym(api->libandroid, "AHardwareBuffer_describe");
}

static void splash_append_log_locked(splash_ctx_t *ctx, int stage, const char *log_line) {
    if (!log_line || log_line[0] == '\0') {
        snprintf(ctx->logs[ctx->log_head], SPLASH_LOG_LEN,
                 "[  OK  ] SUBSTRATE_STAGE=%d active", stage);
    } else if (log_line[0] == '[') {
        snprintf(ctx->logs[ctx->log_head], SPLASH_LOG_LEN, "%s", log_line);
    } else {
        snprintf(ctx->logs[ctx->log_head], SPLASH_LOG_LEN,
                 "[  OK  ] %s", log_line);
    }
    ctx->log_head = (ctx->log_head + 1U) % SPLASH_MAX_LOGS;
    if (ctx->log_count < SPLASH_MAX_LOGS) ctx->log_count++;
}

static uint8_t splash_compute_alpha(splash_ctx_t *ctx, uint64_t now_ns) {
    if (!ctx->crossfade_active) return 255U;
    if (ctx->crossfade_done) return 0U;
    uint64_t elapsed = (now_ns > ctx->crossfade_start_ns)
        ? (now_ns - ctx->crossfade_start_ns) : 0ULL;
    if (elapsed >= SPLASH_CROSSFADE_NS) {
        ctx->crossfade_done = 1;
        return 0U;
    }
    uint64_t remain = SPLASH_CROSSFADE_NS - elapsed;
    return (uint8_t)((remain * 255ULL) / SPLASH_CROSSFADE_NS);
}

static void render_splash_buffer(splash_ctx_t *ctx, ANativeWindow_Buffer *buf, uint8_t splash_alpha) {
    uint32_t *px = (uint32_t *)buf->bits;
    int32_t w = buf->width;
    int32_t h = buf->height;
    int32_t stride = buf->stride;
    if (!px || w <= 0 || h <= 0 || stride < w) return;

    /* Clear to pure OLED black #000000 (or blend desktop slot underneath during crossfade) */
    const tier_b_slot_t *slot = &ctx->tier_b[ctx->active_slot];
    if (splash_alpha < 255U && slot->base && slot->width == w && slot->height == h) {
        const uint32_t *src = (const uint32_t *)slot->base;
        for (int32_t y = 0; y < h; y++) {
            uint32_t *drow = px + (size_t)y * (size_t)stride;
            const uint32_t *srow = src + (size_t)y * (size_t)slot->stride_px;
            if (splash_alpha == 0U) {
                memcpy(drow, srow, (size_t)w * sizeof(uint32_t));
            } else {
                for (int32_t x = 0; x < w; x++) {
                    drow[x] = blend_argb(srow[x], COLOR_OLED_BLACK, splash_alpha);
                }
            }
        }
    } else {
        fill_rect(px, stride, w, h, 0, 0, w, h, COLOR_OLED_BLACK);
    }

    if (splash_alpha == 0U) return;

    /* Render Debian crimson (#D70A53) progress bar across SUBSTRATE_STAGE=1..5 */
    int stage = atomic_load_explicit(&ctx->stage, memory_order_acquire);
    if (stage < 0) stage = 0;
    if (stage > 5) stage = 5;

    int32_t bar_w = (w * 56) / 100;
    if (bar_w < 120) bar_w = w - 32;
    if (bar_w < 16) bar_w = w;
    int32_t bar_h = (h >= 1200) ? 10 : 6;
    int32_t bar_x = (w - bar_w) / 2;
    int32_t bar_y = (h * 68) / 100;

    uint32_t track_px = blend_argb(COLOR_OLED_BLACK, COLOR_TRACK_GRAY, splash_alpha);
    uint32_t fill_px = blend_argb(COLOR_OLED_BLACK, COLOR_DEBIAN_CRIMSON, splash_alpha);
    fill_rect(px, stride, w, h, bar_x, bar_y, bar_w, bar_h, track_px);

    int32_t filled_w = (bar_w * stage) / 5;
    if (filled_w > 0) {
        fill_rect(px, stride, w, h, bar_x, bar_y, filled_w, bar_h, fill_px);
    }

    /* Render Volume Down diagnostic [  OK  ] console if toggled on */
    if (atomic_load_explicit(&ctx->console_visible, memory_order_acquire)) {
        int32_t scale = (w >= 900) ? 2 : 1;
        int32_t line_h = 9 * scale;
        int32_t margin_x = 16 * scale;
        int32_t top_y = 24 * scale;
        int32_t max_lines = (bar_y - top_y - line_h) / line_h;
        if (max_lines > 0) {
            pthread_mutex_lock(&ctx->mu);
            uint32_t total = ctx->log_count;
            uint32_t show = (total > (uint32_t)max_lines) ? (uint32_t)max_lines : total;
            uint32_t start_idx = (ctx->log_head + SPLASH_MAX_LOGS - show) % SPLASH_MAX_LOGS;
            for (uint32_t i = 0; i < show; i++) {
                uint32_t idx = (start_idx + i) % SPLASH_MAX_LOGS;
                draw_text_line(px, stride, w, h, margin_x, top_y + (int32_t)i * line_h,
                               ctx->logs[idx], scale, splash_alpha);
            }
            pthread_mutex_unlock(&ctx->mu);
        }
    }
}

static void present_dirty_tier_b(splash_ctx_t *ctx) {
    if (!ctx->window || !ctx->api.lock || !ctx->api.unlockAndPost) return;

    pthread_mutex_lock(&ctx->mu);
    if (!ctx->has_dirty) {
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    ARect dirty = ctx->dirty_rect;
    int slot_idx = ctx->active_slot;
    ctx->has_dirty = 0;
    pthread_mutex_unlock(&ctx->mu);

    tier_b_slot_t *slot = &ctx->tier_b[slot_idx];
    if (!slot->base) return;

    ANativeWindow_Buffer nwbuf;
    if (ctx->api.lock(ctx->window, &nwbuf, &dirty) != 0) return;
    if (nwbuf.bits && nwbuf.width > 0 && nwbuf.height > 0) {
        int32_t x0 = (dirty.left < 0) ? 0 : dirty.left;
        int32_t y0 = (dirty.top < 0) ? 0 : dirty.top;
        int32_t x1 = (dirty.right > nwbuf.width) ? nwbuf.width : dirty.right;
        int32_t y1 = (dirty.bottom > nwbuf.height) ? nwbuf.height : dirty.bottom;
        if (x1 > slot->width) x1 = slot->width;
        if (y1 > slot->height) y1 = slot->height;
        if (x1 > x0 && y1 > y0) {
            size_t span_bytes = (size_t)(x1 - x0) * sizeof(uint32_t);
            uint32_t *dst = (uint32_t *)nwbuf.bits;
            const uint32_t *src = (const uint32_t *)slot->base;
            for (int32_t y = y0; y < y1; y++) {
                memcpy(dst + (size_t)y * (size_t)nwbuf.stride + (size_t)x0,
                       src + (size_t)y * (size_t)slot->stride_px + (size_t)x0,
                       span_bytes);
            }
        }
    }
    ctx->api.unlockAndPost(ctx->window);
}

static void *splash_render_thread(void *arg) {
    splash_ctx_t *ctx = (splash_ctx_t *)arg;
    pid_t tid = (pid_t)syscall(SYS_gettid);
    atomic_store_explicit(&ctx->render_tid, (int)tid, memory_order_release);

    pthread_mutex_lock(&ctx->mu);
    ctx->tid_ready = 1;
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);

    uint64_t period_ns = 1000000000ULL / (uint64_t)((ctx->refresh_hz > 0) ? ctx->refresh_hz : 60);
    struct timespec next_ts;
    clock_gettime(CLOCK_MONOTONIC, &next_ts);

    for (;;) {
        pthread_mutex_lock(&ctx->mu);
        int running = ctx->running;
        int crossfade_done = ctx->crossfade_done;
        pthread_mutex_unlock(&ctx->mu);
        if (!running) break;

        uint64_t now_ns = mono_now_ns();
        if (ctx->window && ctx->api.lock && ctx->api.unlockAndPost) {
            if (!crossfade_done) {
                uint8_t alpha = splash_compute_alpha(ctx, now_ns);
                ANativeWindow_Buffer buf;
                if (ctx->api.lock(ctx->window, &buf, NULL) == 0) {
                    render_splash_buffer(ctx, &buf, alpha);
                    ctx->api.unlockAndPost(ctx->window);
                }
            } else if (ctx->tier == SUBSTRATE_TIER_B_DIRTY_RECT) {
                present_dirty_tier_b(ctx);
            }
        }

        next_ts.tv_nsec += (long)period_ns;
        while (next_ts.tv_nsec >= 1000000000L) {
            next_ts.tv_nsec -= 1000000000L;
            next_ts.tv_sec += 1;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_ts, NULL);
    }
    return NULL;
}

/* Public C helpers for Tier B triple-buffered ASharedMemory & Tier A AHardwareBuffer */
int substrate_splash_attach_tier_b_slot(
    long handle, int slot_idx, int shm_fd,
    int32_t width, int32_t height, int32_t stride_px)
{
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx || slot_idx < 0 || slot_idx >= 3 || shm_fd < 0 || width <= 0 || height <= 0 || stride_px < width) {
        return -EINVAL;
    }
    size_t bytes = (size_t)stride_px * (size_t)height * sizeof(uint32_t);
    void *mapped = mmap(NULL, bytes, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (mapped == MAP_FAILED) return -errno;

    pthread_mutex_lock(&ctx->mu);
    if (ctx->tier_b[slot_idx].base) {
        munmap(ctx->tier_b[slot_idx].base, ctx->tier_b[slot_idx].mapped_bytes);
    }
    ctx->tier_b[slot_idx].base = (uint8_t *)mapped;
    ctx->tier_b[slot_idx].mapped_bytes = bytes;
    ctx->tier_b[slot_idx].width = width;
    ctx->tier_b[slot_idx].height = height;
    ctx->tier_b[slot_idx].stride_px = stride_px;
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int substrate_splash_damage_rect(
    long handle, int slot_idx,
    int32_t left, int32_t top, int32_t right, int32_t bottom)
{
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx || slot_idx < 0 || slot_idx >= 3) return -EINVAL;

    pthread_mutex_lock(&ctx->mu);
    ctx->active_slot = slot_idx;
    if (!ctx->has_dirty) {
        ctx->dirty_rect = (ARect){ left, top, right, bottom };
        ctx->has_dirty = 1;
    } else {
        if (left < ctx->dirty_rect.left) ctx->dirty_rect.left = left;
        if (top < ctx->dirty_rect.top) ctx->dirty_rect.top = top;
        if (right > ctx->dirty_rect.right) ctx->dirty_rect.right = right;
        if (bottom > ctx->dirty_rect.bottom) ctx->dirty_rect.bottom = bottom;
    }
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int substrate_splash_present_ahb(long handle, AHardwareBuffer *ahb) {
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx || !ahb || !ctx->window || !ctx->api.ahbLock || !ctx->api.ahbUnlock ||
        !ctx->api.ahbDescribe || !ctx->api.lock || !ctx->api.unlockAndPost) {
        return -EINVAL;
    }
    AHardwareBuffer_Desc desc;
    memset(&desc, 0, sizeof(desc));
    ctx->api.ahbDescribe(ahb, &desc);

    void *vaddr = NULL;
    if (ctx->api.ahbLock(ahb, 0x3ULL /* CPU_READ_OFTEN */, -1, NULL, &vaddr) != 0 || !vaddr) {
        return -EIO;
    }
    ANativeWindow_Buffer nwbuf;
    if (ctx->api.lock(ctx->window, &nwbuf, NULL) == 0 && nwbuf.bits) {
        int32_t cw = (nwbuf.width < (int32_t)desc.width) ? nwbuf.width : (int32_t)desc.width;
        int32_t ch = (nwbuf.height < (int32_t)desc.height) ? nwbuf.height : (int32_t)desc.height;
        const uint32_t *src = (const uint32_t *)vaddr;
        uint32_t *dst = (uint32_t *)nwbuf.bits;
        for (int32_t y = 0; y < ch; y++) {
            memcpy(dst + (size_t)y * (size_t)nwbuf.stride,
                   src + (size_t)y * (size_t)desc.stride,
                   (size_t)cw * sizeof(uint32_t));
        }
        ctx->api.unlockAndPost(ctx->window);
    }
    ctx->api.ahbUnlock(ahb, NULL);
    return 0;
}

/* ==================== JNI Exports (dev.substrate.debian.SubstrateApp) ==================== */

JNIEXPORT jlong JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSplashAttachSurface(
    JNIEnv *env, jclass cls,
    jobject surface, jint width, jint height, jint refreshHz, jint tier)
{
    (void)cls;
    splash_ctx_t *ctx = calloc(1U, sizeof(splash_ctx_t));
    if (!ctx) return 0;

    pthread_mutex_init(&ctx->mu, NULL);
    pthread_cond_init(&ctx->cv, NULL);
    ctx->width = (width > 0) ? width : 1080;
    ctx->height = (height > 0) ? height : 2400;
    ctx->refresh_hz = (refreshHz == 90 || refreshHz == 120) ? refreshHz : 60;
    ctx->tier = tier;
    ctx->running = 1;
    atomic_store_explicit(&ctx->stage, 0, memory_order_release);

    load_libandroid(&ctx->api);
    if (env && surface && ctx->api.fromSurface) {
        ctx->window = ctx->api.fromSurface(env, surface);
        if (ctx->window && ctx->api.setBuffersGeometry) {
            ctx->api.setBuffersGeometry(ctx->window, ctx->width, ctx->height, 1 /* WINDOW_FORMAT_RGBA_8888 */);
        }
    }

    splash_append_log_locked(ctx, 0, "[  OK  ] Frame-0 #000000 OLED splash bridge attached");

    if (pthread_create(&ctx->thread, NULL, splash_render_thread, ctx) == 0) {
        pthread_mutex_lock(&ctx->mu);
        while (!ctx->tid_ready) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        pthread_mutex_unlock(&ctx->mu);
    } else {
        ctx->running = 0;
    }

    return (jlong)(uintptr_t)ctx;
}

JNIEXPORT void JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSplashSetStage(
    JNIEnv *env, jclass cls,
    jlong handle, jint stage, jstring logLine)
{
    (void)cls;
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx) return;

    const char *cstr = NULL;
    if (env && logLine) {
        cstr = (*env)->GetStringUTFChars(env, logLine, NULL);
    }

    pthread_mutex_lock(&ctx->mu);
    int cur_stage = atomic_load_explicit(&ctx->stage, memory_order_relaxed);
    if (stage == 0) {
        atomic_store_explicit(&ctx->stage, 0, memory_order_release);
        ctx->crossfade_active = 0;
        ctx->crossfade_done = 0;
    } else if ((int)stage > cur_stage) {
        int clamped = (stage > 5) ? 5 : (int)stage;
        atomic_store_explicit(&ctx->stage, clamped, memory_order_release);
    }
    splash_append_log_locked(ctx, (int)stage, cstr);
    if (stage >= 5 && !ctx->crossfade_active) {
        ctx->crossfade_active = 1;
        ctx->crossfade_start_ns = mono_now_ns();
    }
    pthread_mutex_unlock(&ctx->mu);

    if (cstr && env && logLine) {
        (*env)->ReleaseStringUTFChars(env, logLine, cstr);
    }
}

JNIEXPORT void JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSplashToggleConsole(
    JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx) return;

    int prev = atomic_load_explicit(&ctx->console_visible, memory_order_relaxed);
    atomic_store_explicit(&ctx->console_visible, !prev, memory_order_release);
}

JNIEXPORT jint JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSplashGetRenderTid(
    JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx) return -1;
    return (jint)atomic_load_explicit(&ctx->render_tid, memory_order_acquire);
}

JNIEXPORT void JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSplashDetachSurface(
    JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    splash_ctx_t *ctx = (splash_ctx_t *)(uintptr_t)handle;
    if (!ctx) return;

    pthread_mutex_lock(&ctx->mu);
    int was_running = ctx->running;
    ctx->running = 0;
    pthread_mutex_unlock(&ctx->mu);

    if (was_running) {
        pthread_join(ctx->thread, NULL);
    }

    for (int i = 0; i < 3; i++) {
        if (ctx->tier_b[i].base) {
            munmap(ctx->tier_b[i].base, ctx->tier_b[i].mapped_bytes);
        }
    }

    if (ctx->window && ctx->api.release) {
        ctx->api.release(ctx->window);
    }
    if (ctx->api.libandroid) {
        dlclose(ctx->api.libandroid);
    }

    pthread_cond_destroy(&ctx->cv);
    pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}
