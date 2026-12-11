/*
 * guest/audio/libspa_substrate_aaudio.c — PipeWire 0.2 SPA Audio Sink Plugin
 *
 * Installed at:
 *   /usr/lib/aarch64-linux-gnu/spa-0.2/substrate/libspa-substrate-aaudio.so
 *
 * Bridges PipeWire 1.4.2 -> host AAudio LOW_LATENCY directly via a lock-free
 * 64 KB ASharedMemory SPSC ringbuffer + eventfd (bypassing /android FUSE):
 *   - 48000 Hz, 2-channel interleaved S16_LE (accepts S16_LE or F32_LE from PipeWire)
 *   - Exact 65536-byte SPSC layout: 128 B dual-cacheline header + 16352 stereo frames
 *   - Dynamic PSI quantum stepping: 256 frames (5.3 ms) <-> 1024 frames (21.3 ms)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <spa/buffer/buffer.h>
#include <spa/node/command.h>
#include <spa/node/io.h>
#include <spa/node/node.h>
#include <spa/node/utils.h>
#include <spa/param/audio/format-utils.h>
#include <spa/param/buffers.h>
#include <spa/param/latency-utils.h>
#include <spa/param/param.h>
#include <spa/param/props.h>
#include <spa/pod/builder.h>
#include <spa/pod/filter.h>
#include <spa/pod/parser.h>
#include <spa/support/log.h>
#include <spa/support/loop.h>
#include <spa/support/plugin.h>
#include <spa/utils/dict.h>
#include <spa/utils/hook.h>
#include <spa/utils/names.h>
#include <spa/utils/string.h>

#define SUBSTRATE_AUDIO_MAGIC        0x53415544U /* "SAUD" */
#define SUBSTRATE_AUDIO_VERSION      1U
#define SUBSTRATE_AUDIO_RATE_HZ      48000U
#define SUBSTRATE_AUDIO_CHANNELS     2U
#define SUBSTRATE_AUDIO_RING_FRAMES  16352U
#define SUBSTRATE_AUDIO_SHM_BYTES    65536U
#define SUBSTRATE_AUDIO_Q_NORMAL     256U
#define SUBSTRATE_AUDIO_Q_CONTENTION 1024U
#define SUBSTRATE_AUDIO_QUANTUM_FILE "/run/substrate-audio.quantum"
#define SUBSTRATE_AUDIO_SHM_PATH     "/run/substrate-audio.shm"

typedef struct {
    /* [0..63] Producer cacheline */
    uint32_t magic;
    uint32_t version;
    uint32_t sample_rate_hz;
    uint32_t channels;
    uint32_t quantum_frames;
    uint32_t reserved0;
    uint64_t write_frames;
    uint64_t producer_xruns;
    uint8_t  pad0[24];

    /* [64..127] Consumer cacheline */
    uint64_t read_frames;
    uint64_t consumer_xruns;
    uint32_t consumer_active;
    uint32_t reserved1;
    uint8_t  pad1[40];

    /* [128..65535] 16352 stereo S16_LE frames = 65408 bytes */
    int16_t  samples[SUBSTRATE_AUDIO_RING_FRAMES * SUBSTRATE_AUDIO_CHANNELS];
} substrate_audio_shm_t;

_Static_assert(sizeof(substrate_audio_shm_t) == SUBSTRATE_AUDIO_SHM_BYTES,
               "substrate_audio_shm_t must be exactly 64 KB");
_Static_assert(offsetof(substrate_audio_shm_t, read_frames) == 64,
               "consumer fields must start at cacheline offset 64");
_Static_assert(offsetof(substrate_audio_shm_t, samples) == 128,
               "PCM samples must start at offset 128");

/* =========================================================================
 * Lock-Free SPSC Ringbuffer Operations (Acquire/Release)
 * ========================================================================= */

static void substrate_aaudio_ring_init(substrate_audio_shm_t *shm, uint32_t initial_quantum) {
    memset(shm, 0, sizeof(*shm));
    shm->magic = SUBSTRATE_AUDIO_MAGIC;
    shm->version = SUBSTRATE_AUDIO_VERSION;
    shm->sample_rate_hz = SUBSTRATE_AUDIO_RATE_HZ;
    shm->channels = SUBSTRATE_AUDIO_CHANNELS;
    uint32_t q = (initial_quantum > SUBSTRATE_AUDIO_Q_NORMAL)
                 ? SUBSTRATE_AUDIO_Q_CONTENTION : SUBSTRATE_AUDIO_Q_NORMAL;
    __atomic_store_n(&shm->quantum_frames, q, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->write_frames, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->read_frames, 0ULL, __ATOMIC_RELEASE);
}

static uint32_t substrate_aaudio_ring_avail_write(const substrate_audio_shm_t *shm) {
    uint64_t w = __atomic_load_n(&shm->write_frames, __ATOMIC_RELAXED);
    uint64_t r = __atomic_load_n(&shm->read_frames, __ATOMIC_ACQUIRE);
    if (w < r || (w - r) >= SUBSTRATE_AUDIO_RING_FRAMES) return 0;
    return (uint32_t)(SUBSTRATE_AUDIO_RING_FRAMES - (w - r));
}

static uint32_t substrate_aaudio_ring_avail_read(const substrate_audio_shm_t *shm) {
    uint64_t w = __atomic_load_n(&shm->write_frames, __ATOMIC_ACQUIRE);
    uint64_t r = __atomic_load_n(&shm->read_frames, __ATOMIC_RELAXED);
    if (w <= r) return 0;
    uint64_t diff = w - r;
    return (diff > SUBSTRATE_AUDIO_RING_FRAMES) ? SUBSTRATE_AUDIO_RING_FRAMES : (uint32_t)diff;
}

static uint32_t substrate_aaudio_ring_write_s16(substrate_audio_shm_t *shm, int event_fd,
                                                const int16_t *pcm, uint32_t nframes) {
    if (!shm || !pcm || nframes == 0) return 0;
    uint64_t r = __atomic_load_n(&shm->read_frames, __ATOMIC_ACQUIRE);
    uint64_t w = __atomic_load_n(&shm->write_frames, __ATOMIC_RELAXED);
    uint64_t used = (w >= r) ? (w - r) : 0;
    uint32_t free_f = (used < SUBSTRATE_AUDIO_RING_FRAMES)
                      ? (uint32_t)(SUBSTRATE_AUDIO_RING_FRAMES - used) : 0;

    uint32_t take = (nframes <= free_f) ? nframes : free_f;
    if (take < nframes) {
        __atomic_fetch_add(&shm->producer_xruns, 1ULL, __ATOMIC_RELAXED);
    }
    if (take > 0) {
        uint32_t widx = (uint32_t)(w % SUBSTRATE_AUDIO_RING_FRAMES);
        uint32_t first = SUBSTRATE_AUDIO_RING_FRAMES - widx;
        if (first > take) first = take;
        memcpy(&shm->samples[widx * 2U], pcm, (size_t)first * 4U);
        if (take > first) {
            memcpy(&shm->samples[0], pcm + first * 2U, (size_t)(take - first) * 4U);
        }
        __atomic_store_n(&shm->write_frames, w + take, __ATOMIC_RELEASE);
        if (event_fd >= 0) {
            uint64_t sig = 1ULL;
            (void)write(event_fd, &sig, sizeof(sig));
        }
    }
    return take;
}

static uint32_t substrate_aaudio_ring_write_f32(substrate_audio_shm_t *shm, int event_fd,
                                                const float *pcm_f32, uint32_t nframes) {
    if (!shm || !pcm_f32 || nframes == 0) return 0;
    int16_t tmp[2048 * 2];
    uint32_t done = 0;
    while (done < nframes) {
        uint32_t chunk = nframes - done;
        if (chunk > 2048U) chunk = 2048U;
        for (uint32_t i = 0; i < chunk * 2U; i++) {
            float v = pcm_f32[done * 2U + i];
            if (v > 1.0f) v = 1.0f;
            else if (v < -1.0f) v = -1.0f;
            tmp[i] = (int16_t)(v * 32767.0f);
        }
        uint32_t wr = substrate_aaudio_ring_write_s16(shm, -1, tmp, chunk);
        done += wr;
        if (wr < chunk) break;
    }
    if (done > 0 && event_fd >= 0) {
        uint64_t sig = 1ULL;
        (void)write(event_fd, &sig, sizeof(sig));
    }
    return done;
}

static uint32_t substrate_aaudio_ring_read_s16(substrate_audio_shm_t *shm,
                                               int16_t *out, uint32_t nframes) {
    if (!shm || !out || nframes == 0) return 0;
    uint64_t w = __atomic_load_n(&shm->write_frames, __ATOMIC_ACQUIRE);
    uint64_t r = __atomic_load_n(&shm->read_frames, __ATOMIC_RELAXED);
    uint64_t avail = (w > r) ? (w - r) : 0;
    uint32_t take = (nframes <= avail) ? nframes : (uint32_t)avail;
    if (take > 0) {
        uint32_t ridx = (uint32_t)(r % SUBSTRATE_AUDIO_RING_FRAMES);
        uint32_t first = SUBSTRATE_AUDIO_RING_FRAMES - ridx;
        if (first > take) first = take;
        memcpy(out, &shm->samples[ridx * 2U], (size_t)first * 4U);
        if (take > first) {
            memcpy(out + first * 2U, &shm->samples[0], (size_t)(take - first) * 4U);
        }
        __atomic_store_n(&shm->read_frames, r + take, __ATOMIC_RELEASE);
    }
    return take;
}

/* =========================================================================
 * PipeWire SPA 0.2 Sink Node Implementation
 * ========================================================================= */

#define MAX_BUFFERS 16

typedef struct {
    struct spa_handle handle;
    struct spa_node node;

    struct spa_log *log;
    struct spa_loop *data_loop;
    struct spa_hook_list hooks;
    struct spa_callbacks callbacks;

    struct spa_node_info info;
    struct spa_param_info params[4];

    struct spa_port_info port_info;
    struct spa_param_info port_params[5];

    struct spa_io_buffers *io_buffers;
    struct spa_io_clock *io_clock;
    struct spa_io_position *io_position;

    struct spa_buffer *buffers[MAX_BUFFERS];
    uint32_t n_buffers;

    int started;
    int have_format;
    struct spa_audio_info_raw fmt;
    uint32_t quantum_frames;
    float volume;
    int mute;

    int shm_fd;
    int shm_owned;
    int event_fd;
    int event_owned;
    substrate_audio_shm_t *shm;
    uint64_t last_q_poll_ms;
} substrate_sink_t;

static uint64_t spa_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * SPA_NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}

static uint32_t substrate_aaudio_step_quantum(substrate_sink_t *impl, uint32_t req_quantum) {
    uint32_t q = (req_quantum > SUBSTRATE_AUDIO_Q_NORMAL)
                 ? SUBSTRATE_AUDIO_Q_CONTENTION : SUBSTRATE_AUDIO_Q_NORMAL;
    impl->quantum_frames = q;
    if (impl->shm) __atomic_store_n(&impl->shm->quantum_frames, q, __ATOMIC_RELEASE);
    if (impl->io_clock) {
        impl->io_clock->target_rate = SPA_FRACTION(1, SUBSTRATE_AUDIO_RATE_HZ);
        impl->io_clock->target_duration = q;
    }
    return q;
}

static void check_quantum_override_file(substrate_sink_t *impl, uint64_t now_ns) {
    uint64_t now_ms = now_ns / 1000000ULL;
    if (now_ms - impl->last_q_poll_ms < 200ULL) return;
    impl->last_q_poll_ms = now_ms;
    int fd = open(SUBSTRATE_AUDIO_QUANTUM_FILE, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n > 0) {
        long val = strtol(buf, NULL, 10);
        if (val == 256 || val == 1024) {
            if ((uint32_t)val != impl->quantum_frames)
                (void)substrate_aaudio_step_quantum(impl, (uint32_t)val);
        }
    }
}

static void emit_node_info(substrate_sink_t *impl, bool full) {
    uint64_t old = impl->info.change_mask;
    if (full) impl->info.change_mask = SPA_NODE_CHANGE_MASK_FLAGS | SPA_NODE_CHANGE_MASK_PARAMS;
    if (impl->info.change_mask) {
        spa_node_emit_info(&impl->hooks, &impl->info);
        impl->info.change_mask = old;
    }
}

static void emit_port_info(substrate_sink_t *impl, bool full) {
    uint64_t old = impl->port_info.change_mask;
    if (full) impl->port_info.change_mask = SPA_PORT_CHANGE_MASK_FLAGS | SPA_PORT_CHANGE_MASK_PARAMS;
    if (impl->port_info.change_mask) {
        spa_node_emit_port_info(&impl->hooks, SPA_DIRECTION_INPUT, 0, &impl->port_info);
        impl->port_info.change_mask = old;
    }
}

static int impl_node_add_listener(void *object, struct spa_hook *listener,
                                  const struct spa_node_events *events, void *data) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || !listener || !events) return -EINVAL;
    struct spa_hook_list save;
    spa_hook_list_isolate(&impl->hooks, &save, listener, events, data);
    emit_node_info(impl, true);
    emit_port_info(impl, true);
    spa_hook_list_join(&impl->hooks, &save);
    return 0;
}

static int impl_node_set_callbacks(void *object, const struct spa_node_callbacks *callbacks,
                                   void *data) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl) return -EINVAL;
    impl->callbacks = SPA_CALLBACKS_INIT(callbacks, data);
    return 0;
}

static int impl_node_sync(void *object, int seq) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl) return -EINVAL;
    spa_node_emit_result(&impl->hooks, seq, 0, 0, NULL);
    return 0;
}

static int impl_node_enum_params(void *object, int seq, uint32_t id,
                                 uint32_t start, uint32_t max,
                                 const struct spa_pod *filter) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    uint8_t buffer[1024];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(buffer, sizeof(buffer));
    struct spa_pod_builder_state b_state = b.state;
    struct spa_result_node_params param;
    uint32_t count = 0;

    if (!impl || max == 0) return -EINVAL;
    param.id = id;
    param.next = start;

next:
    param.index = param.next++;
    spa_pod_builder_reset(&b, &b_state);
    switch (id) {
    case SPA_PARAM_PropInfo:
        if (param.index == 0) {
            param.param = (struct spa_pod *)spa_pod_builder_add_object(
                &b, SPA_TYPE_OBJECT_PropInfo, id,
                SPA_PROP_INFO_id, SPA_POD_Id(SPA_PROP_volume),
                SPA_PROP_INFO_name, SPA_POD_String("volume"),
                SPA_PROP_INFO_type, SPA_POD_CHOICE_RANGE_Float(1.0f, 0.0f, 1.0f));
        } else if (param.index == 1) {
            param.param = (struct spa_pod *)spa_pod_builder_add_object(
                &b, SPA_TYPE_OBJECT_PropInfo, id,
                SPA_PROP_INFO_id, SPA_POD_Id(SPA_PROP_periodSize),
                SPA_PROP_INFO_name, SPA_POD_String("quantum"),
                SPA_PROP_INFO_type, SPA_POD_CHOICE_ENUM_Int(2, 256, 1024));
        } else {
            return 0;
        }
        break;
    case SPA_PARAM_Props:
        if (param.index != 0) return 0;
        param.param = (struct spa_pod *)spa_pod_builder_add_object(
            &b, SPA_TYPE_OBJECT_Props, id,
            SPA_PROP_volume, SPA_POD_Float(impl->volume),
            SPA_PROP_mute, SPA_POD_Bool(impl->mute ? true : false),
            SPA_PROP_periodSize, SPA_POD_Int((int32_t)impl->quantum_frames),
            SPA_PROP_rate, SPA_POD_Int(SUBSTRATE_AUDIO_RATE_HZ));
        break;
    case SPA_PARAM_IO:
        if (param.index == 0) {
            param.param = (struct spa_pod *)spa_pod_builder_add_object(
                &b, SPA_TYPE_OBJECT_ParamIO, id,
                SPA_PARAM_IO_id, SPA_POD_Id(SPA_IO_Clock),
                SPA_PARAM_IO_size, SPA_POD_Int(sizeof(struct spa_io_clock)));
        } else if (param.index == 1) {
            param.param = (struct spa_pod *)spa_pod_builder_add_object(
                &b, SPA_TYPE_OBJECT_ParamIO, id,
                SPA_PARAM_IO_id, SPA_POD_Id(SPA_IO_Position),
                SPA_PARAM_IO_size, SPA_POD_Int(sizeof(struct spa_io_position)));
        } else {
            return 0;
        }
        break;
    default:
        return -ENOENT;
    }

    if (spa_pod_filter(&b, &param.param, param.param, filter) < 0) goto next;
    spa_node_emit_result(&impl->hooks, seq, 0, SPA_RESULT_TYPE_NODE_PARAMS, &param);
    if (++count != max) goto next;
    return 0;
}

static int impl_node_set_param(void *object, uint32_t id, uint32_t flags,
                               const struct spa_pod *param) {
    (void)flags;
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || !param) return -EINVAL;
    if (id != SPA_PARAM_Props) return -ENOENT;

    float vol = impl->volume;
    bool mute = impl->mute ? true : false;
    int32_t q = (int32_t)impl->quantum_frames;
    spa_pod_parse_object(param, SPA_TYPE_OBJECT_Props, NULL,
                         SPA_PROP_volume, SPA_POD_OPT_Float(&vol),
                         SPA_PROP_mute, SPA_POD_OPT_Bool(&mute),
                         SPA_PROP_periodSize, SPA_POD_OPT_Int(&q));
    impl->volume = vol;
    impl->mute = mute ? 1 : 0;
    if (q > 0) (void)substrate_aaudio_step_quantum(impl, (uint32_t)q);
    return 0;
}

static int impl_node_set_io(void *object, uint32_t id, void *data, size_t size) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl) return -EINVAL;
    switch (id) {
    case SPA_IO_Clock:
        if (data && size < sizeof(struct spa_io_clock)) return -ENOSPC;
        impl->io_clock = (struct spa_io_clock *)data;
        if (impl->io_clock) {
            snprintf(impl->io_clock->name, sizeof(impl->io_clock->name), "substrate.aaudio");
            impl->io_clock->rate = SPA_FRACTION(1, SUBSTRATE_AUDIO_RATE_HZ);
            impl->io_clock->target_rate = SPA_FRACTION(1, SUBSTRATE_AUDIO_RATE_HZ);
            impl->io_clock->target_duration = impl->quantum_frames;
        }
        return 0;
    case SPA_IO_Position:
        if (data && size < sizeof(struct spa_io_position)) return -ENOSPC;
        impl->io_position = (struct spa_io_position *)data;
        return 0;
    default:
        return -ENOENT;
    }
}

static int impl_node_send_command(void *object, const struct spa_command *command) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || !command) return -EINVAL;
    switch (SPA_NODE_COMMAND_ID(command)) {
    case SPA_NODE_COMMAND_Start:
        impl->started = 1;
        return 0;
    case SPA_NODE_COMMAND_Pause:
    case SPA_NODE_COMMAND_Suspend:
        impl->started = 0;
        return 0;
    case SPA_NODE_COMMAND_Flush:
        if (impl->shm) {
            uint64_t w = __atomic_load_n(&impl->shm->write_frames, __ATOMIC_ACQUIRE);
            __atomic_store_n(&impl->shm->read_frames, w, __ATOMIC_RELEASE);
        }
        return 0;
    default:
        return -ENOTSUP;
    }
}

static int impl_node_add_port(void *object, enum spa_direction direction,
                              uint32_t port_id, const struct spa_dict *props) {
    (void)object; (void)direction; (void)port_id; (void)props;
    return -ENOTSUP;
}

static int impl_node_remove_port(void *object, enum spa_direction direction, uint32_t port_id) {
    (void)object; (void)direction; (void)port_id;
    return -ENOTSUP;
}

static int impl_node_port_enum_params(void *object, int seq,
                                      enum spa_direction direction, uint32_t port_id,
                                      uint32_t id, uint32_t start, uint32_t max,
                                      const struct spa_pod *filter) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    uint8_t buffer[1024];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(buffer, sizeof(buffer));
    struct spa_pod_builder_state b_state = b.state;
    struct spa_result_node_params param;
    uint32_t count = 0;

    if (!impl || direction != SPA_DIRECTION_INPUT || port_id != 0 || max == 0)
        return -EINVAL;

    param.id = id;
    param.next = start;

next:
    param.index = param.next++;
    spa_pod_builder_reset(&b, &b_state);
    switch (id) {
    case SPA_PARAM_EnumFormat:
        if (param.index == 0) {
            param.param = (struct spa_pod *)spa_pod_builder_add_object(
                &b, SPA_TYPE_OBJECT_Format, id,
                SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_audio),
                SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
                SPA_FORMAT_AUDIO_format, SPA_POD_CHOICE_ENUM_Id(3,
                    SPA_AUDIO_FORMAT_S16_LE, SPA_AUDIO_FORMAT_S16_LE, SPA_AUDIO_FORMAT_F32_LE),
                SPA_FORMAT_AUDIO_rate, SPA_POD_Int(SUBSTRATE_AUDIO_RATE_HZ),
                SPA_FORMAT_AUDIO_channels, SPA_POD_Int(SUBSTRATE_AUDIO_CHANNELS));
        } else {
            return 0;
        }
        break;
    case SPA_PARAM_Format:
        if (!impl->have_format || param.index != 0) return 0;
        param.param = spa_format_audio_raw_build(&b, id, &impl->fmt);
        break;
    case SPA_PARAM_Buffers:
        if (param.index != 0) return 0;
        param.param = (struct spa_pod *)spa_pod_builder_add_object(
            &b, SPA_TYPE_OBJECT_ParamBuffers, id,
            SPA_PARAM_BUFFERS_buffers, SPA_POD_CHOICE_RANGE_Int(2, 1, MAX_BUFFERS),
            SPA_PARAM_BUFFERS_blocks, SPA_POD_Int(1),
            SPA_PARAM_BUFFERS_size, SPA_POD_CHOICE_RANGE_Int(
                (int32_t)(impl->quantum_frames * 8U), 1024, 32768),
            SPA_PARAM_BUFFERS_stride, SPA_POD_Int(
                (impl->fmt.format == SPA_AUDIO_FORMAT_F32_LE) ? 8 : 4));
        break;
    case SPA_PARAM_IO:
        if (param.index != 0) return 0;
        param.param = (struct spa_pod *)spa_pod_builder_add_object(
            &b, SPA_TYPE_OBJECT_ParamIO, id,
            SPA_PARAM_IO_id, SPA_POD_Id(SPA_IO_Buffers),
            SPA_PARAM_IO_size, SPA_POD_Int(sizeof(struct spa_io_buffers)));
        break;
    case SPA_PARAM_Latency: {
        if (param.index != 0) return 0;
        struct spa_latency_info lat = SPA_LATENCY_INFO(
            SPA_DIRECTION_INPUT,
            .min_quantum = (float)SUBSTRATE_AUDIO_Q_NORMAL,
            .max_quantum = (float)SUBSTRATE_AUDIO_Q_CONTENTION,
            .min_rate = SUBSTRATE_AUDIO_RATE_HZ,
            .max_rate = SUBSTRATE_AUDIO_RATE_HZ,
            .min_ns = (uint64_t)SUBSTRATE_AUDIO_Q_NORMAL * SPA_NSEC_PER_SEC / SUBSTRATE_AUDIO_RATE_HZ,
            .max_ns = (uint64_t)SUBSTRATE_AUDIO_Q_CONTENTION * SPA_NSEC_PER_SEC / SUBSTRATE_AUDIO_RATE_HZ);
        param.param = spa_latency_build(&b, id, &lat);
        break;
    }
    default:
        return -ENOENT;
    }

    if (spa_pod_filter(&b, &param.param, param.param, filter) < 0) goto next;
    spa_node_emit_result(&impl->hooks, seq, 0, SPA_RESULT_TYPE_NODE_PARAMS, &param);
    if (++count != max) goto next;
    return 0;
}

static int impl_node_port_set_param(void *object, enum spa_direction direction, uint32_t port_id,
                                    uint32_t id, uint32_t flags, const struct spa_pod *param) {
    (void)flags;
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || direction != SPA_DIRECTION_INPUT || port_id != 0) return -EINVAL;
    if (id == SPA_PARAM_Latency) return 0;
    if (id != SPA_PARAM_Format) return -ENOENT;

    if (!param) {
        impl->have_format = 0;
        return 0;
    }
    struct spa_audio_info info;
    memset(&info, 0, sizeof(info));
    int rc = spa_format_audio_parse(param, &info);
    if (rc < 0) return rc;
    if (info.media_subtype != SPA_MEDIA_SUBTYPE_raw) return -ENOTSUP;
    if (info.info.raw.rate != SUBSTRATE_AUDIO_RATE_HZ ||
        info.info.raw.channels != SUBSTRATE_AUDIO_CHANNELS)
        return -EINVAL;
    if (info.info.raw.format != SPA_AUDIO_FORMAT_S16_LE &&
        info.info.raw.format != SPA_AUDIO_FORMAT_F32_LE)
        return -EINVAL;

    impl->fmt = info.info.raw;
    impl->have_format = 1;
    return 0;
}

static int impl_node_port_use_buffers(void *object, enum spa_direction direction, uint32_t port_id,
                                      uint32_t flags, struct spa_buffer **buffers,
                                      uint32_t n_buffers) {
    (void)flags;
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || direction != SPA_DIRECTION_INPUT || port_id != 0) return -EINVAL;
    if (n_buffers > MAX_BUFFERS) return -EINVAL;
    for (uint32_t i = 0; i < n_buffers; i++) impl->buffers[i] = buffers[i];
    impl->n_buffers = n_buffers;
    return 0;
}

static int impl_node_port_set_io(void *object, enum spa_direction direction, uint32_t port_id,
                                 uint32_t id, void *data, size_t size) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || direction != SPA_DIRECTION_INPUT || port_id != 0) return -EINVAL;
    if (id != SPA_IO_Buffers) return -ENOENT;
    if (data && size < sizeof(struct spa_io_buffers)) return -ENOSPC;
    impl->io_buffers = (struct spa_io_buffers *)data;
    return 0;
}

static int impl_node_port_reuse_buffer(void *object, uint32_t port_id, uint32_t buffer_id) {
    (void)object; (void)port_id; (void)buffer_id;
    return 0;
}

static int impl_node_process(void *object) {
    substrate_sink_t *impl = (substrate_sink_t *)object;
    if (!impl || !impl->io_buffers) return -EINVAL;

    uint64_t now_ns = spa_now_ns();
    check_quantum_override_file(impl, now_ns);
    if (impl->io_position && impl->io_position->clock.target_duration > 0) {
        uint32_t td = (uint32_t)impl->io_position->clock.target_duration;
        if (td != impl->quantum_frames && (td == 256U || td == 1024U))
            (void)substrate_aaudio_step_quantum(impl, td);
    }

    struct spa_io_buffers *io = impl->io_buffers;
    if (io->status != SPA_STATUS_HAVE_DATA || io->buffer_id >= impl->n_buffers)
        return SPA_STATUS_NEED_DATA;

    struct spa_buffer *buf = impl->buffers[io->buffer_id];
    if (buf && buf->n_datas > 0 && buf->datas[0].data && buf->datas[0].chunk) {
        uint32_t sz = buf->datas[0].chunk->size;
        uint32_t off = buf->datas[0].chunk->offset;
        const uint8_t *src = (const uint8_t *)buf->datas[0].data + off;

        float gain = impl->mute ? 0.0f : impl->volume;
        if (gain < 0.0f) gain = 0.0f;
        if (gain > 4.0f) gain = 4.0f;

        if (impl->fmt.format == SPA_AUDIO_FORMAT_F32_LE) {
            uint32_t nframes = sz / (sizeof(float) * SUBSTRATE_AUDIO_CHANNELS);
            if (impl->mute || gain == 0.0f) {
                int16_t zeros[2048 * 2] = {0};
                uint32_t rem = nframes;
                while (rem > 0) {
                    uint32_t c = (rem > 2048U) ? 2048U : rem;
                    (void)substrate_aaudio_ring_write_s16(impl->shm, impl->event_fd, zeros, c);
                    rem -= c;
                }
            } else if (gain == 1.0f) {
                uint32_t wr = substrate_aaudio_ring_write_f32(impl->shm, impl->event_fd,
                                                              (const float *)src, nframes);
                if (wr < nframes && impl->callbacks.funcs)
                    spa_node_call_xrun(&impl->callbacks, now_ns / 1000ULL, 0, NULL);
            } else {
                const float *fsrc = (const float *)src;
                int16_t tmp[2048 * 2];
                uint32_t done = 0;
                while (done < nframes) {
                    uint32_t c = nframes - done;
                    if (c > 2048U) c = 2048U;
                    for (uint32_t i = 0; i < c * 2U; i++) {
                        float v = fsrc[done * 2U + i] * gain;
                        if (v > 1.0f) v = 1.0f;
                        else if (v < -1.0f) v = -1.0f;
                        tmp[i] = (int16_t)(v * 32767.0f);
                    }
                    uint32_t wr = substrate_aaudio_ring_write_s16(impl->shm, impl->event_fd, tmp, c);
                    done += wr;
                    if (wr < c) {
                        if (impl->callbacks.funcs)
                            spa_node_call_xrun(&impl->callbacks, now_ns / 1000ULL, 0, NULL);
                        break;
                    }
                }
            }
        } else {
            uint32_t nframes = sz / (sizeof(int16_t) * SUBSTRATE_AUDIO_CHANNELS);
            if (impl->mute || gain == 0.0f) {
                int16_t zeros[2048 * 2] = {0};
                uint32_t rem = nframes;
                while (rem > 0) {
                    uint32_t c = (rem > 2048U) ? 2048U : rem;
                    (void)substrate_aaudio_ring_write_s16(impl->shm, impl->event_fd, zeros, c);
                    rem -= c;
                }
            } else if (gain == 1.0f) {
                uint32_t wr = substrate_aaudio_ring_write_s16(impl->shm, impl->event_fd,
                                                              (const int16_t *)src, nframes);
                if (wr < nframes && impl->callbacks.funcs)
                    spa_node_call_xrun(&impl->callbacks, now_ns / 1000ULL, 0, NULL);
            } else {
                const int16_t *ssrc = (const int16_t *)src;
                int16_t tmp[2048 * 2];
                uint32_t done = 0;
                while (done < nframes) {
                    uint32_t c = nframes - done;
                    if (c > 2048U) c = 2048U;
                    for (uint32_t i = 0; i < c * 2U; i++) {
                        float v = (float)ssrc[done * 2U + i] * gain;
                        if (v > 32767.0f) v = 32767.0f;
                        else if (v < -32768.0f) v = -32768.0f;
                        tmp[i] = (int16_t)v;
                    }
                    uint32_t wr = substrate_aaudio_ring_write_s16(impl->shm, impl->event_fd, tmp, c);
                    done += wr;
                    if (wr < c) {
                        if (impl->callbacks.funcs)
                            spa_node_call_xrun(&impl->callbacks, now_ns / 1000ULL, 0, NULL);
                        break;
                    }
                }
            }
        }
    }

    if (impl->io_clock) {
        impl->io_clock->nsec = now_ns;
        impl->io_clock->duration = impl->quantum_frames;
        impl->io_clock->position += impl->quantum_frames;
        impl->io_clock->next_nsec = now_ns +
            ((uint64_t)impl->quantum_frames * SPA_NSEC_PER_SEC) / SUBSTRATE_AUDIO_RATE_HZ;
    }

    io->status = SPA_STATUS_NEED_DATA;
    return SPA_STATUS_NEED_DATA;
}

static const struct spa_node_methods substrate_node_methods = {
    SPA_VERSION_NODE_METHODS,
    .add_listener = impl_node_add_listener,
    .set_callbacks = impl_node_set_callbacks,
    .sync = impl_node_sync,
    .enum_params = impl_node_enum_params,
    .set_param = impl_node_set_param,
    .set_io = impl_node_set_io,
    .send_command = impl_node_send_command,
    .add_port = impl_node_add_port,
    .remove_port = impl_node_remove_port,
    .port_enum_params = impl_node_port_enum_params,
    .port_set_param = impl_node_port_set_param,
    .port_use_buffers = impl_node_port_use_buffers,
    .port_set_io = impl_node_port_set_io,
    .port_reuse_buffer = impl_node_port_reuse_buffer,
    .process = impl_node_process,
};

static int impl_handle_get_interface(struct spa_handle *handle, const char *type, void **interface) {
    substrate_sink_t *impl = (substrate_sink_t *)handle;
    if (!impl || !type || !interface) return -EINVAL;
    if (strcmp(type, SPA_TYPE_INTERFACE_Node) == 0) {
        *interface = &impl->node;
        return 0;
    }
    return -ENOENT;
}

static int impl_handle_clear(struct spa_handle *handle) {
    substrate_sink_t *impl = (substrate_sink_t *)handle;
    if (!impl) return -EINVAL;
    if (impl->shm && impl->shm != MAP_FAILED) {
        munmap(impl->shm, SUBSTRATE_AUDIO_SHM_BYTES);
        impl->shm = NULL;
    }
    if (impl->shm_owned && impl->shm_fd >= 0) close(impl->shm_fd);
    if (impl->event_owned && impl->event_fd >= 0) close(impl->event_fd);
    impl->shm_fd = -1;
    impl->event_fd = -1;
    return 0;
}

static size_t impl_get_size(const struct spa_handle_factory *factory, const struct spa_dict *params) {
    (void)factory; (void)params;
    return sizeof(substrate_sink_t);
}

static int impl_init(const struct spa_handle_factory *factory,
                     struct spa_handle *handle,
                     const struct spa_dict *info,
                     const struct spa_support *support,
                     uint32_t n_support) {
    (void)factory; (void)info;
    if (!handle) return -EINVAL;

    substrate_sink_t *impl = (substrate_sink_t *)handle;
    memset(impl, 0, sizeof(*impl));
    impl->handle.version = SPA_VERSION_HANDLE;
    impl->handle.get_interface = impl_handle_get_interface;
    impl->handle.clear = impl_handle_clear;

    impl->node.iface = SPA_INTERFACE_INIT(SPA_TYPE_INTERFACE_Node, SPA_VERSION_NODE,
                                          &substrate_node_methods, impl);
    spa_hook_list_init(&impl->hooks);

    if (support && n_support > 0) {
        impl->log = (struct spa_log *)spa_support_find(support, n_support, SPA_NAME_SUPPORT_LOG);
        impl->data_loop = (struct spa_loop *)spa_support_find(support, n_support, SPA_NAME_SUPPORT_LOOP);
    }

    impl->info = SPA_NODE_INFO_INIT();
    impl->info.max_input_ports = 1;
    impl->info.max_output_ports = 0;
    impl->info.flags = SPA_NODE_FLAG_RT;
    impl->params[0] = SPA_PARAM_INFO(SPA_PARAM_PropInfo, SPA_PARAM_INFO_READ);
    impl->params[1] = SPA_PARAM_INFO(SPA_PARAM_Props, SPA_PARAM_INFO_READWRITE);
    impl->params[2] = SPA_PARAM_INFO(SPA_PARAM_IO, SPA_PARAM_INFO_READ);
    impl->info.params = impl->params;
    impl->info.n_params = 3;

    impl->port_info = SPA_PORT_INFO_INIT();
    impl->port_info.flags = SPA_PORT_FLAG_NO_REF | SPA_PORT_FLAG_LIVE | SPA_PORT_FLAG_PHYSICAL |
                            SPA_PORT_FLAG_TERMINAL;
    impl->port_info.rate = SPA_FRACTION(1, SUBSTRATE_AUDIO_RATE_HZ);
    impl->port_params[0] = SPA_PARAM_INFO(SPA_PARAM_EnumFormat, SPA_PARAM_INFO_READ);
    impl->port_params[1] = SPA_PARAM_INFO(SPA_PARAM_Format, SPA_PARAM_INFO_WRITE);
    impl->port_params[2] = SPA_PARAM_INFO(SPA_PARAM_Buffers, SPA_PARAM_INFO_READ);
    impl->port_params[3] = SPA_PARAM_INFO(SPA_PARAM_IO, SPA_PARAM_INFO_READ);
    impl->port_params[4] = SPA_PARAM_INFO(SPA_PARAM_Latency, SPA_PARAM_INFO_READWRITE);
    impl->port_info.params = impl->port_params;
    impl->port_info.n_params = 5;

    impl->fmt.format = SPA_AUDIO_FORMAT_S16_LE;
    impl->fmt.rate = SUBSTRATE_AUDIO_RATE_HZ;
    impl->fmt.channels = SUBSTRATE_AUDIO_CHANNELS;
    impl->fmt.position[0] = SPA_AUDIO_CHANNEL_FL;
    impl->fmt.position[1] = SPA_AUDIO_CHANNEL_FR;
    impl->quantum_frames = SUBSTRATE_AUDIO_Q_NORMAL;
    impl->volume = 1.0f;

    /* Map 64 KB ASharedMemory ringbuffer + eventfd */
    impl->shm_fd = -1;
    impl->event_fd = -1;
    const char *env_shm_fd = getenv("SUBSTRATE_AUDIO_SHM_FD");
    if (env_shm_fd && env_shm_fd[0]) {
        impl->shm_fd = atoi(env_shm_fd);
    } else {
        const char *shm_path = getenv("SUBSTRATE_AUDIO_SHM_PATH");
        if (!shm_path || !shm_path[0]) shm_path = SUBSTRATE_AUDIO_SHM_PATH;
        impl->shm_fd = open(shm_path, O_RDWR | O_CLOEXEC);
        if (impl->shm_fd >= 0) impl->shm_owned = 1;
    }
    if (impl->shm_fd < 0) {
        impl->shm_fd = memfd_create("substrate-aaudio-ring", MFD_CLOEXEC);
        if (impl->shm_fd >= 0) {
            impl->shm_owned = 1;
            if (ftruncate(impl->shm_fd, SUBSTRATE_AUDIO_SHM_BYTES) != 0) {
                close(impl->shm_fd);
                impl->shm_fd = -1;
            }
        }
    }
    if (impl->shm_fd >= 0) {
        void *p = mmap(NULL, SUBSTRATE_AUDIO_SHM_BYTES, PROT_READ | PROT_WRITE,
                       MAP_SHARED, impl->shm_fd, 0);
        if (p != MAP_FAILED) {
            impl->shm = (substrate_audio_shm_t *)p;
            if (impl->shm->magic != SUBSTRATE_AUDIO_MAGIC)
                substrate_aaudio_ring_init(impl->shm, impl->quantum_frames);
        }
    }

    const char *env_efd = getenv("SUBSTRATE_AUDIO_EVENT_FD");
    if (env_efd && env_efd[0]) {
        impl->event_fd = atoi(env_efd);
    } else {
        impl->event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (impl->event_fd >= 0) impl->event_owned = 1;
    }
    return 0;
}

static const struct spa_interface_info impl_interfaces[] = {
    { SPA_TYPE_INTERFACE_Node },
};

static int impl_enum_interface_info(const struct spa_handle_factory *factory,
                                    const struct spa_interface_info **info,
                                    uint32_t *index) {
    (void)factory;
    if (!info || !index) return -EINVAL;
    if (*index >= SPA_N_ELEMENTS(impl_interfaces)) return 0;
    *info = &impl_interfaces[(*index)++];
    return 1;
}

static const struct spa_dict_item factory_items[] = {
    { SPA_KEY_FACTORY_AUTHOR, "SUBSTRATE-MD-1.0" },
    { SPA_KEY_FACTORY_DESCRIPTION, "Lock-free 64KB ASharedMemory SPSC AAudio Sink" },
    { SPA_KEY_FACTORY_NAME, "api.substrate.aaudio.sink" },
};
static const struct spa_dict factory_info = SPA_DICT_INIT_ARRAY(factory_items);

static const struct spa_handle_factory substrate_aaudio_sink_factory = {
    SPA_VERSION_HANDLE_FACTORY,
    .name = "api.substrate.aaudio.sink",
    .info = &factory_info,
    .get_size = impl_get_size,
    .init = impl_init,
    .enum_interface_info = impl_enum_interface_info,
};

SPA_EXPORT
int spa_handle_factory_enum(const struct spa_handle_factory **factory, uint32_t *index) {
    if (!factory || !index) return -EINVAL;
    if (*index == 0) {
        *factory = &substrate_aaudio_sink_factory;
        (*index)++;
        return 1;
    }
    return 0;
}
