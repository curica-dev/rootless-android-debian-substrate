#define _GNU_SOURCE
#include "substrate_audio_ring.h"
#include "substrate_jni_compat.h"

#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Minimal AAudio ABI definitions for dynamic libaaudio.so loading (API 26+) */
typedef struct AAudioStreamStruct AAudioStream;
typedef struct AAudioStreamBuilderStruct AAudioStreamBuilder;
typedef int32_t aaudio_result_t;
typedef int32_t aaudio_direction_t;
typedef int32_t aaudio_format_t;
typedef int32_t aaudio_sharing_mode_t;
typedef int32_t aaudio_performance_mode_t;
typedef int32_t aaudio_data_callback_result_t;

enum {
    SUBSTRATE_AAUDIO_OK = 0,
    SUBSTRATE_AAUDIO_ERROR_DISCONNECTED = -899,
    SUBSTRATE_AAUDIO_DIRECTION_OUTPUT = 0,
    SUBSTRATE_AAUDIO_FORMAT_PCM_I16 = 1,
    SUBSTRATE_AAUDIO_SHARING_MODE_SHARED = 1,
    SUBSTRATE_AAUDIO_PERFORMANCE_MODE_LOW_LATENCY = 12,
    SUBSTRATE_AAUDIO_CALLBACK_RESULT_CONTINUE = 0,
    SUBSTRATE_AAUDIO_CALLBACK_RESULT_STOP = 1
};

typedef aaudio_data_callback_result_t (*AAudioStream_dataCallback)(
    AAudioStream *stream, void *userData, void *audioData, int32_t numFrames);
typedef void (*AAudioStream_errorCallback)(
    AAudioStream *stream, void *userData, aaudio_result_t error);

typedef aaudio_result_t (*fn_AAudio_createStreamBuilder)(AAudioStreamBuilder **);
typedef void (*fn_AAudioStreamBuilder_setDirection)(AAudioStreamBuilder *, aaudio_direction_t);
typedef void (*fn_AAudioStreamBuilder_setSharingMode)(AAudioStreamBuilder *, aaudio_sharing_mode_t);
typedef void (*fn_AAudioStreamBuilder_setPerformanceMode)(AAudioStreamBuilder *, aaudio_performance_mode_t);
typedef void (*fn_AAudioStreamBuilder_setSampleRate)(AAudioStreamBuilder *, int32_t);
typedef void (*fn_AAudioStreamBuilder_setChannelCount)(AAudioStreamBuilder *, int32_t);
typedef void (*fn_AAudioStreamBuilder_setFormat)(AAudioStreamBuilder *, aaudio_format_t);
typedef void (*fn_AAudioStreamBuilder_setFramesPerDataCallback)(AAudioStreamBuilder *, int32_t);
typedef void (*fn_AAudioStreamBuilder_setDataCallback)(AAudioStreamBuilder *, AAudioStream_dataCallback, void *);
typedef void (*fn_AAudioStreamBuilder_setErrorCallback)(AAudioStreamBuilder *, AAudioStream_errorCallback, void *);
typedef aaudio_result_t (*fn_AAudioStreamBuilder_openStream)(AAudioStreamBuilder *, AAudioStream **);
typedef aaudio_result_t (*fn_AAudioStreamBuilder_delete)(AAudioStreamBuilder *);
typedef aaudio_result_t (*fn_AAudioStream_requestStart)(AAudioStream *);
typedef aaudio_result_t (*fn_AAudioStream_requestStop)(AAudioStream *);
typedef aaudio_result_t (*fn_AAudioStream_close)(AAudioStream *);
typedef int32_t (*fn_AAudioStream_getFramesPerBurst)(AAudioStream *);
typedef int32_t (*fn_AAudioStream_setBufferSizeInFrames)(AAudioStream *, int32_t);

typedef struct {
    void *libaaudio;
    fn_AAudio_createStreamBuilder                  createStreamBuilder;
    fn_AAudioStreamBuilder_setDirection            setDirection;
    fn_AAudioStreamBuilder_setSharingMode          setSharingMode;
    fn_AAudioStreamBuilder_setPerformanceMode      setPerformanceMode;
    fn_AAudioStreamBuilder_setSampleRate           setSampleRate;
    fn_AAudioStreamBuilder_setChannelCount         setChannelCount;
    fn_AAudioStreamBuilder_setFormat               setFormat;
    fn_AAudioStreamBuilder_setFramesPerDataCallback setFramesPerDataCallback;
    fn_AAudioStreamBuilder_setDataCallback         setDataCallback;
    fn_AAudioStreamBuilder_setErrorCallback        setErrorCallback;
    fn_AAudioStreamBuilder_openStream              openStream;
    fn_AAudioStreamBuilder_delete                  deleteBuilder;
    fn_AAudioStream_requestStart                   requestStart;
    fn_AAudioStream_requestStop                    requestStop;
    fn_AAudioStream_close                          closeStream;
    fn_AAudioStream_getFramesPerBurst              getFramesPerBurst;
    fn_AAudioStream_setBufferSizeInFrames          setBufferSizeInFrames;
} aaudio_api_t;

typedef struct {
    aaudio_api_t           api;
    AAudioStream          *stream;
    substrate_audio_ring_t *ring;
    int                    shm_fd;
    int                    event_fd;
    int                    wake_fd;
    int                    sample_rate_hz;
    int                    quantum_frames;

    pthread_t              thread;
    pthread_mutex_t        mu;
    pthread_cond_t         cv;
    int                    running;
    int                    ready;
    _Atomic int            callback_tid;
    _Atomic int            reconnect_needed;
} aaudio_bridge_ctx_t;

/* Pure SPSC ringbuffer consumer helper (also unit-tested directly) */
uint32_t substrate_audio_read_ring(
    substrate_audio_ring_t *ring,
    int16_t *out_pcm,
    uint32_t num_frames)
{
    if (!ring || !out_pcm || num_frames == 0U) return 0U;

    uint64_t w = atomic_load_explicit(&ring->write_frames, memory_order_acquire);
    uint64_t r = atomic_load_explicit(&ring->read_frames, memory_order_relaxed);
    uint64_t avail = (w >= r) ? (w - r) : 0ULL;
    if (avail > SUBSTRATE_AUDIO_RING_FRAMES) {
        /* Producer wrapped ahead of lagging consumer; resync cleanly */
        r = w - SUBSTRATE_AUDIO_RING_FRAMES;
        avail = SUBSTRATE_AUDIO_RING_FRAMES;
    }

    uint32_t take = (avail >= (uint64_t)num_frames) ? num_frames : (uint32_t)avail;
    if (take > 0U) {
        uint32_t start_idx = (uint32_t)(r % SUBSTRATE_AUDIO_RING_FRAMES);
        uint32_t first = SUBSTRATE_AUDIO_RING_FRAMES - start_idx;
        if (first > take) first = take;
        memcpy(out_pcm, &ring->samples[(size_t)start_idx * 2U],
               (size_t)first * SUBSTRATE_AUDIO_FRAME_BYTES);
        if (take > first) {
            uint32_t rem = take - first;
            memcpy(out_pcm + (size_t)first * 2U, &ring->samples[0],
                   (size_t)rem * SUBSTRATE_AUDIO_FRAME_BYTES);
        }
        atomic_store_explicit(&ring->read_frames, r + (uint64_t)take, memory_order_release);
    }

    if (take < num_frames) {
        memset(out_pcm + (size_t)take * 2U, 0,
               (size_t)(num_frames - take) * SUBSTRATE_AUDIO_FRAME_BYTES);
        if (w > 0ULL) {
            atomic_fetch_add_explicit(&ring->consumer_xruns, 1ULL, memory_order_relaxed);
        }
    }
    return take;
}

static aaudio_data_callback_result_t on_aaudio_data(
    AAudioStream *stream, void *userData, void *audioData, int32_t numFrames)
{
    (void)stream;
    aaudio_bridge_ctx_t *ctx = (aaudio_bridge_ctx_t *)userData;
    if (!ctx || !audioData || numFrames <= 0) {
        return SUBSTRATE_AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    int tid = (int)syscall(SYS_gettid);
    if (atomic_load_explicit(&ctx->callback_tid, memory_order_relaxed) != tid) {
        atomic_store_explicit(&ctx->callback_tid, tid, memory_order_release);
    }

    if (ctx->ring) {
        substrate_audio_read_ring(ctx->ring, (int16_t *)audioData, (uint32_t)numFrames);
    } else {
        memset(audioData, 0, (size_t)numFrames * SUBSTRATE_AUDIO_FRAME_BYTES);
    }
    return SUBSTRATE_AAUDIO_CALLBACK_RESULT_CONTINUE;
}

static void on_aaudio_error(
    AAudioStream *stream, void *userData, aaudio_result_t error)
{
    (void)stream;
    aaudio_bridge_ctx_t *ctx = (aaudio_bridge_ctx_t *)userData;
    if (!ctx) return;
    if (error == SUBSTRATE_AAUDIO_ERROR_DISCONNECTED || error != SUBSTRATE_AAUDIO_OK) {
        atomic_store_explicit(&ctx->reconnect_needed, 1, memory_order_release);
        if (ctx->wake_fd >= 0) {
            uint64_t one = 1ULL;
            ssize_t wr = write(ctx->wake_fd, &one, sizeof(one));
            (void)wr;
        }
    }
}

static void load_libaaudio(aaudio_api_t *api) {
    memset(api, 0, sizeof(*api));
    api->libaaudio = dlopen("libaaudio.so", RTLD_NOW | RTLD_LOCAL);
    if (!api->libaaudio) return;
    api->createStreamBuilder = (fn_AAudio_createStreamBuilder)dlsym(api->libaaudio, "AAudio_createStreamBuilder");
    api->setDirection = (fn_AAudioStreamBuilder_setDirection)dlsym(api->libaaudio, "AAudioStreamBuilder_setDirection");
    api->setSharingMode = (fn_AAudioStreamBuilder_setSharingMode)dlsym(api->libaaudio, "AAudioStreamBuilder_setSharingMode");
    api->setPerformanceMode = (fn_AAudioStreamBuilder_setPerformanceMode)dlsym(api->libaaudio, "AAudioStreamBuilder_setPerformanceMode");
    api->setSampleRate = (fn_AAudioStreamBuilder_setSampleRate)dlsym(api->libaaudio, "AAudioStreamBuilder_setSampleRate");
    api->setChannelCount = (fn_AAudioStreamBuilder_setChannelCount)dlsym(api->libaaudio, "AAudioStreamBuilder_setChannelCount");
    api->setFormat = (fn_AAudioStreamBuilder_setFormat)dlsym(api->libaaudio, "AAudioStreamBuilder_setFormat");
    api->setFramesPerDataCallback = (fn_AAudioStreamBuilder_setFramesPerDataCallback)dlsym(api->libaaudio, "AAudioStreamBuilder_setFramesPerDataCallback");
    api->setDataCallback = (fn_AAudioStreamBuilder_setDataCallback)dlsym(api->libaaudio, "AAudioStreamBuilder_setDataCallback");
    api->setErrorCallback = (fn_AAudioStreamBuilder_setErrorCallback)dlsym(api->libaaudio, "AAudioStreamBuilder_setErrorCallback");
    api->openStream = (fn_AAudioStreamBuilder_openStream)dlsym(api->libaaudio, "AAudioStreamBuilder_openStream");
    api->deleteBuilder = (fn_AAudioStreamBuilder_delete)dlsym(api->libaaudio, "AAudioStreamBuilder_delete");
    api->requestStart = (fn_AAudioStream_requestStart)dlsym(api->libaaudio, "AAudioStream_requestStart");
    api->requestStop = (fn_AAudioStream_requestStop)dlsym(api->libaaudio, "AAudioStream_requestStop");
    api->closeStream = (fn_AAudioStream_close)dlsym(api->libaaudio, "AAudioStream_close");
    api->getFramesPerBurst = (fn_AAudioStream_getFramesPerBurst)dlsym(api->libaaudio, "AAudioStream_getFramesPerBurst");
    api->setBufferSizeInFrames = (fn_AAudioStream_setBufferSizeInFrames)dlsym(api->libaaudio, "AAudioStream_setBufferSizeInFrames");
}

static int open_and_start_aaudio(aaudio_bridge_ctx_t *ctx) {
    aaudio_api_t *a = &ctx->api;
    if (!a->createStreamBuilder || !a->openStream || !a->deleteBuilder ||
        !a->requestStart || !a->closeStream) {
        return -ENOSYS;
    }

    AAudioStreamBuilder *builder = NULL;
    if (a->createStreamBuilder(&builder) != SUBSTRATE_AAUDIO_OK || !builder) {
        return -EIO;
    }

    if (a->setDirection) a->setDirection(builder, SUBSTRATE_AAUDIO_DIRECTION_OUTPUT);
    if (a->setSharingMode) a->setSharingMode(builder, SUBSTRATE_AAUDIO_SHARING_MODE_SHARED);
    if (a->setPerformanceMode) a->setPerformanceMode(builder, SUBSTRATE_AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
    if (a->setSampleRate) a->setSampleRate(builder, ctx->sample_rate_hz);
    if (a->setChannelCount) a->setChannelCount(builder, 2);
    if (a->setFormat) a->setFormat(builder, SUBSTRATE_AAUDIO_FORMAT_PCM_I16);
    if (a->setFramesPerDataCallback && ctx->quantum_frames > 0) {
        a->setFramesPerDataCallback(builder, ctx->quantum_frames);
    }
    if (a->setDataCallback) a->setDataCallback(builder, on_aaudio_data, ctx);
    if (a->setErrorCallback) a->setErrorCallback(builder, on_aaudio_error, ctx);

    AAudioStream *stream = NULL;
    aaudio_result_t rc = a->openStream(builder, &stream);
    a->deleteBuilder(builder);
    if (rc != SUBSTRATE_AAUDIO_OK || !stream) {
        return -EIO;
    }

    if (a->getFramesPerBurst && a->setBufferSizeInFrames) {
        int32_t burst = a->getFramesPerBurst(stream);
        if (burst > 0) {
            int32_t target = (ctx->quantum_frames > burst * 2) ? ctx->quantum_frames : (burst * 2);
            a->setBufferSizeInFrames(stream, target);
        }
    }

    if (a->requestStart(stream) != SUBSTRATE_AAUDIO_OK) {
        a->closeStream(stream);
        return -EIO;
    }

    ctx->stream = stream;
    return 0;
}

static void close_aaudio_stream(aaudio_bridge_ctx_t *ctx) {
    if (ctx->stream) {
        if (ctx->api.requestStop) ctx->api.requestStop(ctx->stream);
        if (ctx->api.closeStream) ctx->api.closeStream(ctx->stream);
        ctx->stream = NULL;
    }
}

static void *audio_supervisor_thread(void *arg) {
    aaudio_bridge_ctx_t *ctx = (aaudio_bridge_ctx_t *)arg;
    pid_t tid = (pid_t)syscall(SYS_gettid);
    atomic_store_explicit(&ctx->callback_tid, (int)tid, memory_order_release);

    (void)open_and_start_aaudio(ctx);

    pthread_mutex_lock(&ctx->mu);
    ctx->ready = 1;
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);

    for (;;) {
        pthread_mutex_lock(&ctx->mu);
        int running = ctx->running;
        pthread_mutex_unlock(&ctx->mu);
        if (!running) break;

        if (atomic_exchange_explicit(&ctx->reconnect_needed, 0, memory_order_acq_rel)) {
            close_aaudio_stream(ctx);
            usleep(20000);
            (void)open_and_start_aaudio(ctx);
        }

        struct pollfd pfds[2];
        nfds_t nfds = 0;
        if (ctx->wake_fd >= 0) {
            pfds[nfds].fd = ctx->wake_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (ctx->event_fd >= 0) {
            pfds[nfds].fd = ctx->event_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nfds == 0) {
            usleep(20000);
            continue;
        }

        int prc = poll(pfds, nfds, 100);
        if (prc > 0) {
            for (nfds_t i = 0; i < nfds; i++) {
                if (pfds[i].revents & POLLIN) {
                    uint64_t val = 0;
                    ssize_t rr = read(pfds[i].fd, &val, sizeof(val));
                    (void)rr;
                }
            }
        }
    }

    close_aaudio_stream(ctx);
    return NULL;
}

/* ==================== JNI Exports (dev.substrate.debian.SubstrateApp) ==================== */

JNIEXPORT jlong JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeAudioStartBridge(
    JNIEnv *env, jclass cls,
    jint shmFd, jint eventFd, jint sampleRateHz, jint initialQuantumFrames)
{
    (void)env;
    (void)cls;
    if (shmFd < 0) return 0;

    void *mapped = mmap(NULL, SUBSTRATE_AUDIO_SHM_BYTES, PROT_READ | PROT_WRITE,
                        MAP_SHARED, (int)shmFd, 0);
    if (mapped == MAP_FAILED) {
        close((int)shmFd);
        if (eventFd >= 0) close((int)eventFd);
        return 0;
    }

    aaudio_bridge_ctx_t *ctx = calloc(1U, sizeof(aaudio_bridge_ctx_t));
    if (!ctx) {
        munmap(mapped, SUBSTRATE_AUDIO_SHM_BYTES);
        close((int)shmFd);
        if (eventFd >= 0) close((int)eventFd);
        return 0;
    }

    pthread_mutex_init(&ctx->mu, NULL);
    pthread_cond_init(&ctx->cv, NULL);
    ctx->ring = (substrate_audio_ring_t *)mapped;
    ctx->shm_fd = (int)shmFd;
    ctx->event_fd = (int)eventFd;
    ctx->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ctx->sample_rate_hz = (sampleRateHz > 0) ? (int)sampleRateHz : 48000;
    ctx->quantum_frames = (initialQuantumFrames > 0) ? (int)initialQuantumFrames : 256;
    ctx->running = 1;

    if (ctx->ring->magic != SUBSTRATE_AUDIO_MAGIC) {
        ctx->ring->magic = SUBSTRATE_AUDIO_MAGIC;
        ctx->ring->version = 1U;
        ctx->ring->sample_rate_hz = (uint32_t)ctx->sample_rate_hz;
        ctx->ring->channels = 2U;
        atomic_store_explicit(&ctx->ring->quantum_frames, (uint32_t)ctx->quantum_frames, memory_order_release);
    }
    atomic_store_explicit(&ctx->ring->consumer_active, 1U, memory_order_release);

    load_libaaudio(&ctx->api);

    if (pthread_create(&ctx->thread, NULL, audio_supervisor_thread, ctx) == 0) {
        pthread_mutex_lock(&ctx->mu);
        while (!ctx->ready) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        pthread_mutex_unlock(&ctx->mu);
    } else {
        ctx->running = 0;
    }

    return (jlong)(uintptr_t)ctx;
}

JNIEXPORT jint JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeAudioGetCallbackTid(
    JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    aaudio_bridge_ctx_t *ctx = (aaudio_bridge_ctx_t *)(uintptr_t)handle;
    if (!ctx) return -1;
    return (jint)atomic_load_explicit(&ctx->callback_tid, memory_order_acquire);
}

JNIEXPORT void JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeAudioStopBridge(
    JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    aaudio_bridge_ctx_t *ctx = (aaudio_bridge_ctx_t *)(uintptr_t)handle;
    if (!ctx) return;

    pthread_mutex_lock(&ctx->mu);
    int was_running = ctx->running;
    ctx->running = 0;
    pthread_mutex_unlock(&ctx->mu);

    if (ctx->wake_fd >= 0) {
        uint64_t one = 1ULL;
        ssize_t wr = write(ctx->wake_fd, &one, sizeof(one));
        (void)wr;
    }
    if (was_running) {
        pthread_join(ctx->thread, NULL);
    }

    if (ctx->ring) {
        atomic_store_explicit(&ctx->ring->consumer_active, 0U, memory_order_release);
        munmap(ctx->ring, SUBSTRATE_AUDIO_SHM_BYTES);
    }
    if (ctx->shm_fd >= 0) close(ctx->shm_fd);
    if (ctx->event_fd >= 0) close(ctx->event_fd);
    if (ctx->wake_fd >= 0) close(ctx->wake_fd);
    if (ctx->api.libaaudio) dlclose(ctx->api.libaaudio);

    pthread_cond_destroy(&ctx->cv);
    pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}
