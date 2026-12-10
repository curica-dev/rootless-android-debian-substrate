#ifndef SUBSTRATE_AUDIO_RING_H
#define SUBSTRATE_AUDIO_RING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUBSTRATE_AUDIO_SHM_BYTES    65536U
#define SUBSTRATE_AUDIO_HDR_BYTES    128U
#define SUBSTRATE_AUDIO_DATA_BYTES   (SUBSTRATE_AUDIO_SHM_BYTES - SUBSTRATE_AUDIO_HDR_BYTES)
#define SUBSTRATE_AUDIO_FRAME_BYTES  4U
#define SUBSTRATE_AUDIO_RING_FRAMES  (SUBSTRATE_AUDIO_DATA_BYTES / SUBSTRATE_AUDIO_FRAME_BYTES) /* 16352 */
#define SUBSTRATE_AUDIO_MAGIC        0x53415544U /* "SAUD" */

typedef struct {
    /* Cache line 0 [0..63]: producer-written metadata & write cursor */
    uint32_t magic;                  /* SUBSTRATE_AUDIO_MAGIC */
    uint32_t version;                /* 1 */
    uint32_t sample_rate_hz;         /* 48000 */
    uint32_t channels;               /* 2 */
    _Atomic uint32_t quantum_frames; /* 256 or 1024 */
    uint32_t reserved0;
    _Atomic uint64_t write_frames;   /* monotonic written frames */
    _Atomic uint64_t producer_xruns;
    uint8_t  pad0[24];

    /* Cache line 1 [64..127]: consumer-written read cursor & state */
    _Atomic uint64_t read_frames;    /* monotonic consumed frames */
    _Atomic uint64_t consumer_xruns;
    _Atomic uint32_t consumer_active;
    uint32_t reserved1;
    uint8_t  pad1[40];

    /* Audio payload [128..65535]: interleaved stereo S16_LE */
    int16_t  samples[SUBSTRATE_AUDIO_RING_FRAMES * 2U];
} substrate_audio_ring_t;

_Static_assert(sizeof(substrate_audio_ring_t) == SUBSTRATE_AUDIO_SHM_BYTES,
               "substrate_audio_ring_t must be exactly 65536 bytes");
_Static_assert(offsetof(substrate_audio_ring_t, read_frames) == 64U,
               "read_frames must sit on cache line 1 (offset 64)");
_Static_assert(offsetof(substrate_audio_ring_t, samples) == 128U,
               "samples must start at offset 128");

#ifdef __cplusplus
}
#endif

#endif /* SUBSTRATE_AUDIO_RING_H */
