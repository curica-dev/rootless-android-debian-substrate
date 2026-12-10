#define _POSIX_C_SOURCE 200809L
#ifndef BLAKE3_NO_SSE2
#define BLAKE3_NO_SSE2 1
#endif
#ifndef BLAKE3_NO_SSE41
#define BLAKE3_NO_SSE41 1
#endif
#ifndef BLAKE3_NO_AVX2
#define BLAKE3_NO_AVX2 1
#endif
#ifndef BLAKE3_NO_AVX512
#define BLAKE3_NO_AVX512 1
#endif
#ifndef BLAKE3_USE_NEON
#define BLAKE3_USE_NEON 0
#endif

#include "substrate_crypto.h"
#include "blake3/blake3.h"
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-variable"
#endif
#include "blake3/blake3.c"
#include "blake3/blake3_dispatch.c"
#include "blake3/blake3_portable.c"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

void substrate_blake3_256(const void *in, size_t in_len, uint8_t out32[32]) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (in && in_len > 0) {
        blake3_hasher_update(&hasher, in, in_len);
    }
    blake3_hasher_finalize(&hasher, out32, 32);
}

int substrate_blake3_file(const char *path, uint64_t max_bytes, uint8_t out32[32]) {
    if (!path || !out32) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);

    uint8_t buf[65536];
    uint64_t rem = max_bytes;
    while (rem > 0) {
        size_t want = (rem > sizeof(buf)) ? sizeof(buf) : (size_t)rem;
        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            if (max_bytes != UINT64_MAX) {
                close(fd);
                return -EIO;
            }
            break;
        }
        blake3_hasher_update(&hasher, buf, (size_t)n);
        if (max_bytes != UINT64_MAX) {
            rem -= (uint64_t)n;
        }
    }

    close(fd);
    blake3_hasher_finalize(&hasher, out32, 32);
    return 0;
}
