#define _GNU_SOURCE
#include "substrate_crypto.h"
#include "slhdsa-c/slh_dsa.h"
#include "slhdsa-c/sha2_api.h"
#include "slhdsa-c/sha3_api.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

int substrate_randombytes(uint8_t *out, size_t outlen) {
    if (!out && outlen > 0) return -1;
    size_t off = 0;
#ifdef SYS_getrandom
    while (off < outlen) {
        long r = syscall(SYS_getrandom, out + off, outlen - off, 0);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && errno == ENOSYS) break;
        return -1;
    }
#endif
    if (off < outlen) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        while (off < outlen) {
            ssize_t r = read(fd, out + off, outlen - off);
            if (r > 0) {
                off += (size_t)r;
                continue;
            }
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        close(fd);
    }
    return 0;
}

static int slh_rbg(uint8_t *x, size_t xlen) {
    return (substrate_randombytes(x, xlen) == 0) ? 0 : -1;
}

int slh_dsa_shake_256s_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk)
{
    if (!sig || !pk || siglen != SLHDSA_SHAKE256S_SIG_BYTES) {
        return -1;
    }
    if ((!m && mlen > 0) || (!ctx && ctxlen > 0) || ctxlen > 255U) {
        return -1;
    }
    /* slh_verify returns 1 on valid signature, 0 on failure */
    int ok = slh_verify(m, mlen, sig, siglen, ctx, ctxlen, pk, &slh_dsa_shake_256s);
    return (ok == 1) ? 0 : -1;
}

int slh_dsa_shake_256s_keygen(
    uint8_t pk[SLHDSA_SHAKE256S_PK_BYTES],
    uint8_t sk[SLHDSA_SHAKE256S_SK_BYTES])
{
    if (!pk || !sk) return -1;
    return slh_keygen(sk, pk, slh_rbg, &slh_dsa_shake_256s);
}

int slh_dsa_shake_256s_sign_ctx(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk)
{
    if (!sig || !sk) return -1;
    if ((!m && mlen > 0) || (!ctx && ctxlen > 0) || ctxlen > 255U) {
        return -1;
    }
    uint8_t addrnd[32];
    if (substrate_randombytes(addrnd, sizeof(addrnd)) != 0) {
        return -1;
    }
    size_t outlen = slh_sign(sig, m, mlen, ctx, ctxlen, sk, addrnd, &slh_dsa_shake_256s);
    volatile uint8_t *p = addrnd;
    for (size_t i = 0; i < sizeof(addrnd); i++) p[i] = 0;
    if (outlen != SLHDSA_SHAKE256S_SIG_BYTES) {
        return -1;
    }
    if (siglen) *siglen = outlen;
    return 0;
}

void substrate_sha256(const void *in, size_t in_len, uint8_t out32[32]) {
    sha2_256(out32, in ? in : "", in_len);
}

void substrate_sha512(const void *in, size_t in_len, uint8_t out64[64]) {
    sha2_512(out64, in ? in : "", in_len);
}

void substrate_sha3_512(const void *in, size_t in_len, uint8_t out64[64]) {
    sha3(out64, 64, in ? in : "", in_len);
}

int substrate_sha3_512_file(const char *path, uint8_t out64[64]) {
    if (!path || !out64) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    sha3_var_t ctx;
    sha3_init(&ctx, 64);

    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) break;
        sha3_update(&ctx, buf, (size_t)n);
    }

    close(fd);
    sha3_final(&ctx, out64);
    return 0;
}
