#define _GNU_SOURCE
#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#endif

#include "substrate_crypto.h"
#include "mldsa-native/mldsa_native.h"
#include "mldsa-native/mldsa_native.c"

int randombytes(uint8_t *out, size_t outlen) {
    return substrate_randombytes(out, outlen);
}

int mldsa87_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk)
{
    if (!sig || !pk || siglen != MLDSA87_SIG_BYTES) {
        return -1;
    }
    if ((!m && mlen > 0) || (!ctx && ctxlen > 0) || ctxlen > 255U) {
        return -1;
    }
    return PQCP_MLDSA_NATIVE_MLDSA87_verify(sig, m, mlen, ctx, ctxlen, pk);
}

int mldsa87_keygen(
    uint8_t pk[MLDSA87_PK_BYTES],
    uint8_t sk[MLDSA87_SK_BYTES])
{
    if (!pk || !sk) {
        return -1;
    }
    return PQCP_MLDSA_NATIVE_MLDSA87_keypair(pk, sk);
}

int mldsa87_sign_ctx(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk)
{
    if (!sig || !sk) {
        return -1;
    }
    if ((!m && mlen > 0) || (!ctx && ctxlen > 0) || ctxlen > 255U) {
        return -1;
    }
    int rc = PQCP_MLDSA_NATIVE_MLDSA87_signature(sig, m, mlen, ctx, ctxlen, sk);
    if (rc == 0 && siglen) {
        *siglen = MLDSA87_SIG_BYTES;
    }
    return rc;
}
