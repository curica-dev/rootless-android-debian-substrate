#ifndef SUBSTRATE_CRYPTO_H
#define SUBSTRATE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MLDSA87_PK_BYTES            2592U
#define MLDSA87_SK_BYTES            4896U
#define MLDSA87_SIG_BYTES           4627U

#define SLHDSA_SHAKE256S_PK_BYTES   64U
#define SLHDSA_SHAKE256S_SK_BYTES   128U
#define SLHDSA_SHAKE256S_SIG_BYTES  29792U

#define SUBPQC_BOOT_CTX             "SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"

/* OS CSPRNG (getrandom / /dev/urandom) */
int substrate_randombytes(uint8_t *out, size_t outlen);

/* NIST FIPS 204 ML-DSA-87 (pq-code-package/mldsa-native) */
int mldsa87_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk);

int mldsa87_keygen(
    uint8_t pk[MLDSA87_PK_BYTES],
    uint8_t sk[MLDSA87_SK_BYTES]);

int mldsa87_sign_ctx(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk);

/* NIST FIPS 205 SLH-DSA-SHAKE-256s (pq-code-package/slhdsa-c) */
int slh_dsa_shake_256s_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk);

int slh_dsa_shake_256s_keygen(
    uint8_t pk[SLHDSA_SHAKE256S_PK_BYTES],
    uint8_t sk[SLHDSA_SHAKE256S_SK_BYTES]);

int slh_dsa_shake_256s_sign_ctx(
    uint8_t *sig, size_t *siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk);

/* BLAKE3-256 (BLAKE3-team/BLAKE3 portable C) */
void substrate_blake3_256(const void *in, size_t in_len, uint8_t out32[32]);
int  substrate_blake3_file(const char *path, uint64_t max_bytes, uint8_t out32[32]);

/* FIPS 180-4 & FIPS 202 hashes */
void substrate_sha256(const void *in, size_t in_len, uint8_t out32[32]);
void substrate_sha512(const void *in, size_t in_len, uint8_t out64[64]);
void substrate_sha3_512(const void *in, size_t in_len, uint8_t out64[64]);
int  substrate_sha3_512_file(const char *path, uint8_t out64[64]);

/* RFC 2104/4231 HMAC-SHA512 & RFC 5869 HKDF-SHA512 */
void hmac_sha512(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t out64[64]);

void hkdf_sha512(
    const uint8_t *salt, size_t salt_len,
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t *okm, size_t okm_len);

/* RFC 9106 Argon2id */
int argon2id_hash_raw(
    uint32_t t_cost, uint32_t m_kib, uint32_t parallelism,
    const void *pwd, size_t pwdlen,
    const void *salt, size_t saltlen,
    void *hash, size_t hashlen);

#ifdef __cplusplus
}
#endif

#endif /* SUBSTRATE_CRYPTO_H */
