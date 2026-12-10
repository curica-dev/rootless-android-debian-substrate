#include "substrate_crypto.h"
#include "slhdsa-c/sha2_api.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
    p[4] = (uint8_t)((v >> 32) & 0xFFU);
    p[5] = (uint8_t)((v >> 40) & 0xFFU);
    p[6] = (uint8_t)((v >> 48) & 0xFFU);
    p[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

/* ==================== RFC 2104/4231 HMAC-SHA512 & RFC 5869 HKDF-SHA512 ==================== */

void hmac_sha512(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t out64[64])
{
    uint8_t k0[128];
    uint8_t ipad[128];
    uint8_t opad[128];
    uint8_t inner[64];

    memset(k0, 0, sizeof(k0));
    if (key && key_len > 0) {
        if (key_len > 128U) {
            sha2_512(k0, key, key_len);
        } else {
            memcpy(k0, key, key_len);
        }
    }

    for (size_t i = 0; i < 128U; i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36U);
        opad[i] = (uint8_t)(k0[i] ^ 0x5cU);
    }

    sha2_512_t ctx;
    sha2_512_init(&ctx);
    sha2_512_update(&ctx, ipad, 128U);
    if (data && data_len > 0) {
        sha2_512_update(&ctx, data, data_len);
    }
    sha2_512_final(&ctx, inner);

    sha2_512_init(&ctx);
    sha2_512_update(&ctx, opad, 128U);
    sha2_512_update(&ctx, inner, 64U);
    sha2_512_final(&ctx, out64);

    secure_zero(k0, sizeof(k0));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner, sizeof(inner));
}

void hkdf_sha512(
    const uint8_t *salt, size_t salt_len,
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t *okm, size_t okm_len)
{
    if (!okm || okm_len == 0) return;

    uint8_t zero_salt[64];
    const uint8_t *actual_salt = salt;
    size_t actual_salt_len = salt_len;
    if (!salt || salt_len == 0) {
        memset(zero_salt, 0, sizeof(zero_salt));
        actual_salt = zero_salt;
        actual_salt_len = sizeof(zero_salt);
    }

    uint8_t prk[64];
    hmac_sha512(actual_salt, actual_salt_len, ikm, ikm_len, prk);

    uint8_t t[64];
    size_t t_len = 0;
    size_t off = 0;
    uint8_t counter = 1;

    while (off < okm_len) {
        uint8_t k_ipad[128], k_opad[128], inner[64];
        for (size_t i = 0; i < 64U; i++) {
            k_ipad[i] = (uint8_t)(prk[i] ^ 0x36U);
            k_opad[i] = (uint8_t)(prk[i] ^ 0x5cU);
        }
        memset(k_ipad + 64U, 0x36U, 64U);
        memset(k_opad + 64U, 0x5cU, 64U);

        sha2_512_t ctx;
        sha2_512_init(&ctx);
        sha2_512_update(&ctx, k_ipad, 128U);
        if (t_len > 0) sha2_512_update(&ctx, t, t_len);
        if (info && info_len > 0) sha2_512_update(&ctx, info, info_len);
        sha2_512_update(&ctx, &counter, 1U);
        sha2_512_final(&ctx, inner);

        sha2_512_init(&ctx);
        sha2_512_update(&ctx, k_opad, 128U);
        sha2_512_update(&ctx, inner, 64U);
        sha2_512_final(&ctx, t);

        size_t take = okm_len - off;
        if (take > 64U) take = 64U;
        memcpy(okm + off, t, take);
        off += take;
        t_len = 64U;
        counter++;

        secure_zero(k_ipad, sizeof(k_ipad));
        secure_zero(k_opad, sizeof(k_opad));
        secure_zero(inner, sizeof(inner));
    }

    secure_zero(prk, sizeof(prk));
    secure_zero(t, sizeof(t));
}

/* ==================== RFC 7693 BLAKE2b (for RFC 9106 Argon2id) ==================== */

static const uint64_t blake2b_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t blake2b_sigma[12][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 }
};

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t  buf[128];
    size_t   buflen;
    size_t   outlen;
} blake2b_state_t;

static void blake2b_compress(blake2b_state_t *S, const uint8_t block[128]) {
    uint64_t m[16];
    uint64_t v[16];

    for (size_t i = 0; i < 16U; i++) {
        m[i] = load64_le(block + i * 8U);
    }
    for (size_t i = 0; i < 8U; i++) {
        v[i] = S->h[i];
        v[i + 8U] = blake2b_iv[i];
    }
    v[12] ^= S->t[0];
    v[13] ^= S->t[1];
    v[14] ^= S->f[0];
    v[15] ^= S->f[1];

#define B2B_G(r, i, a, b, c, d) do { \
    (a) = (a) + (b) + m[blake2b_sigma[(r)][2 * (i) + 0]]; \
    (d) = rotr64((d) ^ (a), 32U); \
    (c) = (c) + (d); \
    (b) = rotr64((b) ^ (c), 24U); \
    (a) = (a) + (b) + m[blake2b_sigma[(r)][2 * (i) + 1]]; \
    (d) = rotr64((d) ^ (a), 16U); \
    (c) = (c) + (d); \
    (b) = rotr64((b) ^ (c), 63U); \
} while (0)

    for (size_t r = 0; r < 12U; r++) {
        B2B_G(r, 0, v[0], v[4], v[8],  v[12]);
        B2B_G(r, 1, v[1], v[5], v[9],  v[13]);
        B2B_G(r, 2, v[2], v[6], v[10], v[14]);
        B2B_G(r, 3, v[3], v[7], v[11], v[15]);
        B2B_G(r, 4, v[0], v[5], v[10], v[15]);
        B2B_G(r, 5, v[1], v[6], v[11], v[12]);
        B2B_G(r, 6, v[2], v[7], v[8],  v[13]);
        B2B_G(r, 7, v[3], v[4], v[9],  v[14]);
    }
#undef B2B_G

    for (size_t i = 0; i < 8U; i++) {
        S->h[i] ^= v[i] ^ v[i + 8U];
    }
    secure_zero(m, sizeof(m));
    secure_zero(v, sizeof(v));
}

static void blake2b_init(blake2b_state_t *S, size_t outlen) {
    memset(S, 0, sizeof(*S));
    for (size_t i = 0; i < 8U; i++) {
        S->h[i] = blake2b_iv[i];
    }
    S->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
    S->outlen = outlen;
}

static void blake2b_update(blake2b_state_t *S, const void *in, size_t inlen) {
    const uint8_t *p = (const uint8_t *)in;
    if (inlen == 0) return;

    size_t left = S->buflen;
    size_t fill = 128U - left;
    if (inlen > fill) {
        S->buflen = 0;
        memcpy(S->buf + left, p, fill);
        S->t[0] += 128ULL;
        if (S->t[0] < 128ULL) S->t[1]++;
        blake2b_compress(S, S->buf);
        p += fill;
        inlen -= fill;
        while (inlen > 128U) {
            S->t[0] += 128ULL;
            if (S->t[0] < 128ULL) S->t[1]++;
            blake2b_compress(S, p);
            p += 128U;
            inlen -= 128U;
        }
    }
    memcpy(S->buf + S->buflen, p, inlen);
    S->buflen += inlen;
}

static void blake2b_final(blake2b_state_t *S, uint8_t *out, size_t outlen) {
    uint8_t outbuf[64];
    S->t[0] += (uint64_t)S->buflen;
    if (S->t[0] < (uint64_t)S->buflen) S->t[1]++;
    S->f[0] = ~0ULL;
    if (S->buflen < 128U) {
        memset(S->buf + S->buflen, 0, 128U - S->buflen);
    }
    blake2b_compress(S, S->buf);
    for (size_t i = 0; i < 8U; i++) {
        store64_le(outbuf + i * 8U, S->h[i]);
    }
    memcpy(out, outbuf, outlen);
    secure_zero(outbuf, sizeof(outbuf));
    secure_zero(S, sizeof(*S));
}

/* ==================== RFC 9106 Argon2id ==================== */

#define ARGON2_BLOCK_WORDS 128U
#define ARGON2_BLOCK_BYTES 1024U
#define ARGON2_SYNC_POINTS 4U
#define ARGON2_VERSION     0x13U
#define ARGON2_TYPE_ID     2U

typedef struct {
    uint64_t v[ARGON2_BLOCK_WORDS];
} argon2_block_t;

static inline uint64_t fblamka(uint64_t x, uint64_t y) {
    const uint64_t m = 0xFFFFFFFFULL;
    const uint64_t xy = (x & m) * (y & m);
    return x + y + 2ULL * xy;
}

#define ARGON2_GB(a, b, c, d) do { \
    (a) = fblamka((a), (b)); (d) = rotr64((d) ^ (a), 32U); \
    (c) = fblamka((c), (d)); (b) = rotr64((b) ^ (c), 24U); \
    (a) = fblamka((a), (b)); (d) = rotr64((d) ^ (a), 16U); \
    (c) = fblamka((c), (d)); (b) = rotr64((b) ^ (c), 63U); \
} while (0)

#define BLAKE2_ROUND_NOMSG(v0, v1, v2, v3, v4, v5, v6, v7, \
                           v8, v9, v10, v11, v12, v13, v14, v15) do { \
    ARGON2_GB(v0, v4, v8,  v12); \
    ARGON2_GB(v1, v5, v9,  v13); \
    ARGON2_GB(v2, v6, v10, v14); \
    ARGON2_GB(v3, v7, v11, v15); \
    ARGON2_GB(v0, v5, v10, v15); \
    ARGON2_GB(v1, v6, v11, v12); \
    ARGON2_GB(v2, v7, v8,  v13); \
    ARGON2_GB(v3, v4, v9,  v14); \
} while (0)

static void argon2_fill_block(
    const argon2_block_t *prev,
    const argon2_block_t *ref,
    argon2_block_t *next,
    int with_xor)
{
    argon2_block_t r, z;
    for (size_t i = 0; i < ARGON2_BLOCK_WORDS; i++) {
        r.v[i] = ref->v[i] ^ prev->v[i];
        z.v[i] = r.v[i];
    }

    for (size_t i = 0; i < 8U; i++) {
        BLAKE2_ROUND_NOMSG(
            z.v[16U * i + 0],  z.v[16U * i + 1],  z.v[16U * i + 2],  z.v[16U * i + 3],
            z.v[16U * i + 4],  z.v[16U * i + 5],  z.v[16U * i + 6],  z.v[16U * i + 7],
            z.v[16U * i + 8],  z.v[16U * i + 9],  z.v[16U * i + 10], z.v[16U * i + 11],
            z.v[16U * i + 12], z.v[16U * i + 13], z.v[16U * i + 14], z.v[16U * i + 15]);
    }
    for (size_t i = 0; i < 8U; i++) {
        BLAKE2_ROUND_NOMSG(
            z.v[2U * i + 0],   z.v[2U * i + 1],   z.v[2U * i + 16],  z.v[2U * i + 17],
            z.v[2U * i + 32],  z.v[2U * i + 33],  z.v[2U * i + 48],  z.v[2U * i + 49],
            z.v[2U * i + 64],  z.v[2U * i + 65],  z.v[2U * i + 80],  z.v[2U * i + 81],
            z.v[2U * i + 96],  z.v[2U * i + 97],  z.v[2U * i + 112], z.v[2U * i + 113]);
    }

    if (with_xor) {
        for (size_t i = 0; i < ARGON2_BLOCK_WORDS; i++) {
            next->v[i] ^= r.v[i] ^ z.v[i];
        }
    } else {
        for (size_t i = 0; i < ARGON2_BLOCK_WORDS; i++) {
            next->v[i] = r.v[i] ^ z.v[i];
        }
    }
    secure_zero(&r, sizeof(r));
    secure_zero(&z, sizeof(z));
}

static void argon2_blake2b_long(uint8_t *out, size_t outlen, const void *in, size_t inlen) {
    uint8_t outlen_le[4];
    store32_le(outlen_le, (uint32_t)outlen);

    blake2b_state_t S;
    if (outlen <= 64U) {
        blake2b_init(&S, outlen);
        blake2b_update(&S, outlen_le, 4U);
        blake2b_update(&S, in, inlen);
        blake2b_final(&S, out, outlen);
    } else {
        uint8_t out_buf[64];
        blake2b_init(&S, 64U);
        blake2b_update(&S, outlen_le, 4U);
        blake2b_update(&S, in, inlen);
        blake2b_final(&S, out_buf, 64U);

        memcpy(out, out_buf, 32U);
        uint8_t *p = out + 32U;
        size_t to_produce = outlen - 32U;
        while (to_produce > 64U) {
            uint8_t in_buf[64];
            memcpy(in_buf, out_buf, 64U);
            blake2b_init(&S, 64U);
            blake2b_update(&S, in_buf, 64U);
            blake2b_final(&S, out_buf, 64U);
            memcpy(p, out_buf, 32U);
            p += 32U;
            to_produce -= 32U;
            secure_zero(in_buf, sizeof(in_buf));
        }
        blake2b_init(&S, to_produce);
        blake2b_update(&S, out_buf, 64U);
        blake2b_final(&S, p, to_produce);
        secure_zero(out_buf, sizeof(out_buf));
    }
}

static uint32_t argon2_index_alpha(
    uint32_t pass, uint32_t slice, uint32_t index,
    uint32_t lane_length, uint32_t segment_length,
    uint32_t pseudo_rand, int same_lane)
{
    uint32_t reference_area_size;
    if (pass == 0U) {
        if (slice == 0U) {
            reference_area_size = index - 1U;
        } else if (same_lane) {
            reference_area_size = slice * segment_length + index - 1U;
        } else {
            reference_area_size = slice * segment_length + ((index == 0U) ? (uint32_t)-1 : 0U);
        }
    } else {
        if (same_lane) {
            reference_area_size = lane_length - segment_length + index - 1U;
        } else {
            reference_area_size = lane_length - segment_length + ((index == 0U) ? (uint32_t)-1 : 0U);
        }
    }

    uint64_t rel_pos = (uint64_t)pseudo_rand;
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = (uint64_t)reference_area_size - 1ULL - (((uint64_t)reference_area_size * rel_pos) >> 32);

    uint32_t start_pos = 0U;
    if (pass != 0U) {
        start_pos = (slice == ARGON2_SYNC_POINTS - 1U) ? 0U : (slice + 1U) * segment_length;
    }
    return (start_pos + (uint32_t)rel_pos) % lane_length;
}

static void argon2_next_addresses(
    argon2_block_t *address_block,
    argon2_block_t *input_block,
    const argon2_block_t *zero_block)
{
    input_block->v[6]++;
    argon2_fill_block(zero_block, input_block, address_block, 0);
    argon2_fill_block(zero_block, address_block, address_block, 0);
}

int argon2id_hash_raw(
    uint32_t t_cost, uint32_t m_kib, uint32_t parallelism,
    const void *pwd, size_t pwdlen,
    const void *salt, size_t saltlen,
    void *hash, size_t hashlen)
{
    if (!hash || hashlen < 4U || t_cost < 1U || parallelism < 1U) {
        return -EINVAL;
    }
    if ((!pwd && pwdlen > 0) || (!salt && saltlen > 0)) {
        return -EINVAL;
    }
    if (saltlen < 8U && saltlen != 0U) {
        /* RFC 9106 recommends >= 8 B salt, allow standard callers */
    }

    uint32_t memory_blocks = m_kib;
    if (memory_blocks < 2U * ARGON2_SYNC_POINTS * parallelism) {
        memory_blocks = 2U * ARGON2_SYNC_POINTS * parallelism;
    }
    uint32_t segment_length = memory_blocks / (parallelism * ARGON2_SYNC_POINTS);
    uint32_t lane_length = segment_length * ARGON2_SYNC_POINTS;
    uint32_t total_blocks = lane_length * parallelism;

    argon2_block_t *memory = calloc((size_t)total_blocks, sizeof(argon2_block_t));
    if (!memory) {
        return -ENOMEM;
    }

    /* H_0 */
    uint8_t h0[72];
    uint8_t le[4];
    blake2b_state_t S;
    blake2b_init(&S, 64U);
    store32_le(le, parallelism); blake2b_update(&S, le, 4U);
    store32_le(le, (uint32_t)hashlen); blake2b_update(&S, le, 4U);
    store32_le(le, m_kib); blake2b_update(&S, le, 4U);
    store32_le(le, t_cost); blake2b_update(&S, le, 4U);
    store32_le(le, ARGON2_VERSION); blake2b_update(&S, le, 4U);
    store32_le(le, ARGON2_TYPE_ID); blake2b_update(&S, le, 4U);
    store32_le(le, (uint32_t)pwdlen); blake2b_update(&S, le, 4U);
    if (pwdlen > 0) blake2b_update(&S, pwd, pwdlen);
    store32_le(le, (uint32_t)saltlen); blake2b_update(&S, le, 4U);
    if (saltlen > 0) blake2b_update(&S, salt, saltlen);
    store32_le(le, 0U); blake2b_update(&S, le, 4U); /* secretlen */
    store32_le(le, 0U); blake2b_update(&S, le, 4U); /* adlen */
    blake2b_final(&S, h0, 64U);

    /* B[i][0] and B[i][1] */
    uint8_t block_bytes[ARGON2_BLOCK_BYTES];
    for (uint32_t l = 0; l < parallelism; l++) {
        store32_le(h0 + 64U, 0U);
        store32_le(h0 + 68U, l);
        argon2_blake2b_long(block_bytes, ARGON2_BLOCK_BYTES, h0, 72U);
        for (size_t w = 0; w < ARGON2_BLOCK_WORDS; w++) {
            memory[(size_t)l * lane_length].v[w] = load64_le(block_bytes + w * 8U);
        }

        store32_le(h0 + 64U, 1U);
        argon2_blake2b_long(block_bytes, ARGON2_BLOCK_BYTES, h0, 72U);
        for (size_t w = 0; w < ARGON2_BLOCK_WORDS; w++) {
            memory[(size_t)l * lane_length + 1U].v[w] = load64_le(block_bytes + w * 8U);
        }
    }
    secure_zero(h0, sizeof(h0));

    argon2_block_t zero_block;
    memset(&zero_block, 0, sizeof(zero_block));

    for (uint32_t r = 0; r < t_cost; r++) {
        for (uint32_t s = 0; s < ARGON2_SYNC_POINTS; s++) {
            int data_independent = (r == 0U && s < 2U);
            for (uint32_t l = 0; l < parallelism; l++) {
                argon2_block_t address_block, input_block;
                if (data_independent) {
                    memset(&input_block, 0, sizeof(input_block));
                    input_block.v[0] = r;
                    input_block.v[1] = l;
                    input_block.v[2] = s;
                    input_block.v[3] = total_blocks;
                    input_block.v[4] = t_cost;
                    input_block.v[5] = ARGON2_TYPE_ID;
                    if (r == 0U && s == 0U) {
                        argon2_next_addresses(&address_block, &input_block, &zero_block);
                    }
                }

                uint32_t starting_index = (r == 0U && s == 0U) ? 2U : 0U;
                uint32_t curr_offset = l * lane_length + s * segment_length + starting_index;
                uint32_t prev_offset = (curr_offset % lane_length == 0U)
                    ? (curr_offset + lane_length - 1U)
                    : (curr_offset - 1U);

                for (uint32_t i = starting_index; i < segment_length; i++, curr_offset++, prev_offset++) {
                    if (curr_offset % lane_length == 1U) {
                        prev_offset = curr_offset - 1U;
                    }

                    uint64_t pseudo_rand;
                    if (data_independent) {
                        if (i % ARGON2_BLOCK_WORDS == 0U) {
                            argon2_next_addresses(&address_block, &input_block, &zero_block);
                        }
                        pseudo_rand = address_block.v[i % ARGON2_BLOCK_WORDS];
                    } else {
                        pseudo_rand = memory[prev_offset].v[0];
                    }

                    uint32_t ref_lane = (uint32_t)((pseudo_rand >> 32) % parallelism);
                    if (r == 0U && s == 0U) {
                        ref_lane = l;
                    }

                    uint32_t ref_index = argon2_index_alpha(
                        r, s, i, lane_length, segment_length,
                        (uint32_t)(pseudo_rand & 0xFFFFFFFFULL),
                        (ref_lane == l));

                    const argon2_block_t *ref_block = &memory[(size_t)ref_lane * lane_length + ref_index];
                    argon2_block_t *curr_block = &memory[curr_offset];
                    argon2_fill_block(&memory[prev_offset], ref_block, curr_block, (r != 0U));
                }

                if (data_independent) {
                    secure_zero(&address_block, sizeof(address_block));
                    secure_zero(&input_block, sizeof(input_block));
                }
            }
        }
    }

    argon2_block_t final_block = memory[lane_length - 1U];
    for (uint32_t l = 1U; l < parallelism; l++) {
        size_t last_idx = (size_t)l * lane_length + lane_length - 1U;
        for (size_t w = 0; w < ARGON2_BLOCK_WORDS; w++) {
            final_block.v[w] ^= memory[last_idx].v[w];
        }
    }

    for (size_t w = 0; w < ARGON2_BLOCK_WORDS; w++) {
        store64_le(block_bytes + w * 8U, final_block.v[w]);
    }
    argon2_blake2b_long((uint8_t *)hash, hashlen, block_bytes, ARGON2_BLOCK_BYTES);

    secure_zero(&final_block, sizeof(final_block));
    secure_zero(block_bytes, sizeof(block_bytes));
    secure_zero(memory, (size_t)total_blocks * sizeof(argon2_block_t));
    free(memory);
    return 0;
}
