#define _POSIX_C_SOURCE 200809L
#include "substrate_pqc.h"
#include "substrate_jni_compat.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void ct_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)(1U & ((acc - 1U) >> 8));
}

int substrate_verify_boot_manifest(
    const substrate_pqc_verity_manifest_t *mf,
    const uint8_t measured_initramfs_sha3[64],
    uint64_t min_strongbox_epoch_utc,
    const uint8_t mldsa_pk[MLDSA87_PK_BYTES],
    const uint8_t slhdsa_pk[SLHDSA_SHAKE256S_PK_BYTES])
{
    if (!mf || !measured_initramfs_sha3 || !mldsa_pk || !slhdsa_pk) {
        return -1;
    }

    if (!ct_eq(mf->magic, (const uint8_t *)"SUBPQC02", 8U)) {
        return -1;
    }
    if (mf->build_epoch_utc < min_strongbox_epoch_utc) {
        return -2;
    }
    if ((mf->data_bytes & 4095ULL) != 0ULL || mf->verity_hash_offset < mf->data_bytes) {
        return -3;
    }

    const size_t body_len = offsetof(substrate_pqc_verity_manifest_t, sig_mldsa87);
    const uint8_t *ctx = (const uint8_t *)SUBPQC_BOOT_CTX;
    const size_t ctx_len = sizeof(SUBPQC_BOOT_CTX) - 1U;

    /* Both independent NIST FIPS 204 and FIPS 205 signature families MUST pass */
    int rc_lat = mldsa87_verify_ctx(
        mf->sig_mldsa87, MLDSA87_SIG_BYTES,
        (const uint8_t *)mf, body_len, ctx, ctx_len, mldsa_pk);
    int rc_hash = slh_dsa_shake_256s_verify_ctx(
        mf->sig_slhdsa, SLHDSA_SHAKE256S_SIG_BYTES,
        (const uint8_t *)mf, body_len, ctx, ctx_len, slhdsa_pk);
    if ((rc_lat | rc_hash) != 0) {
        return -4;
    }

    if (!ct_eq(measured_initramfs_sha3, mf->initramfs_sha3_512, 64U)) {
        return -5;
    }
    return 0;
}

int substrate_unseal_luks2_master_key(
    const uint8_t *greeter_secret, size_t secret_len,
    const uint8_t salt32[32],
    const uint8_t strongbox_hmac32[32],
    uint32_t device_ram_mb,
    uint8_t out_xts_key64[64])
{
    if (!salt32 || !strongbox_hmac32 || !out_xts_key64) {
        return -1;
    }
    if (!greeter_secret && secret_len > 0U) {
        return -1;
    }

    uint8_t ikm[64];
    uint32_t m_kib = (device_ram_mb <= 2300U) ? 16384U :
                     (device_ram_mb <= 3400U) ? 32768U : 65536U;

    if (argon2id_hash_raw(3U, m_kib, 2U, greeter_secret ? greeter_secret : (const uint8_t *)"",
                          secret_len, salt32, 32U, ikm, 32U) != 0) {
        ct_zero(ikm, sizeof(ikm));
        return -1;
    }
    memcpy(ikm + 32U, strongbox_hmac32, 32U);

    static const uint8_t info[] = "SUBSTRATE-MD-1.0-LUKS2-MASTER-KEY-V1";
    hkdf_sha512(salt32, 32U, ikm, sizeof(ikm), info, sizeof(info) - 1U, out_xts_key64, 64U);
    ct_zero(ikm, sizeof(ikm));
    return 0;
}

/* Exponential backoff schedule: 0, 0, 0, 30, 60, 300 seconds */
uint32_t substrate_backoff_delay_sec(uint32_t failed_attempts) {
    static const uint32_t schedule[6] = { 0U, 0U, 0U, 30U, 60U, 300U };
    if (failed_attempts >= 5U) {
        return schedule[5];
    }
    return schedule[failed_attempts];
}

uint32_t substrate_backoff_check(const substrate_backoff_t *st, uint64_t now_sec) {
    if (!st) return 0U;
    if (now_sec < st->locked_until_sec) {
        uint64_t rem = st->locked_until_sec - now_sec;
        return (rem > UINT32_MAX) ? UINT32_MAX : (uint32_t)rem;
    }
    return 0U;
}

uint32_t substrate_backoff_record_failure(substrate_backoff_t *st, uint64_t now_sec) {
    if (!st) return 0U;
    if (st->failed_attempts < UINT32_MAX) {
        st->failed_attempts++;
    }
    uint32_t delay = substrate_backoff_delay_sec(st->failed_attempts);
    st->locked_until_sec = now_sec + (uint64_t)delay;
    return delay;
}

void substrate_backoff_record_success(substrate_backoff_t *st) {
    if (!st) return;
    st->failed_attempts = 0U;
    st->locked_until_sec = 0ULL;
}

/* ==================== JNI Exports (dev.substrate.debian.SubstrateApp) ==================== */

JNIEXPORT jint JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeVerifyBootManifest(
    JNIEnv *env, jclass cls,
    jbyteArray manifestBytes,
    jbyteArray measuredInitramfsSha3,
    jlong minStrongboxEpochUtc,
    jbyteArray mldsaPk,
    jbyteArray slhdsaPk)
{
    (void)cls;
    if (!env || !manifestBytes || !measuredInitramfsSha3 || !mldsaPk || !slhdsaPk) {
        return -1;
    }

    jsize mf_len = (*env)->GetArrayLength(env, manifestBytes);
    jsize sha3_len = (*env)->GetArrayLength(env, measuredInitramfsSha3);
    jsize mlpk_len = (*env)->GetArrayLength(env, mldsaPk);
    jsize slhpk_len = (*env)->GetArrayLength(env, slhdsaPk);

    if (mf_len < (jsize)sizeof(substrate_pqc_verity_manifest_t) ||
        sha3_len != 64 ||
        mlpk_len != (jsize)MLDSA87_PK_BYTES ||
        slhpk_len != (jsize)SLHDSA_SHAKE256S_PK_BYTES) {
        return -1;
    }

    jbyte *mf_ptr = (*env)->GetByteArrayElements(env, manifestBytes, NULL);
    jbyte *sha3_ptr = (*env)->GetByteArrayElements(env, measuredInitramfsSha3, NULL);
    jbyte *mlpk_ptr = (*env)->GetByteArrayElements(env, mldsaPk, NULL);
    jbyte *slhpk_ptr = (*env)->GetByteArrayElements(env, slhdsaPk, NULL);

    jint rc = -1;
    if (mf_ptr && sha3_ptr && mlpk_ptr && slhpk_ptr) {
        rc = (jint)substrate_verify_boot_manifest(
            (const substrate_pqc_verity_manifest_t *)mf_ptr,
            (const uint8_t *)sha3_ptr,
            (uint64_t)minStrongboxEpochUtc,
            (const uint8_t *)mlpk_ptr,
            (const uint8_t *)slhpk_ptr);
    }

    if (slhpk_ptr) (*env)->ReleaseByteArrayElements(env, slhdsaPk, slhpk_ptr, JNI_ABORT);
    if (mlpk_ptr)  (*env)->ReleaseByteArrayElements(env, mldsaPk, mlpk_ptr, JNI_ABORT);
    if (sha3_ptr)  (*env)->ReleaseByteArrayElements(env, measuredInitramfsSha3, sha3_ptr, JNI_ABORT);
    if (mf_ptr)    (*env)->ReleaseByteArrayElements(env, manifestBytes, mf_ptr, JNI_ABORT);
    return rc;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeUnsealLuks2MasterKey(
    JNIEnv *env, jclass cls,
    jbyteArray greeterSecret,
    jbyteArray salt32,
    jbyteArray strongboxHmac32,
    jint deviceRamMb)
{
    (void)cls;
    if (!env || !greeterSecret || !salt32 || !strongboxHmac32) {
        return NULL;
    }

    jsize sec_len = (*env)->GetArrayLength(env, greeterSecret);
    jsize salt_len = (*env)->GetArrayLength(env, salt32);
    jsize hmac_len = (*env)->GetArrayLength(env, strongboxHmac32);
    if (sec_len < 0 || salt_len != 32 || hmac_len != 32) {
        return NULL;
    }

    jbyte *sec_ptr = (*env)->GetByteArrayElements(env, greeterSecret, NULL);
    jbyte *salt_ptr = (*env)->GetByteArrayElements(env, salt32, NULL);
    jbyte *hmac_ptr = (*env)->GetByteArrayElements(env, strongboxHmac32, NULL);

    uint8_t out_key[64];
    int rc = -1;
    if (sec_ptr && salt_ptr && hmac_ptr) {
        rc = substrate_unseal_luks2_master_key(
            (const uint8_t *)sec_ptr, (size_t)sec_len,
            (const uint8_t *)salt_ptr,
            (const uint8_t *)hmac_ptr,
            (deviceRamMb > 0) ? (uint32_t)deviceRamMb : 2048U,
            out_key);
    }

    if (hmac_ptr) (*env)->ReleaseByteArrayElements(env, strongboxHmac32, hmac_ptr, JNI_ABORT);
    if (salt_ptr) (*env)->ReleaseByteArrayElements(env, salt32, salt_ptr, JNI_ABORT);
    if (sec_ptr) {
        ct_zero(sec_ptr, (size_t)sec_len);
        (*env)->ReleaseByteArrayElements(env, greeterSecret, sec_ptr, JNI_ABORT);
    }

    if (rc != 0) {
        ct_zero(out_key, sizeof(out_key));
        return NULL;
    }

    jbyteArray ret = (*env)->NewByteArray(env, 64);
    if (ret) {
        (*env)->SetByteArrayRegion(env, ret, 0, 64, (const jbyte *)out_key);
    }
    ct_zero(out_key, sizeof(out_key));
    return ret;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeBlake3Hash(
    JNIEnv *env, jclass cls,
    jbyteArray data)
{
    (void)cls;
    if (!env) return NULL;

    uint8_t out32[32];
    if (!data) {
        substrate_blake3_256("", 0U, out32);
    } else {
        jsize len = (*env)->GetArrayLength(env, data);
        if (len < 0) return NULL;
        jbyte *ptr = (len > 0) ? (*env)->GetByteArrayElements(env, data, NULL) : NULL;
        if (len > 0 && !ptr) return NULL;
        substrate_blake3_256(ptr ? (const void *)ptr : (const void *)"", (size_t)len, out32);
        if (ptr) (*env)->ReleaseByteArrayElements(env, data, ptr, JNI_ABORT);
    }

    jbyteArray ret = (*env)->NewByteArray(env, 32);
    if (ret) {
        (*env)->SetByteArrayRegion(env, ret, 0, 32, (const jbyte *)out32);
    }
    return ret;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_substrate_debian_SubstrateApp_nativeSha3_1512(
    JNIEnv *env, jclass cls,
    jbyteArray data)
{
    (void)cls;
    if (!env) return NULL;

    uint8_t out64[64];
    if (!data) {
        substrate_sha3_512("", 0U, out64);
    } else {
        jsize len = (*env)->GetArrayLength(env, data);
        if (len < 0) return NULL;
        jbyte *ptr = (len > 0) ? (*env)->GetByteArrayElements(env, data, NULL) : NULL;
        if (len > 0 && !ptr) return NULL;
        substrate_sha3_512(ptr ? (const void *)ptr : (const void *)"", (size_t)len, out64);
        if (ptr) (*env)->ReleaseByteArrayElements(env, data, ptr, JNI_ABORT);
    }

    jbyteArray ret = (*env)->NewByteArray(env, 64);
    if (ret) {
        (*env)->SetByteArrayRegion(env, ret, 0, 64, (const jbyte *)out64);
    }
    return ret;
}
