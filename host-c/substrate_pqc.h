#ifndef SUBSTRATE_PQC_H
#define SUBSTRATE_PQC_H

#include <stddef.h>
#include <stdint.h>
#include "crypto/substrate_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct __attribute__((packed)) {
    uint8_t  magic[8];                  /* "SUBPQC02" */
    uint64_t build_epoch_utc;           /* StrongBox MAC-protected anti-rollback epoch */
    uint64_t data_bytes;                /* Exact 4KB-aligned SquashFS data length */
    uint64_t verity_hash_offset;        /* Offset of appended dm-verity SHA-256 tree */
    uint8_t  dm_verity_sha256_root[32]; /* Kernel dm-verity root digest */
    uint8_t  install_blake3_root[32];   /* Orthogonal BLAKE3 Merkle root verified at OTA */
    uint8_t  initramfs_sha3_512[64];    /* Exact digest of initramfs.cpio.zst */
    uint8_t  sig_mldsa87[MLDSA87_SIG_BYTES];
    uint8_t  sig_slhdsa[SLHDSA_SHAKE256S_SIG_BYTES];
} substrate_pqc_verity_manifest_t;

typedef struct {
    uint32_t failed_attempts;
    uint64_t locked_until_sec;
} substrate_backoff_t;

int substrate_verify_boot_manifest(
    const substrate_pqc_verity_manifest_t *mf,
    const uint8_t measured_initramfs_sha3[64],
    uint64_t min_strongbox_epoch_utc,
    const uint8_t mldsa_pk[MLDSA87_PK_BYTES],
    const uint8_t slhdsa_pk[SLHDSA_SHAKE256S_PK_BYTES]);

int substrate_unseal_luks2_master_key(
    const uint8_t *greeter_secret, size_t secret_len,
    const uint8_t salt32[32],
    const uint8_t strongbox_hmac32[32],
    uint32_t device_ram_mb,
    uint8_t out_xts_key64[64]);

uint32_t substrate_backoff_delay_sec(uint32_t failed_attempts);
uint32_t substrate_backoff_check(const substrate_backoff_t *st, uint64_t now_sec);
uint32_t substrate_backoff_record_failure(substrate_backoff_t *st, uint64_t now_sec);
void     substrate_backoff_record_success(substrate_backoff_t *st);

#ifdef __cplusplus
}
#endif

#endif /* SUBSTRATE_PQC_H */
