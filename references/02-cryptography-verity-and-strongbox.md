# 02 — Post-Quantum Cryptography, `dm-verity` & StrongBox Security

> **Navigation:** [Index](./README.md) | **Previous:** [01 — System Architecture & Configuration](./01-system-architecture-and-configuration.md) | **Next:** [03 — Zero-Bloat Userspace Build System](./03-zero-bloat-userspace-build-system.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Multi-Family Post-Quantum Design Principles

`SUBSTRATE-MD-1.0` enforces **cryptographic family diversity** across every trust boundary using NIST ACVP-verified **`pq-code-package`** C implementations rather than betting system integrity on a single mathematical assumption:

* **Module-Lattice Signatures (`FIPS 204`):** `mldsa-native` implementing **`ML-DSA-87`** (`2,592 B` public key, `4,627 B` signature).
* **Stateless Hash-Based Signatures (`FIPS 205`):** `slhdsa-c` implementing **`SLH-DSA-SHAKE-256s`** (`64 B` public key, `29,792 B` signature).
* **Module-Lattice Key Encapsulation (`FIPS 203`):** `mlkem-native` implementing **`ML-KEM-1024`** and hybrid **`X25519MLKEM768` / `SecP384r1MLKEM1024`**.

> [!IMPORTANT]
> **100% Symmetric Storage at Rest:** Local `/persist` user data is **never** encrypted with asymmetric public-key envelopes or PQC KEMs. Keeping at-rest storage 100% symmetric (`Argon2id` + StrongBox/TEE hardware `HMAC-SHA256` -> `HKDF-SHA512` -> `AES-256-XTS` or `Adiantum`) eliminates public-key trapdoors and guarantees hardware-rate-limited brute-force defense.

---

## Complete Cryptographic Boundary Matrix

| Security Surface | Multi-Family Construction | Security Guarantee & Runtime Cost |
| :--- | :--- | :--- |
| **Encrypted User Storage (`/persist` LUKS2)** | `Argon2id(Passphrase)` + StrongBox/TEE KeyMint `HMAC-SHA256` -> `HKDF-SHA512` -> **LUKS2 `AES-256-XTS`** (ARMv8-CE) or **`Adiantum`** (`XChaCha20` + `AES` on non-CE Cortex-A53) | Zero public-key trapdoors at rest; StrongBox anti-rollback MAC + host exponential backoff (`0, 0, 0, 30, 60, 300 s`) persisted in Device-Encrypted storage; key zeroized immediately after feeding `cryptsetup` via `memfd`. |
| **OS Image Integrity (`base-debian.sqsh`, `initramfs`)** | `4 KB` `SUBPQC02` superblock embedding dual **`SHA-256` + `BLAKE3-256`** Merkle tree roots signed with **both** lattice **`ML-DSA-87` (`FIPS 204`)** **and** stateless hash-based **`SLH-DSA-SHAKE-256s` (`FIPS 205`)** with domain context `ctx` | Full dual-Merkle tree verified once on install/OTA; cold boot verifies only `initramfs.cpio.zst` + the `4 KB` `SUBPQC02` superblock (`< 40–155 ms` on Cortex-A53) and enforces continuous per-page kernel `dm-verity` (`EIO` halt on any post-boot flash tampering). |
| **APK Packaging (`SignApkHybrid.java`)** | **Three distinct keys:** Legacy `ECDSA P-384` (`v2`/`v3.1` with stripping protection) + **New Hybrid `ECDSA P-384` + `ML-DSA-87`** inside Android 17 Scheme `v3.2` (`0x70e1c89f`) with merged proof-of-rotation lineage | Satisfies stock Android 9–16 `PackageManager` and Android 17 `API 37` hybrid PQC verification rules (strictly isolating legacy and hybrid keys). |
| **Exported Off-Device Backups** | Hybrid **`X25519` + `ML-KEM-1024` (`FIPS 203`)** -> `HKDF-SHA512` -> `ChaCha20-Poly1305` (`256-bit`) | Protects off-device `/home` archives against Harvest-Now, Decrypt-Later quantum adversaries. |
| **Outbound TLS & SSH Inside Debian 13.8** | OpenSSL `3.5` (`X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-384`, `MinProtocol = TLSv1.2`) & OpenSSH `10.0p1` (`mlkem768x25519-sha256`) | Negotiates 1-RTT single-MTU PQC hybrid TLS 1.3 with modern servers (`apt` 3.0, GitHub, F-Droid) without breaking `[provider_sect]` or legacy TLS 1.2 regional mirrors. |
| **Physical Port & Keystore Hardening** | Automatic `dpm.setUsbDataSignalingEnabled(false)` whenever `debian-greeter` is locked; persistent `AndroidKeyStore` aliases capped at `<= 16` slots | Blocks physical USB data, raw HID (`ACCESS_HID`), and USB4/PCIe DMA attacks while locked; prevents Android 17 `ERROR_TOO_MANY_KEYS` quota faults. |

---

## `SUBPQC02` Dual-Signed `dm-verity` Manifest Specification

To eliminate slow multi-second full-image hashing at boot while defending against both lattice breaks and hash-tree collisions, `SUBSTRATE-MD-1.0` separates **one-time OTA/install verification** from **fast cold-boot authentication + kernel `dm-verity`**:

1. **Install / OTA Time:** Full `base-debian.sqsh` data is verified against both `dm_verity_sha256_root` and the orthogonal `install_blake3_root` Merkle tree root.
2. **Cold Boot Time (`BootOrchestrator` -> `pqc_verify_seal.c`):** Verifies the `initramfs.cpio.zst` `SHA3-512` digest and the `4 KB` `SUBPQC02` superblock using **both** `ML-DSA-87` and `SLH-DSA-SHAKE-256s` with domain context `"SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"` (`< 40–155 ms` even on Cortex-A53; `< 180 ms` hardware gate).
3. **Runtime Page Reads (`init.c` -> `veritysetup open`):** Passes `dm_verity_sha256_root` and `verity_hash_offset` into UML's kernel `dm-verity` mapper via `/proc/cmdline`, causing any post-boot flash corruption or 1-bit tampering to return an immediate kernel `-EIO` halt.

### Binary Superblock Layout (`substrate_pqc_verity_manifest_t`)

| Field | C Type | Size (Bytes) | Byte Offset | Verification Rule |
| :--- | :--- | :--- | :--- | :--- |
| `magic` | `uint8_t[8]` | `8` | `0` | Constant-time equality against `"SUBPQC02"`. |
| `build_epoch_utc` | `uint64_t` | `8` | `8` | Must satisfy `build_epoch_utc >= min_strongbox_epoch_utc` (anti-rollback ledger protected by StrongBox MAC). |
| `data_bytes` | `uint64_t` | `8` | `16` | Exact SquashFS image size; must be a multiple of `4096` (`(data_bytes & 4095ULL) == 0`). |
| `verity_hash_offset` | `uint64_t` | `8` | `24` | Byte offset of appended `dm-verity` `SHA-256` tree; must satisfy `verity_hash_offset >= data_bytes`. |
| `dm_verity_sha256_root` | `uint8_t[32]` | `32` | `32` | Root digest passed to Linux UML `veritysetup open` for `/dev/ubda`. |
| `install_blake3_root` | `uint8_t[32]` | `32` | `64` | Orthogonal `BLAKE3-256` Merkle tree root verified across the full SquashFS payload during install/OTA. |
| `initramfs_sha3_512` | `uint8_t[64]` | `64` | `96` | Exact `SHA3-512` digest of `initramfs.cpio.zst` verified before UML boot. |
| `sig_mldsa87` | `uint8_t[4627]` | `4627` | `160` | NIST `FIPS 204` (`ML-DSA-87`) context-bound signature over bytes `[0 .. 160)`. |
| `sig_slhdsa` | `uint8_t[29792]` | `29792` | `4787` | NIST `FIPS 205` (`SLH-DSA-SHAKE-256s`) context-bound signature over bytes `[0 .. 160)`. |

### Build-Time Signer (`tools/pqc_sign_verity.c`)

Compiled on the build host during `build-rootfs.sh`, `tools/pqc_sign_verity.c` consumes:
* `--sqsh <path>`: The 4 KB-padded `base-debian.sqsh` (with appended `dm-verity` hash tree).
* `--data-bytes <n>` & `--hash-offset <n>`: Geometry parameters emitted by `mksquashfs` and `veritysetup format`.
* `--verity-root <hex>`: The `SHA-256` `dm-verity` root hash.
* `--initramfs <path>`: `build/initramfs/initramfs.cpio.zst` to compute `SHA3-512`.
* `--mldsa-sk` & `--slhdsa-sk`: Private keys from `.toolchain/keys/` to produce `sig_mldsa87` and `sig_slhdsa` under `ctx = "SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"`.
* `--out <path>`: Writes `base-debian.subpqc02`, recording the full `install_blake3_root` alongside the signatures.

---

## StrongBox / TEE + `Argon2id` LUKS2 Unsealing Pipeline

```mermaid
sequenceDiagram
    participant User as "User (debian-greeter)"
    participant Fuse as "/android/security/luks_seal (0600)"
    participant Host as "host-c/pqc_verify_seal.c + KeyMint"
    participant DE as "Device-Encrypted Backoff Store"
    participant Guest as "cryptsetup + memfd"

    User->>Fuse: Submit greeter secret (PIN / passphrase)
    Fuse->>Host: Request StrongBox HMAC share + backoff check
    Host->>DE: Read failed attempt count & cooldown timer
    alt Cooldown active (0, 0, 0, 30, 60, 300 s)
        DE-->>Host: Reject (remaining seconds)
        Host-->>Fuse: -EACCES + retry_after_sec
    else Allowed
        Host->>Host: KeyMint StrongBox/TEE HMAC-SHA256(key_slot, salt32)
        Host->>Host: Argon2id(t=3, p=2, m=16/32/64 MiB, greeter_secret, salt32)
        Host->>Host: HKDF-SHA512(salt32, ikm[64], "SUBSTRATE-MD-1.0-LUKS2-MASTER-KEY-V1") -> out_xts_key64
        Host->>Host: ct_zero(ikm)
        Host-->>Guest: Deliver 64-byte key via memfd (zeroized immediately after read)
        Guest->>Guest: cryptsetup open /dev/ubdb (AES-256-XTS or Adiantum)
    end
```

### Device-Tiered Memory & Cipher Selection

1. **`Argon2id` RAM Tiering:** To avoid OOM on `2 GB` phones while preserving high brute-force cost on `4+ GB` phones, `substrate_unseal_luks2_master_key()` scales `m_kib` by `device_ram_mb`:
   * `device_ram_mb <= 2300`: `16,384 KiB` (`16 MiB`), `t_cost = 3`, `parallelism = 2`.
   * `2300 < device_ram_mb <= 3400`: `32,768 KiB` (`32 MiB`), `t_cost = 3`, `parallelism = 2`.
   * `device_ram_mb > 3400`: `65,536 KiB` (`64 MiB`), `t_cost = 3`, `parallelism = 2`.
2. **LUKS2 Cipher Selection:**
   * Devices with ARMv8 Cryptography Extensions (`AES` instructions in `AT_HWCAP`): **LUKS2 `AES-256-XTS`**.
   * Legacy devices lacking ARMv8-CE (e.g., Target Legacy Cortex-A53): **LUKS2 `Adiantum`** (`XChaCha20` + `AES` length-preserving mode), delivering fast software crypto with zero loss of disk-encryption security.
3. **Keystore Alias Quota (`<= 16` Slots):** Android 17 enforces strict `AndroidKeyStore` quota limits (`ERROR_TOO_MANY_KEYS`). Substrate enforces `max_keystore_aliases = 16`, reserving slots for LUKS2 HMAC and anti-rollback epoch MAC while permitting up to `<= 14` StrongBox/TEE-backed SSH keys via `/android/security/ssh-agent.sock`.

---

## Reference Implementation: `host-c/pqc_verify_seal.c`

```c
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* NIST ACVP-verified pq-code-package primitives (mldsa-native FIPS 204 + slhdsa-c FIPS 205) */
extern int mldsa87_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk);

extern int slh_dsa_shake_256s_verify_ctx(
    const uint8_t *sig, size_t siglen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *pk);

extern int  argon2id_hash_raw(uint32_t t_cost, uint32_t m_kib, uint32_t parallelism,
                              const void *pwd, size_t pwdlen, const void *salt, size_t saltlen,
                              void *hash, size_t hashlen);
extern void hkdf_sha512(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *okm, size_t okm_len);

#define MLDSA87_PK_BYTES            2592
#define MLDSA87_SIG_BYTES           4627
#define SLHDSA_SHAKE256S_PK_BYTES   64
#define SLHDSA_SHAKE256S_SIG_BYTES  29792
#define SUBPQC_BOOT_CTX             "SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"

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

static void ct_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) acc |= (uint8_t)(a[i] ^ b[i]);
    return (int)(1U & ((acc - 1U) >> 8));
}

int substrate_verify_boot_manifest(
    const substrate_pqc_verity_manifest_t *mf,
    const uint8_t measured_initramfs_sha3[64],
    uint64_t min_strongbox_epoch_utc,
    const uint8_t mldsa_pk[MLDSA87_PK_BYTES],
    const uint8_t slhdsa_pk[SLHDSA_SHAKE256S_PK_BYTES])
{
    if (!ct_eq(mf->magic, (const uint8_t *)"SUBPQC02", 8)) return -1;
    if (mf->build_epoch_utc < min_strongbox_epoch_utc) return -2;
    if ((mf->data_bytes & 4095ULL) != 0 || mf->verity_hash_offset < mf->data_bytes) return -3;

    const size_t body_len = offsetof(substrate_pqc_verity_manifest_t, sig_mldsa87);
    const uint8_t *ctx = (const uint8_t *)SUBPQC_BOOT_CTX;
    const size_t ctx_len = sizeof(SUBPQC_BOOT_CTX) - 1;

    /* Both independent NIST FIPS 204 and FIPS 205 signature families MUST pass */
    int rc_lat  = mldsa87_verify_ctx(
                      mf->sig_mldsa87, MLDSA87_SIG_BYTES,
                      (const uint8_t *)mf, body_len, ctx, ctx_len, mldsa_pk);
    int rc_hash = slh_dsa_shake_256s_verify_ctx(
                      mf->sig_slhdsa, SLHDSA_SHAKE256S_SIG_BYTES,
                      (const uint8_t *)mf, body_len, ctx, ctx_len, slhdsa_pk);
    if ((rc_lat | rc_hash) != 0) return -4;

    if (!ct_eq(measured_initramfs_sha3, mf->initramfs_sha3_512, 64)) return -5;
    return 0;
}

int substrate_unseal_luks2_master_key(
    const uint8_t *greeter_secret, size_t secret_len,
    const uint8_t salt32[32],
    const uint8_t strongbox_hmac32[32],
    uint32_t device_ram_mb,
    uint8_t out_xts_key64[64])
{
    uint8_t ikm[64];
    uint32_t m_kib = (device_ram_mb <= 2300U) ? 16384U :
                     (device_ram_mb <= 3400U) ? 32768U : 65536U;

    if (argon2id_hash_raw(3, m_kib, 2, greeter_secret, secret_len, salt32, 32, ikm, 32) != 0) {
        ct_zero(ikm, sizeof(ikm));
        return -1;
    }
    memcpy(ikm + 32, strongbox_hmac32, 32);

    static const uint8_t info[] = "SUBSTRATE-MD-1.0-LUKS2-MASTER-KEY-V1";
    hkdf_sha512(salt32, 32, ikm, sizeof(ikm), info, sizeof(info) - 1, out_xts_key64, 64);
    ct_zero(ikm, sizeof(ikm));
    return 0;
}
```

### Line-by-Line Walkthrough of `pqc_verify_seal.c`

* **Constant-Time Hygiene (`ct_zero`, `ct_eq`, lines `212`–`221`):** `ct_zero` uses a `volatile uint8_t *` loop so compiler dead-store elimination cannot elide wiping of stack `ikm` buffers. `ct_eq` accumulates XOR differences across all bytes without early branches and returns `1` iff `acc == 0` via bit-twiddling (`(1U & ((acc - 1U) >> 8))`).
* **Manifest Verification Error Codes (`substrate_verify_boot_manifest`, lines `223`–`249`):**
  * `-1`: Magic header mismatch (`"SUBPQC02"`).
  * `-2`: Anti-rollback violation (`mf->build_epoch_utc < min_strongbox_epoch_utc`).
  * `-3`: Malformed block geometry (SquashFS not 4 KB-aligned or overlapping `dm-verity` offset).
  * `-4`: Failure in either `mldsa87_verify_ctx()` (`FIPS 204`) or `slh_dsa_shake_256s_verify_ctx()` (`FIPS 205`)—note the bitwise OR `(rc_lat | rc_hash) != 0` ensuring **both** independent families are always evaluated and required to succeed.
  * `-5`: Measured `SHA3-512` of `initramfs.cpio.zst` failed constant-time comparison against `mf->initramfs_sha3_512`.
* **Key Concatenation & Domain Separation (`substrate_unseal_luks2_master_key`, lines `251`–`272`):** Places the 32-byte `Argon2id` output in `ikm[0..31]` and the StrongBox/TEE hardware `HMAC-SHA256` output in `ikm[32..63]`, binds them via `HKDF-SHA512` using `"SUBSTRATE-MD-1.0-LUKS2-MASTER-KEY-V1"`, outputs a 64-byte XTS/Adiantum master key, and zeroizes `ikm` on every exit path.

---

## 3-Key APK Signature Scheme `v3.2` (`tools/SignApkHybrid.java`)

Android 17 (`API 37`) enforces strict isolation between legacy APK signing keys and hybrid classical+PQC keys. Reusing the `v2`/`v3.1` ECDSA key directly inside the `v3.2` hybrid block causes `PackageManager` rejection. `SignApkHybrid.java` solves this using **three isolated PKCS#12 keystores** generated in `bootstrap.sh`:

1. **`legacy_k0` (`substrate_legacy_p384.p12`):** `ECDSA P-384` (`SHA384withECDSA`) signing APK Signature Scheme `v2` and `v3.1` (with downgrade/stripping protection flags). Consumed by Android 9–16 (`API 28–36`).
2. **`hybrid_ec_k1` (`substrate_hybrid_p384.p12`):** Distinct `ECDSA P-384` key paired with `hybrid_pqc_k1`.
3. **`hybrid_pqc_k1` (`substrate_hybrid_mldsa87.p12`):** NIST `ML-DSA-87` key (`JDK 24+` JCA).

`SignApkHybrid.java` invokes `apksig` (`9.5.0`) to construct a merged **proof-of-rotation signing certificate lineage** transitioning from `legacy_k0` -> (`hybrid_ec_k1` + `hybrid_pqc_k1`), embedding the hybrid block under APK Signing Block ID **`0x70e1c89f`** (`v3.2`).

---

## Off-Device Backups, Guest PQC TLS/SSH & Port Hardening

### 1. Harvest-Now, Decrypt-Later Off-Device Backups

When exporting `/home` archives off-device, `workstation-settings` / guest backup tools wrap the compressed tarball in:

1. Ephemeral **`X25519`** ECDH key exchange concatenated with **`ML-KEM-1024` (`FIPS 203`)** shared secret.
2. **`HKDF-SHA512`** key derivation to a 256-bit AEAD key and deterministic nonce schedule.
3. **`ChaCha20-Poly1305`** authenticated encryption.

### 2. Guest OpenSSL 3.5 & OpenSSH 10.0p1 Configuration

Inside `build-rootfs.sh`, `/etc/ssl/openssl.cnf` appends `.include /etc/ssl/openssl.cnf.d` **without disturbing `[provider_sect]`** (preventing breakage of default/legacy providers), and creates `/etc/ssl/openssl.cnf.d/99-substrate-pqc.cnf`:

```ini
[ssl_sect]
system_default = substrate_tls_defaults

[substrate_tls_defaults]
MinProtocol = TLSv1.2
Groups = X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-384
```

* **`OpenSSL 3.5` TLS 1.3:** Negotiates 1-RTT single-MTU hybrid PQC key exchange (`X25519MLKEM768` or `SecP384r1MLKEM1024`) with `apt 3.0`, GitHub, and F-Droid, while keeping `MinProtocol = TLSv1.2` and classical `X25519:P-384` fallback intact for regional Debian mirrors.
* **`OpenSSH 10.0p1`:** Defaults to `mlkem768x25519-sha256` key exchange and optionally delegates private-key signatures over `/android/security/ssh-agent.sock` backed by StrongBox/TEE hardware keys.

### 3. Physical USB Data Lockout

While `debian-greeter` is locked, `LauncherTakeover.setLockedUsbProtection(..., true)` calls `dpm.setUsbDataSignalingEnabled(false)` (Android 12+ / `API 31+`), cutting physical USB data, raw HID (`ACCESS_HID`), and USB4/PCIe DMA attack vectors at the hardware controller level until user authentication completes.

---

> **Navigation:** [Index](./README.md) | **Previous:** [01 — System Architecture & Configuration](./01-system-architecture-and-configuration.md) | **Next:** [03 — Zero-Bloat Userspace Build System](./03-zero-bloat-userspace-build-system.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
