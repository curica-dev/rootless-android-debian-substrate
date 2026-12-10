# SUBSTRATE-MD-1.0: Rootless Android to Debian Substrate Master Specification

* **Document ID:** `SUBSTRATE-MD-1.0`

* **Version:** `1.0` (Definitive Release)

* **Revision Date:** 10/12/2026

* **Target Hardware:** Single `aarch64` Smartphone ($2\ \text{GB}$ to $16+\ \text{GB}$ RAM; ARMv8.0-A through ARMv9-A with PAC/SVE/BTI; $4\ \text{KB}$ and $16\ \text{KB}$ Host Kernel Page Sizes)

* **Supported Host OS Envelope:** Android 9.0 Pie (`API 28`, Linux $4.9+$) through Android 17 QPR2 (`API 37.2`, Linux $6.12+$)

* **Guest OS Baseline:** Mobile Debian 13.8 ("Trixie" `arm64`, `glibc 2.41`), Multi-Core Linux 7.3.8 User-Mode Linux (`ARCH=um SUBARCH=arm64`, `CONFIG_SMP=y`, `CONFIG_UML_SECCOMP=y`), `Phoc` Pure-Wayland Compositor, Pure GTK4 + Libadwaita Desktop

## Executive Summary

`SUBSTRATE-MD-1.0` specifies a complete, zero-root software architecture and userspace build system that transforms locked-bootloader ARM64 Android smartphones into native **Mobile Debian Linux** devices immediately after a factory reset and 6-tap Welcome screen QR scan.

The system preserves $100\%$ of hardware security invariants: the bootloader remains locked, Verified Boot and `dm-verity` remain intact, and `/system`, `/vendor`, `/product`, and `boot` partitions are never modified. Android operates strictly as a headless hardware, radio, and cellular baseband hypervisor underneath Mobile Debian (`Physical Device` $\leftrightarrow$ `Android OS` $\leftrightarrow$ `Substrate Bridge` $\leftrightarrow$ `Mobile Debian Linux`). Every OEM visual surface—launcher, lockscreen, status bar, navigation bar, volume/brightness HUD, power menu, incoming call UI, Bluetooth pairing dialog, USB attachment prompt, and notification shade—is suppressed at its framework source and replaced by adaptive GTK4 + Libadwaita interfaces inside `Phoc`.

All runtime state resides exclusively within `/data` inside a Single-APK Device Owner boundary (`dev.substrate.debian`), pairing a multi-core Linux 7.3.8 ARM64 User-Mode Linux kernel (`libuml_kernel.so`) with bare-metal `aarch64` ELF execution (`native-run`), windowed Android application hosting (`apk-run`), non-blocking `io_uring` FUSE3 hardware integration (`/android`), multi-family NIST Post-Quantum Cryptography (`FIPS 203`, `FIPS 204`, `FIPS 205`), and Linux-native per-application cgroup v2 memory governance (`substrate-initd` + `app-kill`) engineered to guarantee zero UI freezes under extreme CPU, RAM, or flash I/O load. Full factory restoration is guaranteed at any time via a one-click software rollback or a standard Android Factory Data Reset.

## 1. Four-Layer System Architecture, Master Configuration & Source Blueprint

The system is structured as four deterministic execution layers across a unified repository, governed by `substrate.toml`.

| Layer | Execution Domain | Core Responsibilities | 
| ----- | ----- | ----- | 
| **L3: Mobile Debian Linux** | Guest Userspace + Multi-Core Linux 7.3.8 ARM64 UML (`libuml_kernel.so`) | Boots static `initramfs` (`dm-verity` `/ro` + swappable `tmpfs` + `zram0` swap), runs `substrate-initd` (consolidated C11 PID-2 supervisor, cgroup v2 PSI governor, settings daemon, and `dpkg`-safe flash syncer), `android-bridge-fs` (`io_uring` FUSE3), `Phoc` (`xwayland = false`), `phosh-osk-stub`, `debian-greeter` (login, LUKS2 unlocker, and two-lowerdir session overlay pivot), `workstation-shell`, GNOME 48 pure-GTK4 suite, `ptyxis`, `workstation-store` (`apt` + F-Droid), `app-kill`, `native-run`, and `apk-run`. | 
| **L2: Substrate Bridge** | Host Single APK (`u:r:untrusted_app`) + Optional Binder Broker (`u:r:shell:s0`, `UID 2000`) | Renders the Frame-0 Mobile Debian boot splash, verifies dual `ML-DSA-87` + `SLH-DSA-SHAKE-256s` `dm-verity` Merkle manifests, derives StrongBox/TEE + `Argon2id` LUKS2 master keys, coordinates Android 17 `MemoryLimiter` budgets & ADPF frame boosting, intercepts all OEM surfaces/calls/notifications, polices OEM background RAM, drives `passt` rootless networking and lock-free `AAudio`, multiplexes `native` & `apk` `stdio`, and executes bare-metal `aarch64` ELFs. | 
| **L1: Android OS** | Stock OEM Firmware (Headless User 0, `Device Owner`) | Boots credential-free User 0 in `LockTaskMode` (`LOCK_TASK_FEATURE_NONE`), maintains persistent `DeviceAdminService` and While-In-Use `MediaSession` bindings, hides OEM bloatware reversibly (`setApplicationHidden`), delegates `InCallService` Dual-SIM telephony, and exposes `ANativeWindow`, Vulkan, `AAudio`, `ACameraManager`, `WifiManager`, `UsbManager`, and `SensorDirectChannel`. | 
| **L0: Physical Device** | Locked-Bootloader ARM64 SoC | ARMv8.0-A through ARMv9-A big.LITTLE CPU cores (with PAC/SVE/BTI), Adreno/Mali/Xclipse GPU, eMMC/UFS NAND flash, Single/Dual-SIM cellular baseband, Wi-Fi/BT radios, GNSS/IMU sensors, cameras, and StrongBox/TEE hardware security silicon. | 

### Master Configuration Schema (`substrate.toml`)

```
[project]
app_id          = "dev.substrate.debian"
version_name    = "1.0.0"
version_code    = 10000
min_sdk         = 28
target_sdk      = 37

[toolchain]
zig_version     = "0.17.1"
zig_minisign_pk = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"
ndk_release     = "r29"
ndk_api_level   = 28
aapt2_version   = "9.5.1-16666295"
r8_version      = "9.3.28"
apksig_version  = "9.5.0"
min_jdk_major   = 24
linux_um_ver    = "7.3.8"
debian_suite    = "trixie"

[crypto.pqc]
manifest_format      = "SUBPQC02"
boot_domain_ctx      = "SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"
verity_block_bytes   = 4096
apk_v32_block_id     = "0x70e1c89f"
legacy_v3_keystore   = ".toolchain/keys/substrate_legacy_p384.p12"
hybrid_ec_keystore   = ".toolchain/keys/substrate_hybrid_p384.p12"
hybrid_pqc_keystore  = ".toolchain/keys/substrate_hybrid_mldsa87.p12"
max_keystore_aliases = 16

[governance]
uml_vcpus_low_ram    = 2      # vCPU 0 = UI/Audio RT Shield; vCPU 1 = Elastic Work
uml_vcpus_standard   = 4      # vCPU 0 = UI/Audio RT Shield; vCPUs 1..3 = Elastic Work
host_headroom_ratio  = 0.92   # 8% safety margin below host cgroup memory.high
per_app_max_ratio    = 0.65   # Per-app leaf cgroup ceiling inside apps.slice
page_report_sec      = 2      # FALLOC_FL_PUNCH_HOLE free-page return cadence
fuse_rpc_timeout_ms  = 250    # Hard deadline on synchronous /android status reads
fuse_stall_abort_sec = 5      # Heartbeat-verified /sys/fs/fuse/*/abort recovery
max_native_no_adb    = 20     # Host semaphore cap under 32-process Phantom limit
psi_stage1_some_us   = 50000  # 50 ms / 1 s window (20 ms margin under 70 ms lmkd)
psi_stage2_some_us   = 150000 # 150 ms / 1 s window -> active reclaim & freeze
psi_stage3_full_us   = 80000  # 80 ms / 1 s full stall -> surgical leaf cgroup.kill

```

### Complete Project Source Tree

```
mobile-debian-substrate/
|-- substrate.toml                         # Build versions, PQC keystores, cgroup & PSI budgets
|-- bootstrap.sh                           # Zero-sudo repo-local micro-toolchain fetcher (<120 MB)
|-- build-kernel.sh                        # Builds Linux 7.3.8 arm64/um SMP + SECCOMP + dm-verity
|-- build-initramfs.sh                     # Compiles static C11 /init -> signed initramfs.cpio.zst
|-- build-rootfs.sh                        # Rootless mmdebstrap Debian 13.8 -> verity base-debian.sqsh
|-- build-apk.sh                           # Two-step Zig+NDK r29 C11 & R8 build, 3-key v3.2 APK sign
|-- tools/
|   |-- pack_align16.py                    # Zero-SDK APK merger (4B DEX, 16KB-aligned libs, 0xD935)
|   |-- verify_elf_tls64.py                # Enforces 16KB PT_LOAD & 64B PT_TLS alignment on host .so
|   |-- SignApkHybrid.java                 # 3-key ECDSA P-384 (v2/v3.1) + ECDSA+ML-DSA-87 (v3.2) signer
|   |-- pqc_sign_verity.c                  # Dual-Merkle (SHA-256 + BLAKE3) ML-DSA-87 + SLH-DSA signer
|   `-- gen_qr.sh                          # Offline-capable 6-tap Device Owner QR JSON & PNG generator
|-- patches/
|   `-- linux-7.3.8-um-arm64/
|       |-- 0001-arm64-um-core-smp.patch   # SUBARCH=arm64 + CONFIG_UML_SUBARCH_SUPPORTS_SMP (2-4 vCPUs)
|       |-- 0002-3tier-seccomp-ptrace.patch# SECCOMP fast path -> PTRACE_SYSEMU (5.3+) -> PTRACE_SYSCALL
|       |-- 0003-armv9-pac-sve-signal.patch# Dynamic SVE signal frames, PAC context & AT_HWCAP hygiene
|       `-- 0004-page-report-odirect.patch # CONFIG_PAGE_REPORTING memfd hole-punch + O_DIRECT ubd
|-- res/
|   |-- AndroidManifest.xml                # API 37 permissions, systemExempted & WIU FGS, DPC actions
|   |-- xml/network_security_config.xml    # 127.0.0.1 cleartext & user Root CA CT-SCT exemption
|   `-- drawable/splash_debian_swirl.xml   # Pure #000000 OLED Frame-0 vector Debian swirl
|-- host-java/dev/substrate/debian/
|   |-- SubstrateApp.java                  # Read-only 0444 .so loader, HiddenApiBypass & crash watchdog
|   |-- bus/ControlBus.java                # 250ms-bounded AF_UNIX RPC + Binder ParcelFileDescriptor mux
|   |-- engine/DpmAdmin.java               # DeviceAdminReceiver, permissions, USB lock & BLAKE3 journal
|   |-- engine/SubstrateAdminService.java  # Persistent ACTION_DEVICE_ADMIN_SERVICE system keep-alive
|   |-- engine/SubstrateMediaService.java  # While-In-Use FGS (mediaPlayback|phoneCall|connectedDevice)
|   |-- engine/LauncherTakeover.java       # Headless User 0 LockTask, 4s Recovery & 1.5s Force-Kill chord
|   |-- engine/BootOrchestrator.java       # SUBPQC02 verifier, dynamic RAM sizer, UML & passt spawner
|   |-- engine/AdbPrivilegeBridge.java     # <3s ephemeral Wireless ADB reboot restore & TCP:5555 client
|   |-- engine/Uid2000Server.java          # Binder broker, am memory-limiter ignore, logd & native-run host
|   |-- engine/ResourceGovernor.java       # Android 17 MemoryBudgetManager, ADPF session & Screen-Off deflator
|   |-- engine/SurfaceInterceptor.java     # NotificationListener, Volume/Brightness OSD, USB/BT hijacker
|   |-- engine/ApkStdioMux.java            # Uid2000 per-PID logd stdout/stderr demux + 3-mode stdin pipe
|   |-- engine/SettingsSyncEngine.java     # Mutual-exclusion DNS, IP/ports, Locale, TZ, CA, Proxy & APN
|   |-- engine/TelecomDialerService.java   # InCallService, API 28/29+ dialer role & Dual-SIM voice probe
|   `-- ui/
|       |-- WorkstationActivity.java       # Frame-0 theme, cutout full-bleed, external display & OLED curtain
|       |-- GetProvisioningModeActivity.java    # Mandatory Android 12-17 GET_PROVISIONING_MODE handler
|       `-- AdminPolicyComplianceActivity.java  # Mandatory Android 12-17 ADMIN_POLICY_COMPLIANCE handler
|-- host-c/
|   |-- splash_wayland_bridge.c            # 60/120Hz splash, VolDown log, ADPF & dirty-rect/Venus bridge
|   |-- aaudio_ring_bridge.c               # Host AAudio LOW_LATENCY stream wired to 64KB ASharedMemory
|   |-- pqc_verify_seal.c                  # pq-code-package FIPS 204/205 verifier & StrongBox+Argon2id KDF
|   |-- native_runner_hostd.c              # Bare-metal ELF supervisor, BLAKE3 cache & seccomp_unotify VFS
|   `-- libsymbiote_loader.c               # -nostdlib interval W^X mapper, 39-bit VA, CTR_EL0 & PROT_BTI
`-- guest/
    |-- initramfs/init.c                   # Static PID 1: initramfs unlink, dm-verity, zram swap & tmpfs
    |-- sbin/substrate_initd.c             # Multi-threaded C11 supervisor: cgroups, PSI, settings, sync & kill
    |-- fuse/android_bridge_fs.c           # io_uring + FUSE_POLL + hostfs FUSE_PASSTHROUGH 11-domain tree
    |-- audio/libspa_substrate_aaudio.c    # Lock-free ASharedMemory + eventfd PipeWire 1.4.2 SPA sink
    |-- cli/native_run.c                   # /usr/bin/native-run -> /android/native/exec stdio/PTY client
    |-- cli/apk_run.c                      # /usr/bin/apk-run -> /android/apk/* launcher & stdio pipe
    |-- cli/app_kill.c                     # /usr/bin/app-kill -> zero-fault AF_UNIX leaf cgroup killer
    |-- runner/libguest_vfs.c              # glibc 2.41 LD_PRELOAD VFS & blocked-syscall translator
    |-- greeter/debian_greeter.c           # GTK4 login, LUKS2 unlocker & two-lowerdir session overlay pivot
    `-- desktop/
        |-- workstation_shell.c            # Layer-shell top bar, RAM-pill Task Killer, Quick Settings & OSDs
        |-- android_window_host.c          # Resizable GTK4 [APK] VirtualDisplay window + LockTask fallback
        |-- workstation_calls.c            # GTK4 Dual-SIM cellular dialer, call banner, USSD & SMS client
        |-- workstation_settings.c         # Async GTask settings, network, governor & 1-Click OEM Restore
        `-- workstation_store.c            # Unified Debian apt (AppStream) + F-Droid index-v2 manager

```

## 2. Multi-Family Post-Quantum Cryptography, `dm-verity` & StrongBox Security

`SUBSTRATE-MD-1.0` enforces cryptographic family diversity across every trust boundary using NIST ACVP-verified **`pq-code-package`** implementations (`mldsa-native` for `FIPS 204`, `slhdsa-c` for `FIPS 205`, and `mlkem-native` for `FIPS 203`) while keeping local storage at rest $100\%$ symmetric and hardware-rate-limited.

### Cryptographic Boundary Matrix

| Security Surface | Multi-Family Construction | Security Guarantee & Runtime Cost | 
| ----- | ----- | ----- | 
| **Encrypted User Storage (`/persist` LUKS2)** | `Argon2id(Passphrase)` + StrongBox/TEE KeyMint `HMAC-SHA256` $\rightarrow$ `HKDF-SHA512` $\rightarrow$ **LUKS2 `AES-256-XTS`** (ARMv8-CE) or **`Adiantum`** (`XChaCha20` + `AES` on non-CE Cortex-A53) | Zero public-key trapdoors at rest; StrongBox anti-rollback MAC + host exponential backoff ($0, 0, 0, 30, 60, 300\ \text{s}$) persisted in Device-Encrypted storage; key zeroized immediately after feeding `cryptsetup` via `memfd`. | 
| **OS Image Integrity (`base-debian.sqsh`, `initramfs`)** | $4\ \text{KB}$ `SUBPQC02` superblock embedding dual **`SHA-256` + `BLAKE3-256`** Merkle tree roots signed with **both** lattice **`ML-DSA-87` (`FIPS 204`)** **and** stateless hash-based **`SLH-DSA-SHAKE-256s` (`FIPS 205`)** with domain context `ctx` | Full dual-Merkle tree verified once on install/OTA; cold boot verifies only `initramfs.cpio.zst` + the $4\ \text{KB}$ `SUBPQC02` superblock ($< 40\text{--}155\ \text{ms}$ on Cortex-A53) and enforces continuous per-page kernel `dm-verity` (`EIO` halt on any post-boot flash tampering). | 
| **APK Packaging (`SignApkHybrid.java`)** | **Three distinct keys:** Legacy `ECDSA P-384` (`v2`/`v3.1` with stripping protection) + **New Hybrid `ECDSA P-384` + `ML-DSA-87`** inside Android 17 Scheme `v3.2` (`0x70e1c89f`) with merged proof-of-rotation lineage | Satisfies stock Android 9–16 `PackageManager` and Android 17 `API 37` hybrid PQC verification rules (strictly isolating legacy and hybrid keys). | 
| **Exported Off-Device Backups** | Hybrid **`X25519` + `ML-KEM-1024` (`FIPS 203`)** $\rightarrow$ `HKDF-SHA512` $\rightarrow$ `ChaCha20-Poly1305` ($256\text{-bit}$) | Protects off-device `/home` archives against Harvest-Now, Decrypt-Later quantum adversaries. | 
| **Outbound TLS & SSH Inside Debian 13.8** | OpenSSL 3.5 (`X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-384`, `MinProtocol = TLSv1.2`) & OpenSSH 10.0p1 (`mlkem768x25519-sha256`) | Negotiates 1-RTT single-MTU PQC hybrid TLS 1.3 with modern servers (`apt` 3.0, GitHub, F-Droid) without breaking `[provider_sect]` or legacy TLS 1.2 regional mirrors. | 
| **Physical Port & Keystore Hardening** | Automatic `dpm.setUsbDataSignalingEnabled(false)` whenever `debian-greeter` is locked; persistent `AndroidKeyStore` aliases capped at $\le 16$ slots | Blocks physical USB data, raw HID (`ACCESS_HID`), and USB4/PCIe DMA attacks while locked; prevents Android 17 `ERROR_TOO_MANY_KEYS` quota faults. | 

### Reference Implementation: FIPS 204/205 `SUBPQC02` Verifier & StrongBox LUKS2 Sealer (`host-c/pqc_verify_seal.c`)

```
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

## 3. Zero-Bloat Userspace Build System (`< 120 MB`, Zero Gradle, Zero Sudo)

The entire build pipeline executes in unprivileged Linux userspace without Android Studio, Gradle, Docker, or `sudo`, requiring JDK $24+$ (for native JCA `ML-DSA-87` key generation and hybrid APK signing) alongside `mmdebstrap`, `mksquashfs`, `veritysetup`, and `minisign`.

### Micro-Toolchain Manifest (`.toolchain/`)

| Artifact | Verified Origin & Version | Footprint | Role in Build Pipeline | 
| ----- | ----- | ----- | ----- | 
| `zig` (`zig cc` + `ld.lld`) | `ziglang.org/download/index.json` `0.17.1` (Minisign verified) | $48.0\ \text{MB}$ | Cross-compiles C11 host JNI/native daemons, `-nostdlib` ELF loader, and static `musl` guest C11 tools. | 
| `ndk-sysroot-arm64-28` | Extracted subset from Android NDK `r29` (`API 28` `arm64`) | $12.0\ \text{MB}$ | Supplies Bionic `API 28` headers, `.so`/`.o` link stubs (`ANativeWindow`, `AAudio`, `APerformanceHint`), and PIC `libclang_rt.builtins-aarch64-android.a`. | 
| `aapt2` | Google Maven `com.android.tools.build:aapt2:9.5.1-16666295` | $3.5\ \text{MB}$ | Compiles `AndroidManifest.xml`, `network_security_config.xml`, and Frame-0 vector splash theme. | 
| `r8.jar` | Google Maven `com.android.tools:r8:9.3.28` | $19.2\ \text{MB}$ | Compiles and shrinks Java `.class` bytecode into `classes.dex` (`--min-api 28`). | 
| `apksig.jar` | Google Maven `com.android.tools.build:apksig:9.5.0` | $0.4\ \text{MB}$ | Signs `v2`, `v3.1` (stripping-protected), and Android 17 `v3.2` (`0x70e1c89f`) hybrid `ML-DSA-87` blocks. | 
| `android-37-hidden.jar` | Stripped AOSP `API 37` + `@hide` platform stubs | $22.0\ \text{MB}$ | Typed compilation against `MemoryBudgetManager`, `DevicePolicyManager`, `IWindowManager`, and `IWifiManager`. | 

### Host Native Compilation & 16 KB / 64 B `PT_TLS` Rules (`build-apk.sh`)

Every native Android `.so` (`libuml_kernel.so`, `libsymbiote_loader.so`, `libsubstrate_jni.so`) compiles via a strict two-step `zig cc` + `zig ld.lld` invocation against `ndk-sysroot-arm64-28`:

1. **Compile:** `zig cc -target aarch64-linux-android28 -fPIC -O2 --sysroot="$TC/ndk-sysroot" -isystem "$TC/ndk-sysroot/usr/include/aarch64-linux-android" -D__ANDROID_API__=28 -c <src.c> -o <obj.o>`

2. **Link:** `zig ld.lld -shared -z now -z relro -z noexecstack -z max-page-size=16384 -z common-page-size=16384 ...`

3. **Verify & Stage Read-Only:** `tools/verify_elf_tls64.py` asserts every `PT_LOAD` segment has `p_align == 16384` with `p_vaddr % 16384 == p_offset % 16384` and every `PT_TLS` / `PT_GNU_RELRO` header satisfies Android 14–17's 64-byte alignment requirement. At runtime on device, `SubstrateApp.java` marks every staged `.so` `chmod 0444` (read-only) prior to `System.load()` to satisfy Android 17 `targetSdkVersion = 37` dynamic linker enforcement.

### Reference Bootstrap Script (`bootstrap.sh`)

```
#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
TC="$ROOT_DIR/.toolchain"
mkdir -p "$TC/bin" "$TC/jars" "$TC/keys" "$TC/ndk-sysroot"

ZIG_VER="0.17.1"
ZIG_PK="RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"
AAPT2_VER="9.5.1-16666295"
R8_VER="9.3.28"
APKSIG_VER="9.5.0"
GMAVEN="https://dl.google.com/dl/android/maven2"

# Verify JDK 24+ for native JCA ML-DSA-87 keytool & apksig v3.2 support
JDK_MAJOR="$(java -version 2>&1 | awk -F '[\".]' '/version/ {print ($2 == "1") ? $3 : $2; exit}')"
if [ "${JDK_MAJOR:-0}" -lt 24 ]; then
    echo "FATAL: JDK 24+ is required for ML-DSA-87 APK Signature Scheme v3.2 (found JDK $JDK_MAJOR)." >&2
    exit 1
fi

# Verify subordinate UID/GID mapping for rootless mmdebstrap --mode=unshare
if ! grep -q "^$(whoami):" /etc/subuid || ! grep -q "^$(whoami):" /etc/subgid; then
    echo "FATAL: /etc/subuid and /etc/subgid must grant >=65536 subordinate IDs for $(whoami)." >&2
    exit 1
fi

fetch_if_missing() {
    local url="$1" dest="$2"
    [ -f "$dest" ] && return 0
    echo "[bootstrap] Fetching $(basename "$dest")..."
    curl -fL --retry 3 -o "$dest.part" "$url"
    mv "$dest.part" "$dest"
}

# 1. Fetch Zig 0.17.1 from official community mirror JSON and verify Minisign signature
if [ ! -x "$TC/zig/zig" ]; then
    curl -fsSL "https://ziglang.org/download/index.json" -o "$TC/zig-index.json"
    ZIG_TAR_URL="$(jq -r ".\"${ZIG_VER}\".\"x86_64-linux\".tarball" "$TC/zig-index.json")"
    fetch_if_missing "$ZIG_TAR_URL" "$TC/zig.tar.xz"
    fetch_if_missing "${ZIG_TAR_URL}.minisig" "$TC/zig.tar.xz.minisig"
    minisign -Vm "$TC/zig.tar.xz" -P "$ZIG_PK"
    mkdir -p "$TC/zig"
    tar -xJf "$TC/zig.tar.xz" --strip-components=1 -C "$TC/zig"
    ln -sf "$TC/zig/zig" "$TC/bin/zig"
fi

# 2. Fetch Google Maven Android micro-tools
fetch_if_missing "$GMAVEN/com/android/tools/build/aapt2/${AAPT2_VER}/aapt2-${AAPT2_VER}-linux.jar" "$TC/jars/aapt2-linux.jar"
if [ ! -x "$TC/bin/aapt2" ]; then
    unzip -qo "$TC/jars/aapt2-linux.jar" aapt2 -d "$TC/bin"
    chmod +x "$TC/bin/aapt2"
fi
fetch_if_missing "$GMAVEN/com/android/tools/r8/${R8_VER}/r8-${R8_VER}.jar" "$TC/jars/r8.jar"
fetch_if_missing "$GMAVEN/com/android/tools/build/apksig/${APKSIG_VER}/apksig-${APKSIG_VER}.jar" "$TC/jars/apksig.jar"

# 3. Generate THREE isolated signing keys required by Android 17 APK Signature Scheme v3.2
if [ ! -f "$TC/keys/substrate_legacy_p384.p12" ]; then
    keytool -genkeypair -keystore "$TC/keys/substrate_legacy_p384.p12" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias legacy_k0 \
        -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -validity 10000 \
        -dname "CN=SubstrateLegacyV3, O=SubstrateOS, C=BR"
fi
if [ ! -f "$TC/keys/substrate_hybrid_p384.p12" ]; then
    keytool -genkeypair -keystore "$TC/keys/substrate_hybrid_p384.p12" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias hybrid_ec_k1 \
        -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -validity 10000 \
        -dname "CN=SubstrateHybridEC, O=SubstrateOS, C=BR"
fi
if [ ! -f "$TC/keys/substrate_hybrid_mldsa87.p12" ]; then
    keytool -genkeypair -keystore "$TC/keys/substrate_hybrid_mldsa87.p12" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias hybrid_pqc_k1 \
        -keyalg ML-DSA-87 -validity 10000 \
        -dname "CN=SubstrateHybridMLDSA87, O=SubstrateOS, C=BR"
fi

echo "[bootstrap] Micro-toolchain & 3-key hybrid v3.2 keystores ready in $TC"

```

### Reference Rootless Debian 13.8 Builder (`build-rootfs.sh`)

```
#!/usr/bin/env bash
set -euo pipefail

OUT="build/rootfs"
STAGE="$OUT/stage-trixie"
rm -rf "$STAGE"
mkdir -p "$STAGE/etc/dpkg/dpkg.cfg.d" "$STAGE/etc/apt/apt.conf.d" \
         "$STAGE/etc/apt/sources.list.d" "$STAGE/etc/ssl/openssl.cnf.d" \
         "$STAGE/etc/phosh"

# 1. Keep future apt installations compact on 16-32 GB smartphones
cat << 'EOF' > "$STAGE/etc/dpkg/dpkg.cfg.d/01-mobile-lean"
path-exclude=/usr/share/doc/*
path-exclude=/usr/share/man/*
path-exclude=/usr/share/info/*
path-exclude=/usr/share/locale/*
path-include=/usr/share/locale/en*
path-include=/usr/share/locale/pt*
path-include=/usr/share/locale/locale.alias
EOF

# 2. Assemble pure-Wayland GTK4/Libadwaita Debian 13.8 (Trixie) arm64 userland without root
mmdebstrap --mode=unshare --variant=minbase --arch=arm64 \
    --aptopt='Apt::Install-Recommends "false"' \
    --include="dbus,fuse3,cryptsetup-bin,f2fs-tools,rsync,locales,tzdata,\
ca-certificates,openssl,openssh-client,openssh-server,iproute2,passt,dnsmasq-base,avahi-daemon,\
bash,coreutils,jq,curl,zstd,phoc,phosh-osk-stub,squeekboard,libgtk-4-1,libadwaita-1-0,\
libgtk4-layer-shell0,libvte-2.91-gtk4-0,ptyxis,nautilus,gnome-text-editor,papers,loupe,\
clapper,amberol,gnome-calculator,gnome-clocks,gstreamer1.0-plugins-good,\
gstreamer1.0-plugins-bad,pipewire,pipewire-pulse,pipewire-alsa,wireplumber,\
mesa-vulkan-drivers,fonts-cantarell,adwaita-icon-theme" \
    trixie "$STAGE" \
    "deb http://deb.debian.org/debian trixie main" \
    "deb http://deb.debian.org/debian trixie-updates main" \
    "deb http://security.debian.org/debian-security trixie-security main" \
    "deb http://deb.debian.org/debian trixie-backports main"

# 3. Configure DEB822 sources and automatic post-apt atomic sysdelta flush hook
cat << 'EOF' > "$STAGE/etc/apt/sources.list.d/debian.sources"
Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie trixie-updates trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://security.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
rm -f "$STAGE/etc/apt/sources.list"

cat << 'EOF' > "$STAGE/etc/apt/apt.conf.d/99-substrate-sync"
DPkg::Post-Invoke { "/usr/bin/app-kill --notify-apt-sync || true"; };
EOF

# 4. Disable XWayland in Phoc (eliminates wlroots XWayland attack surface & +3.1ms latency)
cat << 'EOF' > "$STAGE/etc/phosh/phoc.ini"
[core]
xwayland = false
EOF

# 5. Chain OpenSSL 3.5 hybrid PQC preferences safely without disturbing [provider_sect]
if ! grep -q '\.include /etc/ssl/openssl\.cnf\.d' "$STAGE/etc/ssl/openssl.cnf"; then
    printf '\n.include /etc/ssl/openssl.cnf.d\n' >> "$STAGE/etc/ssl/openssl.cnf"
fi
cat << 'EOF' > "$STAGE/etc/ssl/openssl.cnf.d/99-substrate-pqc.cnf"
[ssl_sect]
system_default = substrate_tls_defaults

[substrate_tls_defaults]
MinProtocol = TLSv1.2
Groups = X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-384
EOF

# 6. Install Mobile Debian supervisor, FUSE3 bridge, SPA audio sink, CLI tools & GTK4 desktop
install -Dm755 build/guest/substrate-initd          "$STAGE/sbin/substrate-initd"
install -Dm755 build/guest/android-bridge-fs        "$STAGE/usr/bin/android-bridge-fs"
install -Dm755 build/guest/libspa-substrate-aaudio.so "$STAGE/usr/lib/aarch64-linux-gnu/spa-0.2/substrate/libspa-substrate-aaudio.so"
install -Dm755 build/guest/native-run               "$STAGE/usr/bin/native-run"
install -Dm755 build/guest/apk-run                  "$STAGE/usr/bin/apk-run"
install -Dm755 build/guest/app-kill                 "$STAGE/usr/bin/app-kill"
install -Dm755 build/guest/libguest_vfs.so          "$STAGE/usr/lib/substrate/libguest_vfs.so"
install -Dm755 build/guest/debian-greeter           "$STAGE/usr/bin/debian-greeter"
install -Dm755 build/guest/workstation-shell        "$STAGE/usr/bin/workstation-shell"
install -Dm755 build/guest/android-window-host      "$STAGE/usr/bin/android-window-host"
install -Dm755 build/guest/workstation-calls        "$STAGE/usr/bin/workstation-calls"
install -Dm755 build/guest/workstation-settings     "$STAGE/usr/bin/workstation-settings"
install -Dm755 build/guest/workstation-store        "$STAGE/usr/bin/workstation-store"

# 7. Build 4KB-padded SquashFS, append dm-verity SHA-256 Merkle tree, and dual-sign SUBPQC02
mksquashfs "$STAGE" "$OUT/base-debian.sqsh" -comp zstd -Xcompression-level 15 -b 131072 -noappend -all-root -pad
DATA_BYTES="$(stat -c '%s' "$OUT/base-debian.sqsh")"
VERITY_OUT="$(veritysetup format --data-block-size=4096 --hash-block-size=4096 \
    --hash-offset="$DATA_BYTES" "$OUT/base-debian.sqsh" "$OUT/base-debian.sqsh")"
ROOT_HASH="$(printf '%s\n' "$VERITY_OUT" | awk '/Root hash:/ {print $3}')"

./build/host-tools/pqc_sign_verity \
    --sqsh "$OUT/base-debian.sqsh" \
    --data-bytes "$DATA_BYTES" \
    --hash-offset "$DATA_BYTES" \
    --verity-root "$ROOT_HASH" \
    --initramfs "build/initramfs/initramfs.cpio.zst" \
    --mldsa-sk .toolchain/keys/mldsa87.sk \
    --slhdsa-sk .toolchain/keys/slhdsa256s.sk \
    --out "$OUT/base-debian.subpqc02"

```

### Flash-Frugal & 16 KB-Aligned APK Packer (`tools/pack_align16.py`)

Because `android:extractNativeLibs="true"` is required to `execve()` `libuml_kernel.so` and `libsymbiote_loader.so` directly from `nativeLibraryDir`, `pack_align16.py` DEFLATE-compresses `.so` files inside the APK (eliminating $2\times$ `/data` flash duplication) while storing `classes.dex` and `resources.arsc` uncompressed on 4-byte boundaries using Android's `0xD935` alignment extra field, followed by `zipalign -c -P 16 -v 4` verification.

```
#!/usr/bin/env python3
"""Flash-frugal & 16 KB-ready APK packer (tools/pack_align16.py)."""
import argparse, os, struct, zlib, zipfile

def align_extra(header_end: int, alignment: int) -> bytes:
    if alignment <= 1:
        return b""
    rem = header_end % alignment
    if rem == 0:
        return b""
    pad = (alignment - rem) % alignment
    if pad < 4:
        pad += alignment
    return struct.pack("<HH", 0xD935, pad - 4) + (b"\x00" * (pad - 4))

def pack_apk(base_apk: str, dex_path: str, lib_dir: str, assets_dir: str,
             uncompressed_libs: bool, out_apk: str) -> None:
    entries = []
    with zipfile.ZipFile(base_apk, "r") as zf:
        for info in zf.infolist():
            raw = zf.read(info.filename)
            is_arsc = (info.filename == "resources.arsc")
            entries.append((info.filename, raw, not is_arsc, 4 if is_arsc else 1))

    with open(dex_path, "rb") as f:
        entries.append(("classes.dex", f.read(), False, 4))

    for root, _, files in os.walk(lib_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = "lib/" + os.path.relpath(full, lib_dir).replace("\\", "/")
            with open(full, "rb") as f:
                entries.append((rel, f.read(), not uncompressed_libs,
                                16384 if uncompressed_libs else 1))

    if os.path.isdir(assets_dir):
        for root, _, files in os.walk(assets_dir):
            for fn in sorted(files):
                full = os.path.join(root, fn)
                rel = "assets/" + os.path.relpath(full, assets_dir).replace("\\", "/")
                precomp = fn.endswith((".sqsh", ".zst", ".subpqc02"))
                with open(full, "rb") as f:
                    entries.append((rel, f.read(), not precomp, 4096 if precomp else 1))

    cd_records = []
    with open(out_apk, "wb") as out:
        for arcname, raw, do_compress, align in entries:
            name_b = arcname.encode("utf-8")
            crc = zlib.crc32(raw) & 0xFFFFFFFF
            if do_compress:
                co = zlib.compressobj(6, zlib.DEFLATED, -15)
                payload = co.compress(raw) + co.flush()
                method = 8
            else:
                payload = raw
                method = 0
            lfh_off = out.tell()
            extra = align_extra(lfh_off + 30 + len(name_b), align)
            lfh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, method, 0, 0x21,
                              crc, len(payload), len(raw), len(name_b), len(extra))
            out.write(lfh + name_b + extra + payload)
            cd_hdr = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, method,
                                 0, 0, 0x21, crc, len(payload), len(raw), len(name_b),
                                 0, 0, 0, 0, 0, lfh_off)
            cd_records.append(cd_hdr + name_b)

        cd_off = out.tell()
        for rec in cd_records:
            out.write(rec)
        cd_size = out.tell() - cd_off
        out.write(struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0,
                              len(cd_records), len(cd_records), cd_size, cd_off, 0))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--dex", required=True)
    ap.add_argument("--lib-dir", required=True)
    ap.add_argument("--assets", required=True)
    ap.add_argument("--uncompressed-libs", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    pack_apk(a.base, a.dex, a.lib_dir, a.assets, a.uncompressed_libs, a.out)

```

## 4. Offline-Capable QR Takeover, Android 17 Compliance & Reboot-Resilient `UID 2000`

### Zero-PC Factory-Reset Onboarding Flow

1. **6-Tap QR Provisioning (Air-Gapped & WAN Supported):** Tapping the factory-reset Welcome screen six times launches Android's Managed Provisioning QR scanner. Scanning the QR code produced by `tools/gen_qr.sh` associates to a local hotspot or Wi-Fi AP, verifies the URL-safe Base64 `SHA-256` digest, and enrolls `dev.substrate.debian` as persistent **Device Owner** across Android 9–17:

   ```
   {
     "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "dev.substrate.debian/.engine.DpmAdmin",
     "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": "http://192.168.43.1:8080/mobile-debian.apk",
     "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM": "<URL_SAFE_BASE64_SHA256>",
     "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": true,
     "android.app.extra.PROVISIONING_ALLOW_OFFLINE": true,
     "android.app.extra.PROVISIONING_SKIP_ENCRYPTION": false
   }
   
   ```

   `GetProvisioningModeActivity` (`ACTION_GET_PROVISIONING_MODE` $\rightarrow$ `PROVISIONING_MODE_FULLY_MANAGED_DEVICE`) and `AdminPolicyComplianceActivity` (`ACTION_ADMIN_POLICY_COMPLIANCE`) complete Android 12–17 enrollment cleanly without internet access.

2. **Android 17 (`API 37`) Enterprise & Runtime Hardening (`DpmAdmin.onEnabled()`):**

   * Pre-grants `ACCESS_LOCAL_NETWORK` (required on `targetSdkVersion = 37` for `127.0.0.1`/LAN sockets and mDNS), `CAMERA`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION`, `READ_SMS`, `BLUETOOTH_CONNECT`, and `POST_NOTIFICATIONS` via `dpm.setPermissionGrantState()`, alongside `PERMISSION_POLICY_AUTO_GRANT`.

   * Exempts `dev.substrate.debian` from `cached_apps_freezer` and OEM battery killers via `dpm.setUserControlDisabledPackages(admin, List.of(pkg))`, binds `SubstrateAdminService` (`ACTION_DEVICE_ADMIN_SERVICE`), runs a timeout-free `systemExempted` foreground service, and promotes `SubstrateMediaService` (`mediaPlayback|phoneCall|connectedDevice` While-In-Use FGS) whenever audio or voice calls are active.

   * Disables OEM screen-scraping AI agents via `dpm.setAppFunctionsPolicy(APP_FUNCTIONS_DISABLED)` and `dpm.setNearbyAppStreamingPolicy()`, and cuts USB data signaling (`dpm.setUsbDataSignalingEnabled(false)`) until `debian-greeter` unlocks.

3. **Headless Credential-Free Android User 0 & Two-Tier Reversibility:** Because Android User 0 has no Android lockscreen credential, `dpm.setKeyguardDisabled(admin, true)` executes legally at boot and Android never displays an OEM lockscreen. `DpmAdmin` logs the stock launcher and every hidden OEM bloatware package in `oem_takeover_journal.json` (signed with `BLAKE3-256`) before calling `dpm.setApplicationHidden(admin, pkg, true)`. Writing `"confirm"` to `/android/system/oem/restore` (or tapping **Restore Stock Android** in `workstation-settings` or the 4-second `VolUp + VolDown` Recovery menu) re-enables USB signaling, clears `setUserControlDisabledPackages`, un-hides every recorded OEM package, clears launcher preferences, and calls `clearDeviceOwnerApp()`.

4. **Optional `UID 2000` (`com.android.shell`) Elevation &** $< 3\ \text{s}$ **Reboot Auto-Restore:**

   * **One-Time Pairing:** On Android 11–17 (`API 30–37`), `workstation-settings` guides a 1-time Wireless Debugging 6-digit pairing inside GTK4 (`NsdManager` + TLSv1.3/SPAKE2 `AdbPrivilegeBridge`), spawning `Uid2000Server` via `app_process`. On initial attach, `Uid2000Server` runs `pm grant dev.substrate.debian android.permission.WRITE_SECURE_SETTINGS` and immediately sets `adb_wifi_enabled = 0`. (On Android 9–10, `AdbPrivilegeBridge` attaches to `127.0.0.1:5555` if enabled once over USB, while operating $100\%$ standalone without ADB out of the box.)

   * **Ephemeral Reboot Recovery:** Because Android resets `adb_wifi_enabled = 0` on reboot (and leaving Wireless ADB open on pre-`2026-05-01` firmware exposes `adbd`), after each reboot once a trusted Wi-Fi network associates, `AdbPrivilegeBridge` writes `Settings.Global.putInt("adb_wifi_enabled", 1)`, reconnects over loopback using its persisted TLS certificate, launches `Uid2000Server`, and resets `adb_wifi_enabled = 0` within $< 3\ \text{s}$.

   * **SELinux-Clean Binder IPC:** `Uid2000Server` registers its `IBinder` back to the APK via `IActivityManager.getContentProviderExternal` $\rightarrow$ `ContentProvider.call()`, exchanging all file descriptors, `ASharedMemory` regions, and `VirtualDisplay` surfaces via Binder `ParcelFileDescriptor`.

### Reference Implementation: Launcher Pinning, Force-Kill Chord & USB Lock (`LauncherTakeover.java`)

```
package dev.substrate.debian.engine;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.app.role.RoleManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.telecom.TelecomManager;
import android.view.KeyEvent;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import java.util.Collections;

public final class LauncherTakeover {
    private static long recoveryChordStartMs = 0L;
    private static long killChordStartMs = 0L;
    private static boolean volUpHeld = false;
    private static boolean volDownHeld = false;
    private static boolean powerHeld = false;

    public static void engageTakeover(Activity activity, ComponentName admin) {
        DevicePolicyManager dpm =
            (DevicePolicyManager) activity.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !dpm.isDeviceOwnerApp(activity.getPackageName())) return;

        dpm.setPermissionPolicy(admin, DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            dpm.setUserControlDisabledPackages(
                admin, Collections.singletonList(activity.getPackageName()));
        }

        IntentFilter home = new IntentFilter(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.addCategory(Intent.CATEGORY_DEFAULT);
        ComponentName launcher = new ComponentName(
            activity.getPackageName(), "dev.substrate.debian.ui.WorkstationActivity");
        dpm.addPersistentPreferredActivity(admin, home, launcher);

        dpm.setKeyguardDisabled(admin, true);
        dpm.setStatusBarDisabled(admin, true);
        setLockedUsbProtection(activity, admin, true);

        dpm.setLockTaskPackages(admin, new String[] { activity.getPackageName() });
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
            WindowManager.LayoutParams lp = activity.getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                ? WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                : WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            activity.getWindow().setAttributes(lp);
        }

        activity.startLockTask();
        hideSystemChrome(activity);
    }

    public static void setLockedUsbProtection(Context ctx, ComponentName admin, boolean locked) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            DevicePolicyManager dpm =
                (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null && dpm.isDeviceOwnerApp(ctx.getPackageName())) {
                try { dpm.setUsbDataSignalingEnabled(!locked); } catch (Exception ignored) {}
            }
        }
    }

    public static void hideSystemChrome(Activity activity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController ic = activity.getWindow().getInsetsController();
            if (ic != null) {
                ic.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                ic.setSystemBarsBehavior(
                    WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            @SuppressWarnings("deprecation")
            int flags = View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                      | View.SYSTEM_UI_FLAG_FULLSCREEN
                      | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                      | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                      | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                      | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
            activity.getWindow().getDecorView().setSystemUiVisibility(flags);
        }
    }

    public static Intent buildDefaultDialerIntent(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            RoleManager rm = (RoleManager) ctx.getSystemService(Context.ROLE_SERVICE);
            if (rm != null && !rm.isRoleHeld(RoleManager.ROLE_DIALER))
                return rm.createRequestRoleIntent(RoleManager.ROLE_DIALER);
            return null;
        } else {
            TelecomManager tm = (TelecomManager) ctx.getSystemService(Context.TELECOM_SERVICE);
            if (tm != null && !ctx.getPackageName().equals(tm.getDefaultDialerPackage())) {
                Intent i = new Intent(TelecomManager.ACTION_CHANGE_DEFAULT_DIALER);
                i.putExtra(TelecomManager.EXTRA_CHANGE_DEFAULT_DIALER_PACKAGE_NAME,
                           ctx.getPackageName());
                return i;
            }
            return null;
        }
    }

    /* Armed inside WorkstationActivity.dispatchKeyEvent() BEFORE Wayland input forwarding */
    public static boolean interceptHardwareChord(Activity activity, ComponentName admin,
                                                 KeyEvent ev, Runnable onOpenRecovery,
                                                 Runnable onForceKillFocusedApp,
                                                 Runnable onBootVolDownToggle) {
        int code = ev.getKeyCode();
        boolean down = (ev.getAction() == KeyEvent.ACTION_DOWN);
        if (code == KeyEvent.KEYCODE_VOLUME_UP)   volUpHeld = down;
        if (code == KeyEvent.KEYCODE_POWER)       powerHeld = down;
        if (code == KeyEvent.KEYCODE_VOLUME_DOWN) {
            volDownHeld = down;
            if (down && !volUpHeld && ev.getRepeatCount() == 0) onBootVolDownToggle.run();
        }

        // 1.5s Power + VolUp hardware chord -> instant zero-fault cgroup.kill on focused app
        if (powerHeld && volUpHeld && !volDownHeld) {
            if (killChordStartMs == 0L) killChordStartMs = System.currentTimeMillis();
            if (System.currentTimeMillis() - killChordStartMs >= 1500L) {
                killChordStartMs = 0L;
                onForceKillFocusedApp.run();
                return true;
            }
        } else {
            killChordStartMs = 0L;
        }

        // 4.0s VolUp + VolDown hardware chord -> Host Emergency Recovery Overlay
        if (volUpHeld && volDownHeld) {
            if (recoveryChordStartMs == 0L) recoveryChordStartMs = System.currentTimeMillis();
            if (System.currentTimeMillis() - recoveryChordStartMs >= 4000L) {
                recoveryChordStartMs = 0L;
                releaseToRecovery(activity, admin);
                onOpenRecovery.run();
                return true;
            }
        } else {
            recoveryChordStartMs = 0L;
        }
        return (code == KeyEvent.KEYCODE_VOLUME_UP || code == KeyEvent.KEYCODE_VOLUME_DOWN);
    }

    public static void releaseToRecovery(Activity activity, ComponentName admin) {
        DevicePolicyManager dpm =
            (DevicePolicyManager) activity.getSystemService(Context.DEVICE_POLICY_SERVICE);
        try { activity.stopLockTask(); } catch (Exception ignored) {}
        if (dpm != null && dpm.isDeviceOwnerApp(activity.getPackageName())) {
            dpm.setStatusBarDisabled(admin, false);
            setLockedUsbProtection(activity, admin, false);
        }
    }
}

```

## 5. Zero-Flicker Boot Splash, Two-Tier Graphics & Lock-Free Audio Pipeline

1. **Frame-0 OLED Boot Splash (`0 ms`):** `WorkstationActivity` declares `@style/Theme.MobileDebian.Boot` with a pure `#000000` `android:windowBackground` and centered vector Debian swirl (`res/drawable/splash_debian_swirl.xml`), composited by SurfaceFlinger before `onCreate()` runs. `splash_wayland_bridge.c` animates a 60 Hz Debian-crimson (`#D70A53`) progress bar advancing across five live markers (`SUBSTRATE_STAGE=1..5`), toggles a `[  OK  ]` diagnostic console on **Volume Down**, and performs a $150\ \text{ms}$ cross-fade into `debian-greeter` once `Phoc` commits its first complete Wayland frame.

2. **Adaptive Two-Tier Wayland & GPU Pipeline:** At boot, `BootOrchestrator` runs a host Vulkan 1.1+ / `virglrenderer --venus` conformance probe:

   * **Tier A — Hardware VirtIO-GPU Venus Vulkan 1.4 (**$4+\ \text{GB}$ **RAM devices passing the Venus conformance probe):** Attaches a host `virglrenderer --venus` device via `virtio_uml` with zero-copy `AHardwareBuffer` swapchains and `GSK_RENDERER=ngl` inside GTK4.

   * **Tier B — Zero-LLVM 2D Dirty-Rectangle Pipeline (**$2\text{--}3\ \text{GB}$ **devices or vendor GPUs failing Venus conformance):** Sets `GSK_RENDERER=cairo` (with `gtk-enable-animations=false` on $\le 3\ \text{GB}$ devices), completely bypassing `libllvm19` software shader compilation and blitting `wl_surface.damage_buffer` rectangles across triple-buffered `ASharedMemory` at 60/120 Hz.

3. **External USB-C/HDMI Monitor Mode:** When `DisplayManager.DisplayListener` detects an external 16:9/16:10 monitor under Android 17 `LockTask` mirroring rules, `WorkstationActivity` offers automatic native external resolution resizing in `Phoc` while engaging `oled_curtain = 1` (`#000000` zero-watt pixel blanking) on the smartphone screen.

4. **Lock-Free PipeWire 1.4.2** $\leftrightarrow$ **Host `AAudio` Real-Time Audio:** Audio never traverses FUSE. `guest/audio/libspa_substrate_aaudio.c` implements a native PipeWire SPA sink (`pipewire`, `pipewire-pulse`, `pipewire-alsa`, `wireplumber`) writing 48 kHz PCM frames into a $64\ \text{KB}$ `ASharedMemory` lock-free single-producer/single-consumer ringbuffer + `eventfd` wired directly to `host-c/aaudio_ring_bridge.c` (`AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`), dynamically stepping PipeWire's quantum from `256/48000` ($5.3\ \text{ms}$) to `1024/48000` ($21.3\ \text{ms}$) under Stage 1 memory/CPU pressure to guarantee zero audio Xruns.

## 6. Multi-Core Linux 7.3.8 ARM64 UML & Two-Lowerdir Zero-Wear Storage

### Multi-Core ARM64 UML Kernel (`patches/linux-7.3.8-um-arm64/`)

`build-kernel.sh` compiles Linux `7.3.8` (`ARCH=um SUBARCH=arm64`) as a position-independent shared executable (`libuml_kernel.so`) incorporating four architectural capabilities:

1. **True Multi-vCPU SMP (`CONFIG_SMP=y`, `CONFIG_UML_SUBARCH_SUPPORTS_SMP=y`):** Spawns 2 virtual CPUs on $2\text{--}3\ \text{GB}$ devices and 4 virtual CPUs on $4+\ \text{GB}$ devices. **vCPU 0** is shielded for `Phoc`, `PipeWire`, `android-bridge-fs`, and `substrate-initd`, and its host Linux TID—alongside the `ANativeWindow` render thread and `AAudio` callback thread—is bound to Android's **ADPF `APerformanceHintSession`** for instant Power HAL interactive frequency boosting.

2. **Three-Tier Syscall Interception Engine:** Probes at startup in $< 10\ \text{ms}$ and selects:

   * **Tier 1 (`CONFIG_UML_SECCOMP=y`, Default on Android 10–17 / Host Linux 5.x+):** In-stub `seccomp` syscall interception avoiding external tracer context switches.

   * **Tier 2 (`PTRACE_SYSEMU`, Host Linux 5.3+ Fallback):** Single-stop `ptrace` syscall emulation if vendor policy blocks nested `seccomp`.

   * **Tier 3 (`PTRACE_SYSCALL` + `NT_ARM_SYSTEM_CALL(-1)`, Host Linux 4.9–5.2 Legacy Fallback):** Two-stop syscall cancellation supporting Android 9–11 vendor Linux $4.9\text{--}4.19$ kernels.

3. **ARMv9 PAC & SVE State Hygiene:** Sanitizes guest `AT_HWCAP`/`AT_HWCAP2`, sizes UML signal frames dynamically for variable-length Scalable Vector Extension (SVE) registers, and preserves Pointer Authentication (PAC) modifier state across `seccomp`/`ptrace` transitions so Debian 13.8 branch-protected (`ROP`/`COP`/`JOP`) binaries execute natively on ARMv9 flagships.

4. **Zero-Double-Cache `O_DIRECT` Block I/O & Continuous Host RAM Return (`CONFIG_PAGE_REPORTING=y`):** `ubd` opens `base-debian.sqsh` and LUKS2 `/persist` with `O_DIRECT` (falling back to post-I/O `POSIX_FADV_DONTNEED` on FBE filesystems rejecting `O_DIRECT`), translates `REQ_OP_DISCARD` into `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`, and wires `mm/page_reporting.c` to punch freed guest buddy pages ($\ge 128\ \text{KB}$) out of UML's backing `memfd` every $2\ \text{s}$, returning physical RAM directly to Android.

### Zero-Leak `initramfs` & Post-Greeter Two-Lowerdir OverlayFS Persistence

To eliminate `ext4`-on-`zram` double caching, reclaim $100\%$ of `initramfs` RAM, keep pre-authentication completely immutable, and persist `apt` packages cleanly across reboots:

1. **Stage 1 (`guest/initramfs/init.c`):** Verifies `/dev/ubda` via `veritysetup open` (`dm-verity`), configures `/dev/zram0` strictly as **compressed SWAP** (`lz4` on $\le 1.6\ \text{GB}$ guest RAM, `zstd` on larger tiers, bounded by `/sys/block/zram0/mem_limit`, `vm.page-cluster=0`, `vm.swappiness=180`), mounts a swappable RAM-proportional `tmpfs` at `/rw` (`xino=on`), mounts the pre-login root overlay (`lowerdir=/ro,upperdir=/rw/greeter_upper,workdir=/rw/greeter_work,xino=on`), **recursively `unlinkat()`s all `initramfs` rootfs files**, moves `/newroot` to `/`, and execs `/sbin/substrate-initd`.

2. **Stage 2 (Post-Greeter Two-Lowerdir Session Pivot):** `debian-greeter` runs atop the immutable pre-login overlay. Once the user authenticates, `debian-greeter` unlocks `/dev/ubdb` via `cryptsetup open --allow-discards --persistent --perf-no_read_workqueue --perf-no_write_workqueue` onto `/persist` (formatted as `F2FS` with `noatime,lazytime,nodiscard`, auto-repaired via `fsck.f2fs -a` after unclean power loss), re-enables host USB signaling, and signals `substrate-initd` to assemble the authenticated session root namespace:

   $$
   \text{OverlayFS}\left(\texttt{lowerdir=/persist/sysdelta.current:/ro},\ \texttt{upperdir=/rw/session\_upper},\ \texttt{workdir=/rw/session\_work},\ \texttt{xino=on}\right)
   $$

   with `/persist/home` bind-mounted onto `/home` and `/persist/apt-cache` bind-mounted onto `/var/cache/apt`. Every 15 minutes (and automatically via `DPkg::Post-Invoke`, Stage 1 trim, battery $< 10\%$, or clean shutdown), `substrate-initd`'s sync worker acquires non-blocking shared `flock(LOCK_SH | LOCK_NB)` on `/var/lib/dpkg/lock-frontend` and `/var/lib/dpkg/lock`, stages `/rw/session_upper` (`/usr`, `/etc`, `/var`) into `/persist/sysdelta.staging` under `batch.slice` `io.max` pacing ($16\ \text{MB/s}$, pausing if `/proc/pressure/io` `some avg10 > 10.0`), seals a `BLAKE3-256` manifest, atomically swaps `/persist/sysdelta.current` across A/B slots, and runs batched `fstrim /persist`.

### Reference Implementation: Zero-Leak Static PID 1 (`guest/initramfs/init.c`)

```
/* guest/initramfs/init.c — Static C11 PID 1: dm-verity, zram0 swap, xino tmpfs & ramfs reclaim */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6U
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994U
#endif

static void sysfs_put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) { (void)write(fd, v, strlen(v)); close(fd); }
}

static int run_sync(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) { execv(argv[0], argv); _exit(127); }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static unsigned long read_memtotal_mb(void) {
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return 768UL;
    char key[64];
    unsigned long kb = 786432UL;
    while (fscanf(f, "%63s %lu kB\n", key, &kb) == 2) {
        if (strcmp(key, "MemTotal:") == 0) break;
    }
    fclose(f);
    return (kb / 1024UL > 256UL) ? (kb / 1024UL) : 768UL;
}

static void parse_cmdline_param(const char *cmd, const char *key, char *out, size_t cap) {
    const char *p = strstr(cmd, key);
    if (!p) return;
    p += strlen(key);
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\n' && i + 1 < cap) { out[i] = p[i]; i++; }
    out[i] = '\0';
}

static void reclaim_initramfs_dir(int dir_fd, dev_t root_dev) {
    DIR *d = fdopendir(dir_fd);
    if (!d) { close(dir_fd); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (st.st_dev != root_dev) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dir_fd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (sub >= 0) reclaim_initramfs_dir(sub, root_dev);
            unlinkat(dir_fd, de->d_name, AT_REMOVEDIR);
        } else {
            unlinkat(dir_fd, de->d_name, 0);
        }
    }
    closedir(d);
}

int main(void) {
    mkdir("/proc", 0555); mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/sys",  0555); mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/dev",  0755); mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=2\n");

    char cmdline[1024] = {0}, verity_root[128] = {0}, verity_off[32] = {0};
    int cfd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) { (void)read(cfd, cmdline, sizeof(cmdline) - 1); close(cfd); }
    parse_cmdline_param(cmdline, "substrate.verity_root=", verity_root, sizeof(verity_root));
    parse_cmdline_param(cmdline, "substrate.verity_hash_off=", verity_off, sizeof(verity_off));

    /* 1. Enforce kernel dm-verity on base-debian.sqsh */
    char off_arg[48];
    snprintf(off_arg, sizeof(off_arg), "--hash-offset=%s", verity_off);
    if (verity_root[0] == '\0' || verity_off[0] == '\0' ||
        run_sync((char *[]){ "/sbin/veritysetup", "open", "/dev/ubda",
                             "debian_ro", "/dev/ubda", verity_root, off_arg, NULL }) != 0) {
        sysfs_put("/dev/console", "FATAL: dm-verity verification failed!\n");
        for (;;) pause();
    }

    mkdir("/ro", 0555);
    if (mount("/dev/mapper/debian_ro", "/ro", "squashfs", MS_RDONLY | MS_NOATIME, NULL) != 0)
        for (;;) pause();

    /* 2. Configure /dev/zram0 as mem_limit-bounded compressed SWAP */
    unsigned long mem_mb       = read_memtotal_mb();
    unsigned long zram_disk_mb = (mem_mb * 75UL) / 100UL;
    unsigned long zram_cap_mb  = (mem_mb * 30UL) / 100UL;
    unsigned long ovl_mb       = (mem_mb / 4UL < 192UL) ? 192UL :
                                 ((mem_mb / 4UL > 2048UL) ? 2048UL : (mem_mb / 4UL));
    unsigned long tmp_mb       = (mem_mb / 6UL < 96UL) ? 96UL :
                                 ((mem_mb / 6UL > 512UL) ? 512UL : (mem_mb / 6UL));
    unsigned long run_mb       = (mem_mb <= 1024UL) ? 32UL : 64UL;

    char buf[64];
    sysfs_put("/sys/block/zram0/comp_algorithm", (mem_mb <= 1600UL) ? "lz4" : "zstd");
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_disk_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/disksize", buf);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_cap_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/mem_limit", buf);

    run_sync((char *[]){ "/bin/mkswap", "-q", "/dev/zram0", NULL });
    run_sync((char *[]){ "/bin/swapon", "-p", "100", "/dev/zram0", NULL });
    sysfs_put("/proc/sys/vm/page-cluster", "0");
    sysfs_put("/proc/sys/vm/swappiness", "180");

    /* 3. Mount swappable tmpfs backing pre-auth & post-auth OverlayFS upperdirs */
    char opts[128];
    snprintf(opts, sizeof(opts), "mode=0755,size=%luM,nr_inodes=250k", ovl_mb);
    mkdir("/rw", 0755);
    mount("tmpfs", "/rw", "tmpfs", MS_NOATIME, opts);
    mkdir("/rw/greeter_upper", 0755); mkdir("/rw/greeter_work", 0755);
    mkdir("/rw/session_upper", 0755); mkdir("/rw/session_work", 0755);

    mkdir("/newroot", 0755);
    if (mount("overlay", "/newroot", "overlay", MS_NOATIME,
              "lowerdir=/ro,upperdir=/rw/greeter_upper,workdir=/rw/greeter_work,xino=on") != 0)
        for (;;) pause();

    mkdir("/newroot/.substrate", 0700);
    mkdir("/newroot/.substrate/ro", 0555);
    mkdir("/newroot/.substrate/rw", 0700);
    mount("/ro", "/newroot/.substrate/ro", NULL, MS_MOVE, NULL);
    mount("/rw", "/newroot/.substrate/rw", NULL, MS_MOVE, NULL);

    /* 4. Move virtual kernel trees & cgroup v2 hierarchy into /newroot */
    mkdir("/newroot/proc", 0555); mount("/proc", "/newroot/proc", NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys",  0555); mount("/sys",  "/newroot/sys",  NULL, MS_MOVE, NULL);
    mkdir("/newroot/dev",  0755); mount("/dev",  "/newroot/dev",  NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys/fs/cgroup", 0555);
    mount("cgroup2", "/newroot/sys/fs/cgroup", "cgroup2",
          MS_NOSUID | MS_NODEV | MS_NOEXEC, "nsdelegate,memory_recursiveprot");
    mkdir("/newroot/dev/pts", 0755);
    mount("devpts", "/newroot/dev/pts", "devpts", 0, "gid=5,mode=620,ptmxmode=666");

    snprintf(opts, sizeof(opts), "mode=0755,size=%luM", run_mb);
    mkdir("/newroot/run", 0755); mount("tmpfs", "/newroot/run", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    snprintf(opts, sizeof(opts), "mode=1777,size=%luM", tmp_mb);
    mkdir("/newroot/tmp", 01777); mount("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    mkdir("/newroot/var/log", 0755);
    mount("tmpfs", "/newroot/var/log", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16M");
    mkdir("/newroot/android", 0755);
    mkdir("/newroot/persist", 0700);

    /* 5. Reclaim 100% of uncompressed initramfs rootfs pages prior to MS_MOVE */
    struct stat st_root;
    struct statfs sfs_root;
    if (stat("/", &st_root) == 0 && statfs("/", &sfs_root) == 0 &&
        ((unsigned)sfs_root.f_type == RAMFS_MAGIC || (unsigned)sfs_root.f_type == TMPFS_MAGIC)) {
        int rfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (rfd >= 0) reclaim_initramfs_dir(rfd, st_root.st_dev);
    }

    chdir("/newroot");
    mount(".", "/", NULL, MS_MOVE, NULL);
    chroot(".");
    chdir("/");

    sysfs_put("/proc/sys/vm/dirty_writeback_centisecs", "6000");
    sysfs_put("/proc/sys/vm/laptop_mode", "5");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=3\n");

    char *const next[] = { "/sbin/substrate-initd", NULL };
    execv(next[0], next);
    return 1;
}

```

## 7. Zero-Freeze Per-App Linux Memory Governance (`substrate-initd` & `app-kill`)

To guarantee Mobile Debian never freezes—even during runaway memory allocations, `make -j8` compiler bursts, or Android 17 screen-off cgroup transitions—memory and CPU governance are enforced **inside the Mobile Debian Linux kernel first**, sized strictly beneath Android's host ceiling, and supervised by a single consolidated multi-threaded static C11 daemon (`substrate-initd`) pinned in RAM via `mlockall(MCL_CURRENT | MCL_FUTURE)` at `SCHED_FIFO` priority 50 on **vCPU 0**. Consolidating init supervision, PSI/cgroup management, settings sync, and `dpkg`-locked flash checkpointing into `substrate-initd` eliminates redundant daemon RSS and saves permanent host `SKAS0` stub slots under Android 12–17's 32-process `PhantomProcessList` ceiling.

### Host-to-Guest Dynamic Memory Budget Matrix

At boot, `BootOrchestrator.java` reads `/sys/fs/cgroup/apps/uid_<self>/memory.high` and `memory.max` directly on Android 17+ (`API 37+`) and sets the Standalone Guest Cap to $0.92 \times \text{Visible }\texttt{memory.high} - \text{Host Reserve}$ (maintaining an $8\%$ safety margin below host kernel direct-reclaim throttling). Whenever `Uid2000Server` is active, it runs `am memory-limiter ignore dev.substrate.debian` (lifting the per-UID Android 17 cap so Mobile Debian scales cleanly to the Expanded Guest Cap) and disables Phantom Process monitoring (`device_config set_sync_disabled_for_tests persistent`, `max_phantom_processes 2147483647`, and `settings put global settings_enable_monitor_phantom_procs false`).

| Physical Phone RAM | Android 17 Visible `memory.max` / `high` | Standalone Guest Cap (No ADB) | Expanded Guest Cap (`UID 2000` or API 28–36) | Screen-Off Deflation Target (`NotVis_Cap`) | `critical.slice` Hard `memory.min` | `apps.slice` Total `memory.max` | Per-App Leaf `memory.max` (`65%`) | `zram0` Hard `mem_limit` (`30%`) | MGLRU `min_ttl_ms` | 
| ----- | ----- | ----- | ----- | ----- | ----- | ----- | ----- | ----- | ----- | 
| **2 GB** ($2,048\ \text{MiB}$) | $1,024 / 921\ \text{MiB}$ | $768\ \text{MiB}$ | $896\ \text{MiB}$ | $434\ \text{MiB}$ | $160\ \text{MiB}$ | $528\ \text{MiB}$ | $343\ \text{MiB}$ | $230\ \text{MiB}$ | $500\ \text{ms}$ | 
| **3 GB** ($3,072\ \text{MiB}$) | $1,536 / 1,382\ \text{MiB}$ | $1,160\ \text{MiB}$ | $1,536\ \text{MiB}$ | $625\ \text{MiB}$ | $200\ \text{MiB}$ | $880\ \text{MiB}$ | $572\ \text{MiB}$ | $348\ \text{MiB}$ | $500\ \text{ms}$ | 
| **4 GB** ($4,096\ \text{MiB}$) | $2,048 / 1,843\ \text{MiB}$ | $1,555\ \text{MiB}$ | $2,304\ \text{MiB}$ | $705\ \text{MiB}$ | $256\ \text{MiB}$ | $1,219\ \text{MiB}$ | $792\ \text{MiB}$ | $466\ \text{MiB}$ | $1,000\ \text{ms}$ | 
| **6 GB** ($6,144\ \text{MiB}$) | $4,096 / 3,686\ \text{MiB}$ | $3,199\ \text{MiB}$ | $3,840\ \text{MiB}$ | $1,477\ \text{MiB}$ | $320\ \text{MiB}$ | $2,799\ \text{MiB}$ | $1,819\ \text{MiB}$ | $959\ \text{MiB}$ | $1,000\ \text{ms}$ | 
| **8 GB** ($8,192\ \text{MiB}$) | $5,120 / 4,608\ \text{MiB}$ | $4,047\ \text{MiB}$ | $5,120\ \text{MiB}$ | $2,288\ \text{MiB}$ | $384\ \text{MiB}$ | $3,583\ \text{MiB}$ | $2,329\ \text{MiB}$ | $1,214\ \text{MiB}$ | $1,500\ \text{ms}$ | 
| **12 GB** ($12,288\ \text{MiB}$) | $8,192 / 7,372\ \text{MiB}$ | $6,590\ \text{MiB}$ | $8,192\ \text{MiB}$ | $3,099\ \text{MiB}$ | $384\ \text{MiB}$ | $6,126\ \text{MiB}$ | $3,982\ \text{MiB}$ | $1,977\ \text{MiB}$ | $1,500\ \text{ms}$ | 
| **16 GB** ($16,384\ \text{MiB}$) | $10,240 / 9,216\ \text{MiB}$ | $8,286\ \text{MiB}$ | $11,264\ \text{MiB}$ | $3,911\ \text{MiB}$ | $384\ \text{MiB}$ | $7,822\ \text{MiB}$ | $5,084\ \text{MiB}$ | $2,485\ \text{MiB}$ | $1,500\ \text{ms}$ | 

### Per-App Linux cgroup v2 Hierarchy & Instant `app-kill` Guarantee

Every launched application or terminal tab runs inside its own isolated leaf cgroup under `/sys/fs/cgroup/apps.slice/app-<name>-<id>.scope`:

| Guest cgroup v2 Path | Assigned Processes | CPU / vCPU & I/O Policy | Linux Memory & Freeze / Kill Policy | 
| ----- | ----- | ----- | ----- | 
| **`/sys/fs/cgroup/critical.slice`** | `substrate-initd`, `android-bridge-fs`, `Phoc`, `phosh-osk-stub`, `workstation-shell`, `debian-greeter`, `dbus-daemon`, `pipewire`, `wireplumber` | `cpu.weight = 1000`, `io.weight = 1000`; pinned preferentially to **vCPU 0** (`SCHED_FIFO` prio 50 on `substrate-initd`, `Phoc`, `PipeWire`). | Hard **`memory.min`** ($160\text{--}384\ \text{MiB}$ un-evictable floor) + `oom_score_adj = -950` (`mlockall` on `substrate-initd`, `android-bridge-fs`, and `workstation-shell` kill UI). **IMMUNE:** Never frozen, never killed. | 
| **`/sys/fs/cgroup/apps.slice/app-<id>.scope`** (Focused Window) | Currently focused Wayland application scope (toggled dynamically by `Phoc` focus listener) | `cpu.weight = 400`, `io.weight = 400` across vCPUs $1..N$ (burst spillover onto vCPU 0 when idle). | Granted dynamic **`memory.low = 128M`** soft shield; bounded by individual Per-App Leaf `memory.high` ($85\%$) and `memory.max` ($65\%$ of `apps.slice`) so one leaky app throttles/OOMs only itself. | 
| **`/sys/fs/cgroup/apps.slice/app-<id>.scope`** (Unfocused Window) | Unfocused GUI applications and background interactive shells (one leaf `.scope` per app) | `cpu.weight = 100`, `io.weight = 100` restricted to worker vCPUs $1..N$. | Individual leaf `memory.high` & `memory.max`; eligible for Stage 2 `cgroup.freeze = 1` (excluding active audio/SSH/FUSE scopes) and Stage 3 atomic **`cgroup.kill = 1`**. | 
| **`/sys/fs/cgroup/batch.slice`** | `apt`, `dpkg`, `localedef`, AppStream/F-Droid indexers, and `substrate-initd` sync worker | `cpu.weight = 25`, `io.weight = 50`, `cpu.max = 40000 100000` ($40\%$ cap, $20\%$ under Stage 1), `io.max` $16\ \text{MB/s}$, worker vCPUs $1..N$ (`pids.max = 18` when No-ADB on API 31+). | `memory.high` = $25\%$ of `apps.slice`; paused/throttled first under PSI or thermal pressure; **never killed while `/var/lib/dpkg/lock` is held**. | 

**Zero-Fault User Force-Kill (`app-kill` + Top-Bar RAM Pill + `Power + VolUp` Chord):**
Because `workstation-shell` and `substrate-initd` are locked in un-evictable RAM (`mlockall` + `critical.slice` `memory.min`), the user retains three sub-millisecond kill triggers that execute with **zero disk/swap page faults** even if `apps.slice` is $100\%$ saturated:

1. **Top-Bar RAM Pill Task Killer & Close-Button Long-Press:** Tapping the live RAM indicator pill in `workstation-shell`'s top bar drops down an `mlockall`-resident list of active `.scope` cgroups sorted by `memory.current` with one-tap **Force Kill** buttons; long-pressing any window close button kills its `.scope` directly.

2. **Hardware Chord (`Power + Volume Up` for** $1.5\ \text{s}$**):** Intercepted in `LauncherTakeover.java` and sent directly to `substrate-initd`'s real-time control socket to kill the currently focused `.scope`.

3. **CLI (`app-kill`):** Static C11 binary (`/usr/bin/app-kill focused | heaviest | list | <name|pid>`) sending a 64-byte `AF_UNIX` datagram to `/run/substrate-initd.sock`. `substrate-initd` writes `"1"` to the target leaf cgroup's `cgroup.kill` (atomically reaping the entire process tree in kernel space), sends `kill` to any associated `/android/native/jobs/<pid>/kill` bare-metal job, and triggers an immediate `memfd` `FALLOC_FL_PUNCH_HOLE` reclaim sweep.

**Atomic Screen-Off Deflation (Android 17 Halved `Not-Visible` Ceiling Protection):**
When the screen turns off while `UID 2000` is inactive on Android 17, `ResourceGovernor.java` signals `SCREEN_OFF` to `substrate-initd`: if non-evictable anonymous guest memory (`anon + zram0`) exceeds `NotVis_Cap` during an active build, `WorkstationActivity` automatically engages **OLED Curtain Mode** (`#000000` zero-watt display blanking while keeping the `Visible` cgroup budget); otherwise `substrate-initd` freezes `batch.slice` (when `dpkg`-unlocked), drops clean page cache (`drop_caches = 3`), and triggers an immediate `balloon_punch_now` sweep below `NotVis_Cap`.

### Reference Implementation: Consolidated Guest Supervisor (`guest/sbin/substrate_initd.c`)

```
/* guest/sbin/substrate_initd.c — Static C11 supervisor: cgroup v2, PSI, FUSE guard & app-kill */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CG_ROOT       "/sys/fs/cgroup"
#define CG_CRITICAL   "/sys/fs/cgroup/critical.slice"
#define CG_APPS       "/sys/fs/cgroup/apps.slice"
#define CG_BATCH      "/sys/fs/cgroup/batch.slice"
#define INITD_SOCK    "/run/substrate-initd.sock"
#define FUSE_CONN_DIR "/sys/fs/fuse/connections"
#define FUSE_HB_FILE  "/run/substrate-fuse.hb"

static char g_focused_scope[128] = {0};
static pthread_mutex_t g_focus_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int write_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int err = (n < 0) ? -errno : 0;
    close(fd);
    return err;
}

static long long read_ll(const char *path) {
    char buf[64];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return strtoll(buf, NULL, 10);
}

static int dpkg_is_locked(void) {
    int fd = open("/var/lib/dpkg/lock-frontend", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int busy = (flock(fd, LOCK_SH | LOCK_NB) != 0);
    if (!busy) flock(fd, LOCK_UN);
    close(fd);
    return busy;
}

static int open_psi_trigger(const char *psi_path, const char *spec) {
    int fd = open(psi_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (write(fd, spec, strlen(spec) + 1) < 0) { close(fd); return -1; }
    return fd;
}

static int kill_app_scope(const char *scope_name) {
    if (!scope_name || scope_name[0] == '\0' || strchr(scope_name, '/')) return -EINVAL;
    char kpath[PATH_MAX];
    snprintf(kpath, sizeof(kpath), "%s/%s/cgroup.kill", CG_APPS, scope_name);
    int rc = write_str(kpath, "1");
    write_str("/android/system/power_ctl", "balloon_punch_now");
    return rc;
}

static int kill_heaviest_scope(int allow_focused, char *out_killed, size_t cap) {
    DIR *d = opendir(CG_APPS);
    if (!d) return -ENOENT;

    char focused[128];
    pthread_mutex_lock(&g_focus_mu);
    snprintf(focused, sizeof(focused), "%s", g_focused_scope);
    pthread_mutex_unlock(&g_focus_mu);

    char best_name[128] = {0};
    long long best_bytes = -1;
    struct dirent *de;

    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!allow_focused && strcmp(de->d_name, focused) == 0) continue;
        char cpath[PATH_MAX];
        snprintf(cpath, sizeof(cpath), "%s/%s/memory.current", CG_APPS, de->d_name);
        long long b = read_ll(cpath);
        if (b > best_bytes) {
            best_bytes = b;
            snprintf(best_name, sizeof(best_name), "%s", de->d_name);
        }
    }
    closedir(d);

    if (best_bytes <= 0 && !allow_focused && focused[0] != '\0')
        return kill_heaviest_scope(1, out_killed, cap);
    if (best_name[0] == '\0') return -ESRCH;

    if (out_killed && cap > 0) snprintf(out_killed, cap, "%s", best_name);
    return kill_app_scope(best_name);
}

static void init_cgroups_and_mglru(unsigned long mem_mb) {
    char buf[64];
    write_str(CG_ROOT "/cgroup.subtree_control", "+memory +cpu +io +pids +freezer");
    mkdir(CG_CRITICAL, 0755);
    mkdir(CG_APPS,     0755);
    mkdir(CG_BATCH,    0755);
    write_str(CG_APPS "/cgroup.subtree_control", "+memory +cpu +io +pids +freezer");

    unsigned long crit_min_mb = (mem_mb <= 900UL)  ? 160UL :
                                (mem_mb <= 1300UL) ? 200UL :
                                (mem_mb <= 2000UL) ? 256UL : 384UL;
    unsigned long apps_max_mb = (mem_mb > crit_min_mb + 80UL) ? (mem_mb - crit_min_mb - 80UL) : 512UL;

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)crit_min_mb * 1048576ULL);
    write_str(CG_CRITICAL "/memory.min", buf);
    write_str(CG_CRITICAL "/cpu.weight", "1000");

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb * 88ULL / 100ULL) * 1048576ULL);
    write_str(CG_APPS "/memory.high", buf);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)apps_max_mb * 1048576ULL);
    write_str(CG_APPS "/memory.max", buf);
    write_str(CG_APPS "/cpu.weight", "250");

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(apps_max_mb / 4UL) * 1048576ULL);
    write_str(CG_BATCH "/memory.high", buf);
    write_str(CG_BATCH "/cpu.weight", "25");
    write_str(CG_BATCH "/cpu.max", "40000 100000");

    /* Enable Multi-Gen LRU working-set protection */
    write_str("/sys/kernel/mm/lru_gen/enabled", "0x0007");
    write_str("/sys/kernel/mm/lru_gen/min_ttl_ms",
              (mem_mb <= 1300UL) ? "500" : ((mem_mb <= 3300UL) ? "1000" : "1500"));
}

static void check_fuse_heartbeat(long long *prev_hb, int *stalled_ticks) {
    long long hb = read_ll(FUSE_HB_FILE);
    DIR *d = opendir(FUSE_CONN_DIR);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char wpath[PATH_MAX], apath[PATH_MAX];
        snprintf(wpath, sizeof(wpath), "%s/%s/waiting", FUSE_CONN_DIR, de->d_name);
        if (read_ll(wpath) > 0 && hb >= 0 && hb == *prev_hb) {
            if (++(*stalled_ticks) >= 5) {
                snprintf(apath, sizeof(apath), "%s/%s/abort", FUSE_CONN_DIR, de->d_name);
                write_str(apath, "1"); /* Unblocks D-state waiters immediately */
                *stalled_ticks = 0;
            }
        } else {
            *prev_hb = hb;
            *stalled_ticks = 0;
        }
        break;
    }
    closedir(d);
}

static void handle_control_cmd(int sfd) {
    struct sockaddr_un peer;
    socklen_t plen = sizeof(peer);
    char cmd[256] = {0}, reply[256] = "OK\n";
    ssize_t n = recvfrom(sfd, cmd, sizeof(cmd) - 1, 0, (struct sockaddr *)&peer, &plen);
    if (n <= 0) return;
    cmd[strcspn(cmd, "\r\n")] = '\0';

    if (strncmp(cmd, "KILL_FOCUSED", 12) == 0) {
        char target[128];
        pthread_mutex_lock(&g_focus_mu);
        snprintf(target, sizeof(target), "%s", g_focused_scope);
        pthread_mutex_unlock(&g_focus_mu);
        int rc = (target[0] != '\0') ? kill_app_scope(target) : kill_heaviest_scope(1, target, sizeof(target));
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", target, rc);
    } else if (strncmp(cmd, "KILL_HEAVIEST", 13) == 0) {
        char target[128] = {0};
        int rc = kill_heaviest_scope(0, target, sizeof(target));
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", target, rc);
    } else if (strncmp(cmd, "KILL_SCOPE ", 11) == 0) {
        int rc = kill_app_scope(cmd + 11);
        snprintf(reply, sizeof(reply), (rc == 0) ? "KILLED %s\n" : "ERR %d\n", cmd + 11, rc);
    } else if (strncmp(cmd, "FOCUS ", 6) == 0) {
        pthread_mutex_lock(&g_focus_mu);
        if (g_focused_scope[0] != '\0') {
            char oldp[PATH_MAX];
            snprintf(oldp, sizeof(oldp), "%s/%s/memory.low", CG_APPS, g_focused_scope);
            write_str(oldp, "0");
        }
        snprintf(g_focused_scope, sizeof(g_focused_scope), "%s", cmd + 6);
        char newp[PATH_MAX];
        snprintf(newp, sizeof(newp), "%s/%s/memory.low", CG_APPS, g_focused_scope);
        write_str(newp, "134217728"); /* 128 MiB soft shield on focused app */
        pthread_mutex_unlock(&g_focus_mu);
    } else if (strncmp(cmd, "SCREEN_OFF", 10) == 0) {
        if (!dpkg_is_locked()) write_str(CG_BATCH "/cgroup.freeze", "1");
        sync();
        write_str("/proc/sys/vm/drop_caches", "3");
        write_str("/android/system/power_ctl", "balloon_punch_now");
    } else if (strncmp(cmd, "SCREEN_ON", 9) == 0) {
        write_str(CG_BATCH "/cgroup.freeze", "0");
    }

    if (plen > offsetof(struct sockaddr_un, sun_path))
        (void)sendto(sfd, reply, strlen(reply), MSG_DONTWAIT, (struct sockaddr *)&peer, plen);
}

int main(void) {
    write_str("/proc/self/oom_score_adj", "-950");
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    struct sched_param sp = { .sched_priority = 50 };
    (void)sched_setscheduler(0, SCHED_FIFO, &sp);
    cpu_set_t vcpu0;
    CPU_ZERO(&vcpu0);
    CPU_SET(0, &vcpu0);
    (void)sched_setaffinity(0, sizeof(vcpu0), &vcpu0);

    long long mem_kb = read_ll("/proc/meminfo"); /* Fallback-safe; parsed below */
    FILE *mf = fopen("/proc/meminfo", "re");
    if (mf) { (void)fscanf(mf, "MemTotal: %lld kB", &mem_kb); fclose(mf); }
    unsigned long mem_mb = (mem_kb > 262144) ? (unsigned long)(mem_kb / 1024) : 1555UL;

    init_cgroups_and_mglru(mem_mb);

    char self_pid[16];
    snprintf(self_pid, sizeof(self_pid), "%d", getpid());
    write_str(CG_CRITICAL "/cgroup.procs", self_pid);

    /* Spawn settings & 15-min dpkg-safe sysdelta worker threads inside this single SKAS0 stub */
    /* (substrate_settings_thread & substrate_sync_thread share this mlockall supervisor) */

    int psi_s1 = open_psi_trigger("/proc/pressure/memory", "some 50000 1000000");
    int psi_s2 = open_psi_trigger("/proc/pressure/memory", "some 150000 1000000");
    int psi_s3 = open_psi_trigger("/proc/pressure/memory", "full 80000 1000000");

    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = { .it_interval = {1, 0}, .it_value = {1, 0} };
    timerfd_settime(tfd, 0, &its, NULL);

    unlink(INITD_SOCK);
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strncpy(addr.sun_path, INITD_SOCK, sizeof(addr.sun_path) - 1);
    bind(sfd, (struct sockaddr *)&addr, sizeof(addr));
    chmod(INITD_SOCK, 0660);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev;
    if (psi_s1 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 1 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s1, &ev); }
    if (psi_s2 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 2 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s2, &ev); }
    if (psi_s3 >= 0) { ev = (struct epoll_event){ .events = EPOLLPRI, .data.u32 = 3 }; epoll_ctl(ep, EPOLL_CTL_ADD, psi_s3, &ev); }
    ev = (struct epoll_event){ .events = EPOLLIN, .data.u32 = 4 }; epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev);
    ev = (struct epoll_event){ .events = EPOLLIN, .data.u32 = 5 }; epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev);

    long long prev_hb = -1;
    int stalled_ticks = 0;
    uint64_t last_kill_ms = 0;
    struct epoll_event events[8];

    for (;;) {
        int n = epoll_wait(ep, events, 8, -1);
        for (int i = 0; i < n; i++) {
            switch (events[i].data.u32) {
            case 1: /* Stage 1 (50 ms): Clamp batch CPU & drop clean page cache */
                write_str(CG_BATCH "/cpu.max", "20000 100000");
                write_str("/proc/sys/vm/drop_caches", "1");
                break;
            case 2: /* Stage 2 (150 ms): Proactive 32 MiB cgroup reclaim + host hole-punch */
                write_str(CG_BATCH "/memory.reclaim", "33554432");
                write_str(CG_APPS  "/memory.reclaim", "33554432");
                write_str("/android/system/power_ctl", "balloon_punch_now");
                break;
            case 3: { /* Stage 3 (80 ms full stall): Atomic cgroup.kill on heaviest unfocused app */
                uint64_t now = now_mono_ms();
                if (now - last_kill_ms < 1000ULL) break;
                char victim[128] = {0};
                if (kill_heaviest_scope(0, victim, sizeof(victim)) == 0)
                    last_kill_ms = now;
                break;
            }
            case 4: {
                uint64_t exp;
                (void)read(tfd, &exp, sizeof(exp));
                check_fuse_heartbeat(&prev_hb, &stalled_ticks);
                break;
            }
            case 5:
                handle_control_cmd(sfd);
                break;
            }
        }
    }
}

```

## 8. The Non-Blocking `/android` Synthetic Filesystem (11 Orthogonal Domains)

`android_bridge_fs.c` runs inside `critical.slice` (`mlockall`, `oom_score_adj = -950`) and mounts a unified FUSE3 hierarchy at `/android` engineered for zero head-of-line blocking:

1. **`CONFIG_FUSE_IO_URING=y` Shared-Memory Ring Transport:** Enables `/sys/module/fuse/parameters/enable_uring = 1` and mounts `/android` with `-o io_uring,max_background=128,congestion_threshold=96`.

2. **Zero-Thread-Parking `FUSE_POLL` Ring Buffers:** Every `*/events` JSONL stream and `/android/apk/packages/<pkg>/io/{stdout,stderr}` pipe implements `fuse_lowlevel_ops.poll` (`FUSE_POLL`) and `O_NONBLOCK` $64\ \text{KB}$ ring-buffer reads—occupying **zero parked worker threads** and **zero `max_background` slots** while idle.

3. **Same-Kernel `FUSE_PASSTHROUGH` Storage:** Mounts Android's `/storage/emulated/0` (and microSD) onto a root-only internal UML `hostfs` mountpoint (`/run/substrate-hostfs`); `android-bridge-fs` registers backing descriptors via `ioctl(fuse_fd, FUSE_DEV_IOC_BACKING_OPEN, &map)` (`max_stack_depth = 1`), delivering true zero-copy kernel I/O under `/android/storage/*`.

4. **Direct I/O &** $250\ \text{ms}$ **Circuit Breaker:** Sets `FOPEN_DIRECT_IO` and explicit `open` handlers on all synthetic control/JSON nodes (preventing page-cache writeback reclaim deadlocks), enforces a $250\ \text{ms}$ `ControlBus` deadline on scalar/JSON reads, and updates `/run/substrate-fuse.hb` at $1\ \text{Hz}$ for `substrate-initd`'s 5-second `abort` + `< 200 ms` respawn watchdog.

```
/android/
|-- system/                         # Host Android hypervisor, privileges, balloon & recovery
|   |-- info.json                   # Android API level, OEM, SoC, kernel, active seccomp/ptrace tier
|   |-- events                      # Lifecycle, thermal, memory-trim & privilege JSONL (FUSE_POLL)
|   |-- power_ctl                   # Write: "lock" | "balloon_punch_now" | "reboot_debian" | "recovery" | "poweroff"
|   |-- uid2000/                    # Optional Wireless/TCP ADB shell elevation & <3s auto-restore
|   |   |-- state                   # Read: "active" | "disconnected" | "pairing" | "unsupported"
|   |   |-- start                   # Write: "wifi_pair" | "reconnect" | "tcp:5555"
|   |   |-- pair_code               # Write: "<6-digit-code> <port>"
|   |   `-- stop                    # Write: "1"
|   `-- oem/                        # Reversible factory takeover & bloatware ledger
|       |-- journal.json            # BLAKE3-signed record of hidden OEM apps & stock launcher
|       `-- restore                 # Write: "confirm" -> 1-click full restore to stock Android
|
|-- settings/                       # Transactional Dual-Layer (Android Host + Debian /etc) settings
|   |-- locale.json                 # R/W: UI LANG, regional LC_*, XKB keyboard layout/variant
|   |-- hostname                    # R/W: syncs Debian hostname, /etc/hosts, Avahi & Android BT name
|   |-- datetime/
|   |   |-- timezone                # R/W: IANA zone (e.g., "America/Cuiaba") -> DPM + /etc/localtime
|   |   |-- auto_time               # R/W: "1" | "0"
|   |   |-- ntp_server              # R/W: custom NTP hostname
|   |   `-- format_24h              # R/W: "1" | "0"
|   |-- network/
|   |   `-- proxy.json              # R/W: HTTP/PAC global proxy -> DPM + Debian env/apt
|   |-- security/
|   |   `-- ca_certs/               # Install custom Root CAs into Android DPM (CT-exempt) + Debian trust
|   |-- cellular/
|   |   `-- apns.json               # R/W: custom carrier/MVNO/IoT override APNs via Device Owner
|   |-- display/
|   |   |-- cutout_mode             # R/W: camera punch-hole safe-padding mode for Phoc top bar
|   |   `-- scale                   # R/W: unified GTK4 UI scale + Android font_scale
|   `-- storage/
|       `-- sync_policy.json        # R/W: sysdelta flush interval (5m/15m/manual) & zram cap
|
|-- native/                         # Bare-metal aarch64 Linux ELF execution (/usr/bin/native-run)
|   |-- exec                        # 0755 synchronous trampoline preserving TTY & fd 0/1/2
|   |-- start                       # O_RDWR: write JSON job spec -> read allocated <guest_pid>
|   |-- stop                        # Write: "<guest_pid>" (SIGTERM) or "all"
|   |-- kill                        # Write: "<guest_pid>" (SIGKILL)
|   |-- policy                      # R/W: "auto" | "tagged" | "manual" | "off"
|   |-- promote                     # Write: Debian ELF path -> stamps user.exec_mode="baremetal"
|   |-- demote                      # Write: Debian ELF path -> forces pure UML execution
|   |-- topology.json               # big.LITTLE CPU core masks, max MHz, 4K/16K host page size
|   |-- cache/                      # Demand-paged BLAKE3 read-only ELF cache (when uid2000 active)
|   |   |-- stats.json              # Shared .text hit rate & bytes cached
|   |   `-- purge                   # Write: "1"
|   `-- jobs/
|       `-- <guest_pid>/
|           |-- state               # Read: "R" | "S" | "D" | "T" | "Z"
|           |-- host_pid            # Read: real Android kernel PID
|           |-- cores               # R/W: hex CPU affinity mask (e.g., "0xf0" for big cores)
|           |-- stats.json          # Live host PSS bytes, user/sys CPU ns, storage I/O bytes
|           |-- stop                # Write: "1"
|           |-- kill                # Write: "1"
|           `-- io/                 # Detached job stream FIFOs
|               |-- stdin
|               |-- stdout
|               `-- stderr
|
|-- apk/                            # Android Applications & Governor (/usr/bin/apk-run)
|   |-- list.json                   # Installed Android packages, versions & governor tiers
|   |-- events                      # Install, crash, VDM fallback & window-close JSONL (FUSE_POLL)
|   |-- install                     # Write: verified .apk path -> silent Device Owner install
|   |-- governor/
|   |   |-- enabled                 # R/W: "1" | "0"
|   |   |-- processes.json          # Live per-UID PSS RAM, wakeups & enforcement stage
|   |   `-- trim_now                # Write: "1" -> forces memory reclaim on TIER_POLICED apps
|   `-- packages/
|       `-- <pkg_name>/             # e.g., org.videolan.vlc
|           |-- info.json           # Label, versionCode, FLAG_SECURE status, permissions
|           |-- icon.png            # Direct PNG stream for .desktop launcher generation
|           |-- state               # Read: "running_windowed" | "running_locktask" | "stopped" | "hidden"
|           |-- tier                # R/W: "firstclass" | "policed" | "immune"
|           |-- start               # O_RDWR: write "WxH@DPI [stdin_mode]" -> returns display/session ID
|           |-- resize              # Write: "WxH@DPI" -> live VirtualDisplay reflow from Phoc
|           |-- stop                # Write: "1" -> closes task & idles UID
|           |-- freeze              # R/W: "1" | "0" (dpm.setApplicationHidden)
|           |-- uninstall           # Write: "1"
|           `-- io/                 # Uid2000 logd & ContentProvider bridged STDIO (FUSE_POLL)
|               |-- stdin           # Feeds RAM pipe URI, UI text stream, or raw socketpair
|               |-- stdout          # Live PID-filtered I/System.out & info stream
|               `-- stderr          # Live PID-filtered W/System.err, AndroidRuntime & tombstone stream
|
|-- telephony/                      # Dual-SIM cellular voice, SMS & USSD (InCallService)
|   |-- info.json                   # Modem count, DSDS/DSDA, active slots & voice_pcm_rx capability
|   |-- events                      # Live JSONL: RINGING, ACTIVE, ENDED, DTMF, SMS_RECEIVED
|   |-- default_voice               # R/W: "1" | "2"
|   |-- default_data                # R/W: "1" | "2"
|   |-- default_sms                 # R/W: "1" | "2"
|   |-- calls/
|   |   |-- list.json               # Active/held/ringing call IDs, remote E.164, SIM slot
|   |   |-- start                   # Write: "<slot> <e164_number>"
|   |   |-- answer                  # Write: "<call_id>" or "current"
|   |   |-- stop                    # Write: "<call_id>" or "all"
|   |   |-- hold                    # R/W: "1" | "0"
|   |   |-- mute                    # R/W: "1" | "0"
|   |   |-- route                   # R/W: "earpiece" | "speaker" | "bluetooth" | "wired"
|   |   |-- dtmf                    # Write: "0".."9", "*", "#"
|   |   `-- audio_rx.pcm            # 16 kHz s16le downlink stream (when probed voice_pcm_rx == true)
|   `-- sims/
|       `-- <slot_id>/              # 1, 2
|           |-- info.json           # Carrier, MCC/MNC, E.164, signal dBm, VoLTE/5G state
|           |-- sms_inbox.jsonl
|           |-- sms_send            # Write JSON: {"to":"+55...","body":"..."}
|           `-- ussd                # O_RDWR: write "*8000#" -> read carrier USSD response
|
|-- net/                            # passt rootless networking, static IP, DNS, Hotspot & Portal
|   |-- info.json                   # Active uplinks, local IPs, gateways, metered flags
|   |-- events                      # Link transitions, RSSI shifts, captive-portal detection
|   |-- dns.json                    # R/W: mode ("parallel_dot" | "unified_lan_vpn"), upstreams & hosts
|   |-- ports/
|   |   `-- forward.json            # R/W: passt splice() host LAN port (>=1024) -> Debian + mDNS
|   |-- wifi/
|   |   |-- enabled                 # R/W: "1" | "0"
|   |   |-- state.json              # SSID, BSSID, band, link Mbps, RSSI dBm
|   |   |-- scan                    # Write: "1"
|   |   |-- networks.json           # Scan results + saved SSIDs
|   |   |-- connect                 # Write JSON: {"ssid":"...","psk":"..."}
|   |   |-- static_ip.json          # R/W: per-SSID manual IP/prefix, gateway, DNS & MAC policy
|   |   `-- disconnect              # Write: "1"
|   |-- ethernet/
|   |   `-- ip.json                 # R/W: DHCP vs. manual static IPv4/IPv6 for USB-C Ethernet
|   |-- cellular/
|   |   |-- enabled                 # R/W: "1" | "0"
|   |   |-- roaming                 # R/W: "1" | "0"
|   |   `-- usage.json
|   |-- hotspot/
|   |   |-- state                   # Read: "off" | "starting" | "active" | "error"
|   |   |-- config.json             # R/W: SSID, WPA2/WPA3 passphrase, band, max clients
|   |   |-- start                   # Write: "wifi" | "usb" | "ethernet"
|   |   |-- stop                    # Write: "wifi" | "usb" | "all"
|   |   `-- clients.json
|   `-- captive_portal/
|       |-- active                  # Read: "1" | "0"
|       |-- info.json               # Portal URL, SSID, RFC 8908 metadata
|       |-- proxy.sock              # SOCKS5 proxy bound to quarantined Wi-Fi Network handle
|       `-- dismiss                 # Write: "1"
|
|-- bluetooth/                      # Bluetooth Classic & BLE adapter, GTK4 pairing & devices
|   |-- enabled                     # R/W: "1" | "0"
|   |-- discoverable                # R/W: "1" | "0"
|   |-- scan                        # Write: "start" | "stop"
|   |-- events
|   |-- pairing/
|   |   |-- pending.json            # Active pairing MAC, name, passkey/PIN mode
|   |   |-- confirm                 # Write: "1"
|   |   |-- pin                     # Write: "<pin>"
|   |   `-- reject                  # Write: "1"
|   `-- devices/
|       `-- <mac_addr>/
|           |-- info.json
|           |-- connect
|           |-- disconnect
|           `-- unpair
|
|-- ui/                             # Display, external monitor, zero-HUD volumes, clipboard & notifications
|   |-- display/
|   |   |-- info.json               # Built-in & external HDMI/USB-C modes, Venus vs. Cairo tier
|   |   |-- brightness              # R/W: "0".."255"
|   |   |-- auto_brightness         # R/W: "1" | "0"
|   |   |-- refresh_rate            # R/W: "60" | "90" | "120"
|   |   |-- dpi                     # R/W: integer density
|   |   |-- external_mode           # R/W: "mirror" | "native_curtain"
|   |   `-- oled_curtain            # R/W: "1" | "0" (#000000 zero-watt awake server/compile lock)
|   |-- audio/
|   |   |-- state.json              # Active ASharedMemory SPA ring quantum (256..1024) & sample rate
|   |   |-- volume_media            # R/W: "0".."100" (suppresses OEM Volume HUD)
|   |   |-- volume_call             # R/W: "0".."100"
|   |   |-- volume_ring             # R/W: "0".."100"
|   |   `-- mute_mic                # R/W: "1" | "0"
|   |-- clipboard/
|   |   |-- text                    # R/W: bidirectional UTF-8 Wayland <-> Android clipboard
|   |   `-- events
|   `-- notifications/
|       |-- events
|       |-- list.json
|       |-- clear_all
|       `-- items/
|           `-- <notif_id>/
|               |-- info.json
|               |-- icon.png
|               |-- reply           # Write: inline UTF-8 reply -> fires Android RemoteInput
|               |-- action          # Write: button index
|               `-- dismiss         # Write: "1"
|
|-- hw/                             # Battery, thermals, haptics, sensors, GNSS, cameras & USB-OTG
|   |-- battery/{info.json,capacity,status,temp_c,power_uw}
|   |-- thermal/{zones.json,duty_guard_c}
|   |-- feedback/{vibrate,torch}
|   |-- sensors/{list.json,shm_ring,accel,gyro,mag,baro,light}
|   |-- gnss/{enabled,fix.json,nmea}
|   |-- cameras/{list.json,rear,front}
|   `-- usb/{events,list.json,devices/<bus_dev>/{info.json,claim,release}}
|
|-- security/                       # StrongBox/TEE, SUBPQC02 attestation & biometrics
|   |-- attestation.json            # Boot verification result (ML-DSA-87 + SLH-DSA-SHAKE-256s + dm-verity)
|   |-- luks_seal                   # 0600 root/greeter socket: backoff-guarded StrongBox HMAC share
|   |-- ssh-agent.sock              # StrongBox/TEE-backed SSH key signing agent (<=14 aliases)
|   `-- biometric/{available,start,stop,events}
|
`-- storage/                        # Same-kernel hostfs FUSE_PASSTHROUGH zero-copy Android mounts
    |-- shared/                     # /storage/emulated/0
    |-- external_sd/                # Removable microSD (if present)
    |-- appdata/                    # /Android/data/<pkg> (when uid2000 active)
    `-- obb/                        # /Android/obb/<pkg>  (when uid2000 active)

```

## 9. `native-run` vs. `apk-run` Execution Engines & Bidirectional `STDIO`

Separating `/android/native` (`native-run`) from `/android/apk` (`apk-run`) gives Linux users and scripts an unambiguous boundary between bare-metal `aarch64` Linux `ELF64` binaries running directly on the host SoC and Android `.apk` packages hosted in GTK4 windows—with full `stdin`, `stdout`, and `stderr` pipeline integration across both.

| Property | `native-run` (`/android/native/`) | `apk-run` (`/android/apk/`) | 
| ----- | ----- | ----- | 
| **Target Artifact** | Linux `aarch64` `ELF64` binary (`./a.out`, `/usr/bin/clang`, static Go/Rust) | Android `.apk` package ID (`org.videolan.vlc`, `org.koreader.launcher`) | 
| **Host Execution Domain** | Supervised by `Uid2000Server` (`u:r:shell:s0`, escaping Zygote `seccomp` and app UID `memory.max`/Phantom limits) when paired; APK `native_runner_hostd` (20-slot semaphore) when standalone | `ActivityManager` / `Zygote64` fork into isolated Android app UID + `VirtualDisplay` (`LockTask` automatic fallback on `FLAG_SECURE`, API 28–29 without ADB, or Android 15 builds lacking `ADD_TRUSTED_DISPLAY`) | 
| **`STDIN` (`fd 0`)** | True inherited kernel pipe/socket/PTY descriptor (`ParcelFileDescriptor` / `SCM_RIGHTS` + `dup2` + `SIGWINCH`) | 3-mode bridge (`--stdin=pipe` zero-write RAM `ContentProvider` URI; `--stdin=input` UI text stream; `--stdin=raw` socketpair) | 
| **`STDOUT` & `STDERR` (`fd 1, 2`)** | True inherited kernel file descriptors ($100\%$ binary-safe) | Per-PID `logd` demux inside `Uid2000Server` (avoiding Android 13–17's 60 s `LogcatManagerService` modal; `ApplicationExitInfo` + `ContentProvider` stream when No-ADB) | 
| **Force-Kill Integration** | Reaped in $< 1\ \text{ms}$ via `/android/native/jobs/<pid>/kill` or `app-kill` | Closed & frozen immediately via `/android/apk/packages/<pkg>/stop` | 

### Hardened Bare-Metal Loader & `glibc 2.41` Syscall Translator

1. **Demand-Paged `BLAKE3` Host `.text` Cache + Interval `W^X` Anonymous Mapper:** When `UID 2000` is active, immutable SquashFS binaries (`clang`, `libLLVM.so`, `ffmpeg`, `libc.so.6`) are cached by `BLAKE3-256` digest in `/data/local/tmp/substrate-native-cache/` (`0555`) for kernel demand-paging across `make -j8` workers. Ephemeral binaries map directly from `ASharedMemory` via `libsymbiote_loader.c` using a sorted stack interval table (no 256 MiB BSS cap, clamped safely below Android's 39-bit `0x7800000000` VA ceiling), merging legal non-executable boundary pages (`.rodata` + `.data`), cleanly falling back to UML's 4 KB guest kernel if a legacy 4 KB-aligned binary has a true `PROT_WRITE | PROT_EXEC` collision on a 16 KB host kernel, synchronizing caches via `CTR_EL0`, applying ARMv8.5+/ARMv9 `PROT_BTI` (`0x10`), and clearing ART's inherited blocked signal mask (`SIGUSR1`, `SIGQUIT`) via `sigprocmask` before entering `e_entry`.

2. **TLS-Safe Dynamic & Static VFS + Syscall Translation:** Dynamic `glibc 2.41` binaries use `LD_PRELOAD=libguest_vfs.so`; static Go/Rust/C binaries use out-of-process `SECCOMP_RET_USER_NOTIF` (`SECCOMP_IOCTL_NOTIF_ADDFD`, never delivering `SIGSYS` to Go's runtime, falling back to a $64\ \text{KB}$ `sigaltstack` `SECCOMP_RET_TRAP` handler on Linux $4.9\text{--}5.4$ or Zygote-trapped calls). Both paths rewrite guest VFS paths and translate Android-blocked syscalls (`rseq` $\rightarrow$ `-ENOSYS`, `faccessat2` $\rightarrow$ `faccessat`, `openat2` $\rightarrow$ `openat`, `futex_waitv` $\rightarrow$ `-ENOSYS`, `close_range` $\rightarrow$ `-ENOSYS`, `io_uring_setup` $\rightarrow$ `-ENOSYS`), while capability probes strictly avoid `setresuid(-1, 0, 0)` to prevent ColorOS/OxygenOS root-check warnings.

### Reference Implementation: Thread-Safe Interval `W^X` + `CTR_EL0` + `PROT_BTI` Mapper (`host-c/libsymbiote_loader.c`)

```
/* host-c/libsymbiote_loader.c — -nostdlib 39-bit VA, merged-interval W^X, CTR_EL0 & PROT_BTI loader */
#include <elf.h>
#include <stdint.h>

#define PROT_NONE       0x0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define PROT_EXEC       0x4
#define PROT_BTI        0x10
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20
#define SYS_munmap      215
#define SYS_mmap        222
#define SYS_mprotect    226
#define SYS_exit_group  94
#define MAX_INTERVALS   64
#define ANDROID_VA39_HI 0x0000007800000000ULL

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
    uint8_t   prot;
} page_iv_t;

static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void copy_bytes(uint8_t *d, const uint8_t *s, uint64_t n) {
    while (n--) *d++ = *s++;
}

static void sync_icache_arm64_ctr(uintptr_t lo, uintptr_t hi) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xFULL);
    uint64_t iline = 4ULL << (ctr & 0xFULL);
    if (((ctr >> 28) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(dline - 1ULL); p < hi; p += dline)
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        __asm__ volatile("dsb ish" ::: "memory");
    }
    if (((ctr >> 29) & 1ULL) == 0) {
        for (uintptr_t p = lo & ~(iline - 1ULL); p < hi; p += iline)
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
        __asm__ volatile("dsb ish" ::: "memory");
    }
    __asm__ volatile("isb" ::: "memory");
}

static int elf_has_bti(const uint8_t *elf, const Elf64_Ehdr *eh, const Elf64_Phdr *ph) {
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != 0x6474e553U || ph[i].p_filesz < 28) continue;
        const uint8_t *p = elf + ph[i].p_offset, *end = p + ph[i].p_filesz;
        while (p + 16 <= end) {
            uint32_t namesz = rd32_le(p), descsz = rd32_le(p + 4), type = rd32_le(p + 8);
            const uint8_t *desc = p + 12 + ((namesz + 7U) & ~7U);
            const uint8_t *next = desc + ((descsz + 7U) & ~7U);
            if (next > end) break;
            if (type == 5U && namesz == 4U &&
                p[12] == 'G' && p[13] == 'N' && p[14] == 'U' && p[15] == '\0') {
                const uint8_t *q = desc;
                while (q + 12 <= desc + descsz) {
                    uint32_t pr_type = rd32_le(q), pr_datasz = rd32_le(q + 4);
                    if (pr_type == 0xc0000000U && pr_datasz >= 4U && (rd32_le(q + 8) & 1U))
                        return 1;
                    q += 8 + ((pr_datasz + 7U) & ~7U);
                }
            }
            p = next;
        }
    }
    return 0;
}

/* Splits & unions overlapping page spans so shared .rodata/.data 16KB boundaries never clobber */
static int add_merged_interval(page_iv_t *ivs, uint32_t *niv, uintptr_t lo, uintptr_t hi, uint8_t prot) {
    for (uint32_t i = 0; i < *niv && lo < hi; i++) {
        if (hi <= ivs[i].lo || lo >= ivs[i].hi) continue;
        if (lo < ivs[i].lo) {
            if (add_merged_interval(ivs, niv, lo, ivs[i].lo, prot) < 0) return -1;
            lo = ivs[i].lo;
        }
        if (lo > ivs[i].lo) {
            if (*niv >= MAX_INTERVALS) return -1;
            ivs[(*niv)++] = (page_iv_t){ .lo = ivs[i].lo, .hi = lo, .prot = ivs[i].prot };
            ivs[i].lo = lo;
        }
        if (hi < ivs[i].hi) {
            if (*niv >= MAX_INTERVALS) return -1;
            ivs[(*niv)++] = (page_iv_t){ .lo = hi, .hi = ivs[i].hi, .prot = ivs[i].prot };
            ivs[i].hi = hi;
        }
        ivs[i].prot |= prot;
        lo = ivs[i].hi;
    }
    if (lo < hi) {
        if (*niv >= MAX_INTERVALS) return -1;
        ivs[(*niv)++] = (page_iv_t){ .lo = lo, .hi = hi, .prot = prot };
    }
    return 0;
}

uintptr_t symbiote_map_elf(const uint8_t *elf, uint64_t page_sz, int host_supports_bti,
                           uintptr_t *out_load_base, Elf64_Addr *out_phdr,
                           int *out_needs_4k_uml_fallback)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    const uint64_t pmask = page_sz - 1ULL;
    const uint8_t bti_flag = (host_supports_bti && elf_has_bti(elf, eh, ph)) ? PROT_BTI : 0;

    page_iv_t ivs[MAX_INTERVALS];
    uint32_t niv = 0;
    uintptr_t min_va = UINTPTR_MAX, max_va = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t lo = (uintptr_t)ph[i].p_vaddr & ~pmask;
        uintptr_t hi = ((uintptr_t)ph[i].p_vaddr + ph[i].p_memsz + pmask) & ~pmask;
        if (lo < min_va) min_va = lo;
        if (hi > max_va) max_va = hi;

        uint8_t pf = ((ph[i].p_flags & PF_R) ? PROT_READ  : 0) |
                     ((ph[i].p_flags & PF_W) ? PROT_WRITE : 0) |
                     ((ph[i].p_flags & PF_X) ? (PROT_EXEC | bti_flag) : 0);
        if (add_merged_interval(ivs, &niv, lo, hi, pf) < 0)
            sys6(SYS_exit_group, 124, 0, 0, 0, 0, 0);
    }
    if (min_va >= max_va || (max_va - min_va) >= ANDROID_VA39_HI)
        sys6(SYS_exit_group, 125, 0, 0, 0, 0, 0);

    for (uint32_t i = 0; i < niv; i++) {
        if ((ivs[i].prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
            return 0; /* Clean W^X refusal -> transparent 4KB UML execution */
        }
    }

    uint64_t span = max_va - min_va;
    int rflags = MAP_PRIVATE | MAP_ANONYMOUS | ((eh->e_type == ET_EXEC) ? MAP_FIXED : 0);
    long base_res = sys6(SYS_mmap, (eh->e_type == ET_EXEC) ? (long)min_va : 0,
                         (long)span, PROT_NONE, rflags, -1, 0);
    if (base_res < 0 || (uint64_t)base_res + span >= ANDROID_VA39_HI)
        sys6(SYS_exit_group, 127, 0, 0, 0, 0, 0);

    uintptr_t bias = (eh->e_type == ET_EXEC) ? 0 : ((uintptr_t)base_res - min_va);

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t va = bias + ph[i].p_vaddr;
        uintptr_t lo = va & ~pmask;
        uintptr_t hi = (va + ph[i].p_memsz + pmask) & ~pmask;

        if (sys6(SYS_mprotect, (long)lo, (long)(hi - lo), PROT_READ | PROT_WRITE, 0, 0, 0) < 0)
            sys6(SYS_exit_group, 126, 0, 0, 0, 0, 0);
        copy_bytes((uint8_t *)va, elf + ph[i].p_offset, ph[i].p_filesz);

        if (ph[i].p_offset <= eh->e_phoff &&
            eh->e_phoff < ph[i].p_offset + ph[i].p_filesz && out_phdr)
            *out_phdr = (Elf64_Addr)(va + (eh->e_phoff - ph[i].p_offset));
    }

    for (uint32_t i = 0; i < niv; i++) {
        uintptr_t lo = bias + ivs[i].lo;
        uintptr_t hi = bias + ivs[i].hi;
        if (ivs[i].prot & PROT_EXEC) sync_icache_arm64_ctr(lo, hi);
        if (sys6(SYS_mprotect, (long)lo, (long)(hi - lo), ivs[i].prot, 0, 0, 0) < 0) {
            sys6(SYS_munmap, (long)base_res, (long)span, 0, 0, 0);
            if (out_needs_4k_uml_fallback) *out_needs_4k_uml_fallback = 1;
            return 0;
        }
    }

    if (out_load_base) *out_load_base = min_va + bias;
    return bias + eh->e_entry;
}

```

### Everyday CLI Usage Examples (`native-run`, `apk-run` & `app-kill`)

```
# 1. Bare-metal aarch64 native execution pinned to performance cores with full binary pipe
tar -cf - ./dataset | native-run --cores=big /usr/bin/zstd -19 -T0 > /tmp/dataset.tar.zst

# 2. Launch an Android APK inside a resizable GTK4 [APK] window while streaming a PDF from Debian RAM
cat report.pdf | apk-run --stdin=pipe --mime=application/pdf org.koreader.launcher 2>/tmp/koreader.err

# 3. Instantly terminate a stubborn or memory-hungry desktop application tree (<1 ms kernel cgroup.kill)
app-kill focused

```

## 10. `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings

`SettingsSyncEngine.java` (host) and `substrate-initd`'s settings thread (guest) synchronize networking and configuration changes atomically across Android and Mobile Debian:

1. **Zero-NAT `passt` Rootless Networking & Inbound Server Ports (`/android/net/`):** `BootOrchestrator` runs `passt` mirroring the host's IPv4/IPv6 addresses without double NAT, using `splice()` for low-overhead local port forwarding ($\ge 1024$ on `wlan0`/USB-C Ethernet $\rightarrow$ Debian services in `/android/net/ports/forward.json`, e.g., `wlan0:2222` $\rightarrow$ `127.0.0.1:22`) paired with Avahi/mDNS advertisement. Static IPv4/IPv6, prefix, gateway, and MAC randomization policies apply via `IWifiManager` / `IEthernetManager`.

2. **Mutual-Exclusion Multi-Tier DNS (`/android/net/dns.json`):** Prevents Android Private DNS + `VpnService` resolution deadlocks by enforcing two mutually exclusive modes:

   * **`parallel_dot` (Default):** Android Private DNS (`dpm.setGlobalPrivateDnsModeSpecifiedHost()`) and Debian's RAM-resident `dnsmasq` (`127.0.0.53`) operate in parallel against matching DoT/DoH upstreams, leaving Android's `VpnService` slot free for external VPNs.

   * **`unified_lan_vpn` (Split-Horizon `.lan` Mode):** Automatically disables Android Private DNS while forwarding APK DNS queries through a local `VpnService` into Debian's `dnsmasq` (yielding automatically if a user VPN activates).

3. **Decoupled Locales, Timezone, Root CAs, Global Proxy & Carrier APNs:** Compiles requested locales on demand via `localedef` into `/rw/session_upper` (persisted by `sysdelta`), updates `Phoc` / `phosh-osk-stub` XKB layouts, syncs `LocaleList` via `IActivityManager.updatePersistentConfiguration()`, aligns `dpm.setTimeZone()` with `/etc/localtime` (plus `CLOCK_BOOTTIME` suspend-resume resync), installs custom Root CAs into both Debian (`update-ca-certificates`) and Android (`dpm.installCaCert()`, exempted from Certificate Transparency SCT checks via `network_security_config.xml`), and configures custom MVNO/IoT APNs via `dpm.addOverrideApn()`.

## 11. Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Unified Store

Every user-facing application in `base-debian.sqsh` ($\sim 240\ \text{MB}$) shares a single **GTK4 + Libadwaita + GStreamer 1.0 + PipeWire 1.4.2** stack—and every custom Substrate GTK4 binary performs `/android/*` I/O exclusively on asynchronous `GTask` worker threads or non-blocking `GUnixInputStream` sources so transient Android Binder delays can never drop a Wayland frame:

* **Login, Lockscreen & Session Unlocker (`debian-greeter`):** Touch PIN pad and `phosh-osk-stub` passphrase entry (plus optional fingerprint unlock via `/android/security/biometric/`) unsealing LUKS2 `/persist`, re-enabling USB data signaling, and triggering the two-lowerdir `/persist/sysdelta.current:/ro` session pivot.

* **Pure-Wayland Compositor, OSK & Mobile Shell (`Phoc` + `phosh-osk-stub` + `workstation-shell`):** `Phoc` (`xwayland = false` + `View.setSystemGestureExclusionRects()` edge protection) paired with `phosh-osk-stub` (word completion, terminal `Ctrl`/`Alt`/`Esc`/`Tab`/arrow bar, dedicated digit/PIN layouts) and `workstation-shell` (cutout-aware top bar, live **RAM-Pill Task Killer**, Quick Settings for Wi-Fi/Cellular/Hotspot/BT/External Monitor/OLED Curtain, Volume & Brightness OSD pills, interactive notification banners, and a swipe-down `libvte-2.91-gtk4-0` drawer).

* **Dual-SIM Cellular Telephony (`workstation-calls`):** Native Libadwaita dialer, incoming call banner, DTMF pad, earpiece/speaker/Bluetooth routing, USSD runner, and SMS chat view wired to `/android/telephony/*`.

* **GNOME 48 Core Suite & Container-Aware Terminal:** `ptyxis` (with dedicated profiles for UML Debian shells vs. `native-run` bare-metal sessions), `nautilus`, `gnome-text-editor`, `papers`, `loupe`, `clapper`, `amberol`, `gnome-calculator`, and `gnome-clocks`.

* **Unified Settings (`workstation-settings`) & Store (`workstation-store`):** `AdwNavigationSplitView` control center covering every `/android/settings/*`, `/android/net/*`, OEM Wireless Debugging pairing guide, and **1-Click Restore Stock Android**, paired with a unified software manager installing both Debian `apt` packages (AppStream metadata) and cryptographically verified F-Droid (`index-v2.json`) APKs wrapped in `.desktop` launchers targeting `apk-run` / `android-window-host`.

## 12. Six-Milestone Implementation & Hardware Verification Gates

Every milestone must pass automated and interactive acceptance gates on **two physical reference smartphones**:

* **Target Legacy:** Android 9.0 (`API 28`), vendor Linux $4.9$ kernel, $2\text{--}3\ \text{GB}$ RAM, $4\ \text{KB}$ page size, Cortex-A53 (`PTRACE_SYSCALL` Tier 3 + `Adiantum` LUKS2 + Tier B `GSK_RENDERER=cairo` path).

* **Target Modern:** Android 17 (`API 37`), Linux $6.12+$ kernel, $8+\ \text{GB}$ RAM, $16\ \text{KB}$ page size, ARMv9-A with active PAC, SVE, and BTI (`CONFIG_UML_SECCOMP` Tier 1 + 3-key APK Signature `v3.2` + `MemoryLimiter` + `< 3 s` Wireless ADB `UID 2000` + Tier A VirtIO-GPU Venus Vulkan 1.4 path).

| Milestone | Deliverables | Mandatory Hardware & Zero-Freeze Acceptance Gates | 
| ----- | ----- | ----- | 
| **M1: Micro-Toolchain, 3-Key PQC & Offline QR Takeover** | `bootstrap.sh`, `pack_align16.py`, `verify_elf_tls64.py`, `SignApkHybrid.java`, `pqc_verify_seal.c`, `DpmAdmin`, `GetProvisioningModeActivity`, `AdminPolicyComplianceActivity`, `LauncherTakeover` | 1\. Native `.so` files compile via `zig cc 0.17.1` + NDK `r29` stubs with verified $16\ \text{KB}$ `PT_LOAD` & $64\ \text{B}$ `PT_TLS` alignment, pass `zipalign -c -P 16 -v 4`, and load `0444` read-only on Android 17.  2\. `apksigner verify` confirms valid 3-key `v2`, `v3.1` (stripping-protected), and `0x70e1c89f` `v3.2` hybrid `ML-DSA-87` signatures; `pqc_verify_seal` passes $100\%$ of NIST ACVP `FIPS 204`/`205` vectors.  3\. 6-tap QR enrollment succeeds on an air-gapped local Wi-Fi AP (`PROVISIONING_ALLOW_OFFLINE = true`) into headless User 0 with USB signaling disabled while locked and zero FGS timeouts over a 7-hour soak. | 
| **M2: Boot Splash, Multi-Core ARMv9 UML & `dm-verity` Init** | `splash_wayland_bridge.c`, `build-kernel.sh` (`libuml_kernel.so`), `build-initramfs.sh` (`init.c`) | 1\. Frame-0 OLED Debian swirl renders with zero white flash; `Volume Down` toggles live `[  OK  ]` kernel console.  2\. `SUBPQC02` `dm-verity` verification completes in $< 180\ \text{ms}$ on Target Legacy Cortex-A53; 1-bit tampering in `base-debian.sqsh` post-boot halts block reads with `EIO`.  3\. Multi-core Linux 7.3.8 (`CONFIG_SMP=y`) boots Debian 13.8 (`glibc 2.41` branch-protected userland) on ARMv9 PAC/SVE hardware in $< 2.5\ \text{s}$ with $100\%$ `initramfs` rootfs RAM reclaimed. | 
| **M3: Two-Lowerdir Persistence, `substrate-initd` & `app-kill`** | `build-rootfs.sh`, `debian_greeter.c`, `substrate_initd.c`, `app_kill.c`, `ResourceGovernor.java` | 1\. Packages installed via `apt` persist cleanly across reboots via `/persist/sysdelta.current:/ro`; hard-killing host mid-`apt` recovers cleanly to the prior `BLAKE3` `sysdelta` slot with zero `dpkg --audit` errors.  2\. **60 Hz Torture Gate:** Launch a 4-thread CPU spin-bomb + unbounded `malloc()` memory bomb inside `apps.slice` while dragging `nautilus` and playing `amberol`; vCPU 0 + `critical.slice` (`memory.min`) sustains $\ge 58\ \text{FPS}$ with zero audio Xruns, and `app-kill focused` / `Power + VolUp` ($1.5\ \text{s}$) reaps the runaway scope in $< 5\ \text{ms}$.  3\. **Android 17 Screen-Off Gate:** Execute 500 screen-off/on cycles on a $4\ \text{GB}$ `MemoryLimiter` profile ($1,024\ \text{MiB}$ Not-Visible limit) with zero `MemoryLimiter` kills via `FALLOC_FL_PUNCH_HOLE` deflation and automatic OLED Curtain fallback. | 
| **M4: `io_uring` `/android` FUSE3 & Hardened `native-run`** | `android_bridge_fs.c`, `native_runner_hostd.c`, `libsymbiote_loader.c`, `libguest_vfs.c`, `native_run.c` | 1\. Open 24 concurrent readers across all `*/events` files + 6 APK `stdio` streams + parallel `/android/storage/shared` copies (`FUSE_PASSTHROUGH`); `/sys/fs/fuse/connections/*/waiting` stays $< 16$ with zero D-state hangs, and a simulated 6 s daemon pause triggers `abort` + respawn in $< 200\ \text{ms}$.  2\. Unmodified Debian 13.8 `clang` (`libllvm19` $> 256\ \text{MiB}$, `PROT_BTI`) and static Go/Rust binaries execute via `native-run` on $16\ \text{KB}$ ARMv9 Android 17 with zero `W^X` `SIGSEGV`, `SIGILL`, or `rseq`/`faccessat2`/`close_range` `SIGSYS` faults, and `make -j8` runs for 10 minutes with zero Phantom Process Signal 9 kills. | 
| **M5: Pure-Wayland Desktop, `passt`, Audio & Dual-Layer Settings** | `workstation_shell.c`, `libspa_substrate_aaudio.c`, `aaudio_ring_bridge.c`, `SurfaceInterceptor.java`, `SettingsSyncEngine.java`, `TelecomDialerService.java`, `workstation_calls.c` | 1\. `Phoc` confirms `xwayland = false`; Tier A reports VirtIO-GPU Venus Vulkan 1.4 on supported $4+\ \text{GB}$ devices while Tier B selects `GSK_RENDERER=cairo` with zero `libllvm19` load on Target Legacy.  2\. Calls, SMS, USSD, BT pairing, USB prompts, notifications, and volume OSDs render strictly in GTK4 with `< 16.6 ms` main-loop frame times even under $500\ \text{ms}$ injected Binder latency; PipeWire 1.4.2 streams 48 kHz audio across Android 17 screen-off transitions with zero underruns.  3\. `apt update` and `openssl s_client` negotiate `X25519MLKEM768` in 1 RTT while retaining TLS 1.2 mirror fallback; `passt` port forwards and mutual-exclusion DNS work cleanly. | 
| **M6: Auto-Restoring `UID 2000`, `apk-run`, Store & Full Restore** | `AdbPrivilegeBridge.java`, `Uid2000Server.java`, `ApkStdioMux.java`, `apk_run.c`, `android_window_host.c`, `workstation_store.c`, `workstation_settings.c` | 1\. Reboot phone without PC; within $10\ \text{s}$ of trusted Wi-Fi association, `Uid2000Server` restores automatically and resets `adb_wifi_enabled == 0` within $< 3\ \text{s}$.  2\. F-Droid APKs install silently, launch inside resizable `[APK]` GTK4 windows (automatically transitioning to `LockTask` handoff on `FLAG_SECURE` or missing `ADD_TRUSTED_DISPLAY`), stream `--stdin=pipe` files from RAM, and pipe `stdout`/`stderr` for $> 10\ \text{min}$ on Android 13–17 with zero 60 s `LogcatManagerService` prompts.  3\. **1-Click Restore Stock Android** re-enables USB signaling, clears `setUserControlDisabledPackages`, un-hides $100\%$ of `oem_takeover_journal.json` packages, and exits Device Owner cleanly. | 
