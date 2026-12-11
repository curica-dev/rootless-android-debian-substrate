# SUBSTRATE-MD-1.0 (`rootless-android-debian-substrate`)

**Zero-root userspace substrate and deterministic build system that transforms locked-bootloader `aarch64` Android smartphones into native Mobile Debian 13.8 ("Trixie" `arm64`, `glibc 2.41`) workstations immediately after a factory reset and 6-tap Welcome screen QR scan.**

`SUBSTRATE-MD-1.0` (`dev.substrate.debian`, `version_name = 1.0.0`, `version_code = 10000`) runs unmodified Debian `13.8` inside a multi-core Linux `7.3.8` User-Mode Linux (`ARCH=um SUBARCH=arm64`) kernel hosted inside a single Device Owner APK—preserving Android Verified Boot (AVB), StrongBox/KeyMint hardware security, Dual-SIM cellular voice/data, and 1-click reversibility without unlocking the bootloader or flashing system partitions.

---

## 1. Specification Baseline Summary

| Attribute | Authoritative Value |
| :--- | :--- |
| **Document / Architecture ID** | `SUBSTRATE-MD-1.0` |
| **Device Owner Package** | `dev.substrate.debian` (`version_name = "1.0.0"`, `version_code = 10000`, `min_sdk = 28`, `target_sdk = 37`) |
| **Target Hardware Envelope** | Locked-bootloader `aarch64` smartphones; `2 GB`–`16+ GB` RAM; `4 KB` & `16 KB` host page sizes; ARMv8.0-A through ARMv9-A (PAC/SVE/BTI) |
| **Supported Host Android OS** | Android 9.0 Pie (`API 28`) through Android 17 QPR2 (`API 37.2`) |
| **Guest OS & Kernel Baseline** | Mobile Debian `13.8` ("Trixie" `arm64`, `glibc 2.41`) + Multi-Core Linux `7.3.8` UML (`ARCH=um SUBARCH=arm64`, `libuml_kernel.so`) |
| **Desktop & Audio Stack** | `Phoc` Pure-Wayland (`xwayland = false`) + `phosh-osk-stub` + Pure GTK4/Libadwaita (`workstation-*`), PipeWire `1.4.2` <-> `AAudio` |
| **Crypto & Verified Boot** | `SUBPQC02` (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`, `SHA-256` `dm-verity` + `BLAKE3-256`, `initramfs` `SHA3-512`), `Argon2id` + StrongBox LUKS2, 3-key APK `v3.2` (`0x70e1c89f`) |
| **Zero-Sudo Build Toolchain** | `< 120 MB` in `.toolchain/`: Zig `0.17.1`, Android NDK `r29` (`API 28`), `aapt2 9.5.1-16666295`, `r8 9.3.28`, `apksig 9.5.0`, JDK `24+` |

> [!TIP]
> **Online Installation (Public 6-Tap QR Portal):** Open **[https://curica-dev.github.io/rootless-android-debian-substrate/](https://curica-dev.github.io/rootless-android-debian-substrate/)** (with Full-Screen Scan Mode, SHA-256 verification, and Air-Gapped LAN Helper) or download pre-built assets from the [**`v1.0.0-rc1` GitHub Release**](https://github.com/curica-dev/rootless-android-debian-substrate/releases/tag/v1.0.0-rc1). Scan [`docs/substrate-qr.png`](docs/substrate-qr.png) after tapping a factory-reset Android Welcome screen **6 times** and joining Wi-Fi.

---

## 2. Five Non-Negotiable Zero-Root Guarantees

1. **Locked Bootloader & Intact AVB / Host `dm-verity`:** The bootloader remains locked; Android Verified Boot (AVB) and host `dm-verity` remain 100% intact.
2. **Immutable System Partitions:** `/system`, `/vendor`, `/product`, and `boot` partitions are never modified or reflashed.
3. **Confined `/data` Footprint:** All guest rootfs images, encrypted LUKS2 persistence containers, and runtime state remain strictly inside `/data` within the single-APK Device Owner boundary of `dev.substrate.debian` (plus `/data/local/tmp/substrate-native-cache/` when optional `UID 2000` elevation is enabled).
4. **Complete OEM Surface Replacement:** Every stock OEM visual surface—launcher, lockscreen, status bar, navigation bar, volume/brightness HUD, power menu, incoming call UI, Bluetooth pairing dialog, USB attachment prompt, and notification shade—is intercepted at the Android framework boundary and replaced by `Phoc` Pure-Wayland (`xwayland = false`) + Pure GTK4/Libadwaita surfaces.
5. **Guaranteed Reversibility:** Stock Android can be restored at any time via **1-Click Restore Stock Android** (`oem_takeover_journal.json` replay + `clearDeviceOwnerApp()`) or a standard Android Factory Data Reset.

---

## 3. Four-Layer Architecture (`L0`–`L3`) & Operating Modes

### Layer Stack (`L0`–`L3`)

```text
+-----------------------------------------------------------------------------------+
| L3: Mobile Debian 13.8 ("Trixie" arm64, glibc 2.41) + Linux 7.3.8 UML             |
|     ARCH=um SUBARCH=arm64 | Phoc (xwayland=false) | GTK4/Libadwaita Desktop       |
|     PipeWire 1.4.2 SPA | substrate-initd | android-bridge-fs (io_uring FUSE3)     |
|     native-run | apk-run | app-kill | Two-Lowerdir OverlayFS + A/B sysdelta       |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | 250 ms ControlBus / ASharedMemory / hostfs
                                        v
+-----------------------------------------------------------------------------------+
| L2: Substrate Bridge (dev.substrate.debian + Optional Uid2000Server)              |
|     Frame-0 OLED Splash | SUBPQC02 Verifier | StrongBox+Argon2id LUKS2 Unseal     |
|     ResourceGovernor / ADPF | passt | AAudio Bridge | libsymbiote_loader          |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | Android Framework & Hardware APIs
                                        v
+-----------------------------------------------------------------------------------+
| L1: Stock Android OS (Headless Credential-Free User 0, Device Owner)              |
|     LockTaskMode (NONE) | SubstrateAdminService | SubstrateMediaService (WIU FGS) |
|     TelecomDialerService (InCallService) | SurfaceInterceptor                     |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | Kernel / HAL Drivers
                                        v
+-----------------------------------------------------------------------------------+
| L0: Physical Device (Locked-Bootloader ARM64 SoC)                                 |
|     ARMv8.0-A..ARMv9-A (PAC/SVE/BTI) | GPU | UFS/eMMC | Dual-SIM Modem | StrongBox|
+-----------------------------------------------------------------------------------+
```

### Standalone Device Owner Mode vs. Optional `UID 2000` Elevation

| Capability / Constraint | Standalone Device Owner Mode (Zero ADB) | Optional `UID 2000` (`com.android.shell`) Elevation |
| :--- | :--- | :--- |
| **Activation & Pairing** | 100% functional immediately after 6-tap Welcome QR scan across Android `9`–`17` (`API 28`–`37.2`). | Paired once on-device via GTK4 6-digit Wireless Debugging wizard (`API 30`–`37`, TLS 1.3 + Ed25519 SPAKE2) or `TCP:5555` fallback (`API 28`–`29`). |
| **Reboot Persistence & Exposure** | No ADB daemon or shell broker active. | Automatically reconnects in `< 10 s` after trusted Wi-Fi association on reboot while immediately locking `adb_wifi_enabled = 0` in `< 3 s` (`AdbPrivilegeBridge.java`). |
| **Memory & Process Limits** | Reads host cgroup `memory.high` (`host_headroom_ratio = 0.92`); engages `OLED Curtain` if `anon + zram0 > NotVis_Cap`; caps bare-metal ELFs at `max_native_no_adb = 20` (`native_runner_hostd.c`) under Android's 32-process Phantom limit. | Runs `am memory-limiter ignore dev.substrate.debian` and disarms `PhantomProcessList` limits (`max_phantom_processes 2147483647`), unlocking expanded guest RAM and unbounded worker concurrency. |
| **Bare-Metal ELF `.text` Sharing** | Maps ephemeral ELFs per process via `ASharedMemory` + `libsymbiote_loader.so`. | Materializes immutable SquashFS ELFs & `.so` objects by `BLAKE3-256` digest in `/data/local/tmp/substrate-native-cache/` (`0555`) for demand-paged shared `.text` pages. |
| **APK STDIO & Storage Scope** | `ApplicationExitInfo` + `ContentProvider` pipe fallback; `/storage/emulated/0` + removable media via `hostfs`. | Per-PID `logd` `stdout`/`stderr` demux (`ApkStdioMux.java`, avoiding `60 s` `LogcatManagerService` prompts) and `/Android/{data,obb}` passthrough. |
| **Storage Encryption** | `/persist` (`F2FS`) encrypted via StrongBox `HMAC-SHA256` + `Argon2id` LUKS2 (`AES-256-XTS` / `Adiantum`). | Identical StrongBox + `Argon2id` LUKS2 sealing and zero-public-key-trapdoor guarantees. |

---

## 4. Core Subsystem Highlights

### Post-Quantum Verified Boot & StrongBox Persistence
- **`SUBPQC02` Dual-Signed Manifest ([`host-c/substrate_pqc.h`](host-c/substrate_pqc.h), [`host-c/pqc_verify_seal.c`](host-c/pqc_verify_seal.c)):** Boot verification checks the `initramfs.cpio.zst` `SHA3-512` digest, enforces StrongBox MAC anti-rollback epochs (`build_epoch_utc >= min_strongbox_epoch_utc`), and validates dual independent NIST post-quantum signatures—lattice **`ML-DSA-87` (`FIPS 204`)** and stateless hash-based **`SLH-DSA-SHAKE-256s` (`FIPS 205`)**—under domain context `SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1` across the `160 B` manifest header carrying both the `dm-verity` `SHA-256` root and orthogonal `BLAKE3-256` Merkle root (`verity_block_bytes = 4096`).
- **`dm-verity` SquashFS Root Image:** `base-debian.sqsh` is compressed with `zstd` level `15` (`128 KB` blocks, `4 KB`-aligned) with an appended `SHA-256` `dm-verity` hash tree enforced per page by the UML kernel (`EIO` on any post-boot tampering).
- **StrongBox + `Argon2id` LUKS2 `/persist`:** [`host-c/pqc_verify_seal.c`](host-c/pqc_verify_seal.c) combines RAM-tiered `Argon2id` (`t = 3`, `p = 2`, `m = 16 / 32 / 64 MiB` for `<= 2300` / `<= 3400` / `> 3400 MB` RAM) with a hardware KeyMint/StrongBox `HMAC-SHA256` share via `HKDF-SHA512` to derive the `64 B` LUKS2 `AES-256-XTS` (ARMv8-CE) or `Adiantum` (non-CE Cortex-A53) master key, guarded by persisted exponential backoff (`0, 0, 0, 30, 60, 300 s`) and `max_keystore_aliases = 16`.
- **3-Key Hybrid APK Signing ([`tools/SignApkHybrid.java`](tools/SignApkHybrid.java)):** Signs `mobile-debian.apk` with Scheme `v2` + `v3` + `v3.1` (`legacy_k0` ECDSA P-384) and Android 17 Hybrid Scheme `v3.2` (`0x70e1c89f`, `4096 B` padded) carrying proof-of-rotation lineage (`legacy_k0` -> `hybrid_ec_k1` + `hybrid_pqc_k1`) and dual `SHA384withECDSA` + `ML-DSA-87` signatures.

### Multi-Core ARM64 UML, Memory Governance & Atomic Persistence
- **Linux `7.3.8` ARM64 UML ([`patches/linux-7.3.8-um-arm64/`](patches/linux-7.3.8-um-arm64/)):** Built as a `16 KB`-aligned shared executable (`libuml_kernel.so`) supporting `2` vCPUs (`2–3 GB` RAM) or `4` vCPUs (`4+ GB` RAM), ADPF `APerformanceHintSession` vCPU 0 RT shielding, a `< 10 ms` 3-tier syscall probe (`CONFIG_UML_SECCOMP` -> `PTRACE_SYSEMU` -> `PTRACE_SYSCALL` + `NT_ARM_SYSTEM_CALL(-1)`), dynamic ARMv9 SVE/PAC signal frames and `AT_HWCAP` hygiene, `O_DIRECT` `ubd` block I/O, and `2 s` `FALLOC_FL_PUNCH_HOLE` (`>= 128 KB`) `memfd` page reporting (`page_report_sec = 2`).
- **Consolidated Supervisor ([`guest/sbin/substrate_initd.c`](guest/sbin/substrate_initd.c)):** Single `mlockall()`'d static `musl` PID-2 process pinned on vCPU 0 managing cgroup v2 slices (`critical.slice`, `apps.slice`, `batch.slice`, `per_app_max_ratio = 0.65`), MGLRU (`0x0007`), `zram0` swap (`lz4` `<= 1600 MiB`, `zstd` `> 1600 MiB`), and a 3-stage `epoll(EPOLLPRI)` PSI ladder (`50 ms` `some` warning, `150 ms` `some` reclaim/freeze, `80 ms` `full` surgical leaf `cgroup.kill`).
- **Two-Lowerdir `OverlayFS` & Atomic `sysdelta`:** Stage 1 ([`guest/initramfs/init.c`](guest/initramfs/init.c)) verifies `dm-verity`, initializes `zram0`, and reclaims 100% of `initramfs` pages via `unlinkat()` before execing `substrate-initd`. Post-login, `debian-greeter` pivots to a two-lowerdir `OverlayFS` (`lowerdir=/persist/sysdelta.current:/ro`) backed by atomic A/B `sysdelta` slots (`sysdelta.a` / `sysdelta.b`) synced with `BLAKE3-256` verification, `16 MB/s` `batch.slice` pacing, `flock(LOCK_SH|LOCK_NB)` `dpkg` lock awareness, and a `DPkg::Post-Invoke` hook (`/etc/apt/apt.conf.d/99-substrate-sync`).

### Frame-0 Boot, Two-Tier Wayland Graphics & Lock-Free Audio
- **Frame-0 OLED Boot Splash ([`host-c/splash_wayland_bridge.c`](host-c/splash_wayland_bridge.c)):** `WorkstationActivity` boots with `@style/Theme.MobileDebian.Boot` (`#000000` OLED background + [`res/drawable/splash_debian_swirl.xml`](res/drawable/splash_debian_swirl.xml)), driving a vsync-paced (`60`/`90`/`120 Hz`) `#D70A53` progress bar across `SUBSTRATE_STAGE=1..5`, toggling a live `[  OK  ]` diagnostic console on **Volume Down**, and cross-fading in `150 ms` into `Phoc` + `debian-greeter`.
- **Two-Tier Adaptive Wayland Pipeline:** **Tier A** (`4+ GB` RAM + Vulkan `1.1+` / `virglrenderer --venus` probe pass) uses VirtIO-GPU Venus Vulkan `1.4` + zero-copy `AHardwareBuffer` swapchains (`GSK_RENDERER=ngl`); **Tier B** (`2–3 GB` RAM or fallback) uses a zero-LLVM triple-buffered `ASharedMemory` dirty-rectangle `wl_surface.damage_buffer` blit pipeline (`GSK_RENDERER=cairo`, zero `libllvm19` RSS).
- **USB-C/HDMI External Display & OLED Curtain:** External DisplayPort/HDMI monitors default to `native_curtain` (resizing `Phoc` natively to monitor dimensions while blanking the phone display to `#000000` `oled_curtain = 1`), with live `mirror` toggling.
- **Lock-Free Audio ([`guest/audio/libspa_substrate_aaudio.c`](guest/audio/libspa_substrate_aaudio.c), [`host-c/aaudio_ring_bridge.c`](host-c/aaudio_ring_bridge.c)):** PipeWire `1.4.2` SPA sink streams `48 kHz` stereo `S16_LE` directly into host `AAudio` `LOW_LATENCY` over a `64 KB` (`65536 B`) dual-cacheline SPSC `ASharedMemory` ringbuffer + `eventfd` with dynamic `256` (`5.3 ms`) <-> `1024` (`21.3 ms`) PSI quantum stepping.

### 11-Domain `/android` `io_uring` FUSE3 Bridge & Hybrid Execution
- **`android-bridge-fs` ([`guest/fuse/android_bridge_fs.c`](guest/fuse/android_bridge_fs.c)):** Self-contained static C11 FUSE3 daemon exposing all 11 domains (`system`, `settings`, `native`, `apk`, `telephony`, `net`, `bluetooth`, `ui`, `hw`, `security`, `storage`) over `CONFIG_FUSE_IO_URING=y`, using `FUSE_POLL` `64 KB` rings (zero parked threads), `hostfs` `FUSE_PASSTHROUGH` (`max_stack_depth = 1`) on `/android/storage/*`, `FOPEN_DIRECT_IO`, a `250 ms` `ControlBus` RPC deadline (`fuse_rpc_timeout_ms = 250`), and a `5 s` `/run/substrate-fuse.hb` stall abort (`fuse_stall_abort_sec = 5`) with `< 200 ms` respawn.
- **`native-run` Bare-Metal Engine ([`guest/cli/native_run.c`](guest/cli/native_run.c), [`host-c/native_runner_hostd.c`](host-c/native_runner_hostd.c), [`host-c/libsymbiote_loader.c`](host-c/libsymbiote_loader.c)):** Executes standard `aarch64` `ELF64` binaries natively on the host SoC via `-nostdlib` interval `W^X` mapping below Android's 39-bit VA limit (`0x7800000000`), `CTR_EL0` cache coherency, `PROT_BTI`, `seccomp_unotify` + [`guest/runner/libguest_vfs.c`](guest/runner/libguest_vfs.c) `LD_PRELOAD` translation, big.LITTLE `--cores=` pinning, and automatic `4 KB` UML fallback on page-size `W^X` collision or `policy=off`.
- **`apk-run` & `app-kill` ([`guest/cli/apk_run.c`](guest/cli/apk_run.c), [`guest/cli/app_kill.c`](guest/cli/app_kill.c)):** `apk-run` hosts Android APKs inside resizable GTK4 `[APK]` `VirtualDisplay` windows ([`guest/desktop/android_window_host.c`](guest/desktop/android_window_host.c)) with automatic `LockTask` fallback, 3-mode `stdin`, and `FUSE_POLL` `stdout`/`stderr`; `app-kill` executes deterministic zero-fault leaf `cgroup.kill` over `/run/substrate-initd.sock`.

---

## 5. Repository Structure

```text
rootless-android-debian-substrate/
|-- substrate.toml                             # Master project, toolchain, PQC, cgroup & PSI config
|-- bootstrap.sh                               # Zero-sudo < 120 MB micro-toolchain & 3-key P12 fetcher
|-- build-kernel.sh                            # Linux 7.3.8 ARCH=um SUBARCH=arm64 builder & patch verifier
|-- build-initramfs.sh                         # Static musl /init & helpers -> initramfs.cpio.zst
|-- build-rootfs.sh                            # Rootless mmdebstrap Debian 13.8 -> verity + SUBPQC02
|-- build-apk.sh                               # Zig+NDK r29 C11 + R8 + 16 KB align + 3-key v3.2 APK build
|-- tools/
|   |-- build_hidden_stubs.py                  # Builds .toolchain/jars/android-37-hidden.jar (API 37.2)
|   |-- gen_qr.sh                              # Offline 6-tap Managed Provisioning QR JSON & PNG generator
|   |-- pack_align16.py                        # Zero-SDK APK packer (4 B DEX, 16 KB libs, 0xD935)
|   |-- pqc_sign_verity.c                      # Dual-Merkle (SHA-256 + BLAKE3) ML-DSA-87 + SLH-DSA signer
|   |-- SignApkHybrid.java                     # 3-key v2 + v3 + v3.1 + Android 17 hybrid v3.2 (0x70e1c89f)
|   `-- verify_elf_tls64.py                    # Enforces 16 KB PT_LOAD & 64 B PT_TLS/RELRO ELF alignment
|-- patches/linux-7.3.8-um-arm64/
|   |-- 0001-arm64-um-core-smp.patch           # SUBARCH=arm64 + 2-4 vCPU SMP + vCPU 0 ADPF TID export
|   |-- 0002-3tier-seccomp-ptrace.patch        # SECCOMP fast path -> PTRACE_SYSEMU -> PTRACE_SYSCALL
|   |-- 0003-armv9-pac-sve-signal.patch        # Dynamic SVE sigframe, PAC keys & AT_HWCAP hygiene
|   `-- 0004-page-report-odirect.patch         # CONFIG_PAGE_REPORTING memfd hole-punch + O_DIRECT ubd
|-- res/
|   |-- AndroidManifest.xml                    # API 37 permissions, systemExempted & WIU FGS, DPC actions
|   |-- drawable/splash_debian_swirl.xml       # Pure #000000 OLED Frame-0 vector Debian swirl
|   |-- values/ & values-v30/                  # Frame-0 splash theme & app strings
|   `-- xml/                                   # device_admin_policies.xml & network_security_config.xml
|-- host-java/dev/substrate/debian/
|   |-- SubstrateApp.java                      # Read-only 0444 .so loader, HiddenApiBypass & JNI bindings
|   |-- bus/ControlBus.java                    # 250 ms AF_UNIX JSON-line RPC + Binder FD mux
|   |-- engine/                                # DpmAdmin, LauncherTakeover, BootOrchestrator,
|   |                                          # AdbPrivilegeBridge, Uid2000Server, ResourceGovernor,
|   |                                          # SurfaceInterceptor, ApkStdioMux, SettingsSyncEngine,
|   |                                          # TelecomDialerService, SubstrateAdminService, SubstrateMediaService
|   `-- ui/                                    # WorkstationActivity, GetProvisioningModeActivity,
|                                              # AdminPolicyComplianceActivity
|-- host-c/
|   |-- pqc_verify_seal.c & substrate_pqc.h    # SUBPQC02 verifier & StrongBox+Argon2id LUKS2 KDF
|   |-- splash_wayland_bridge.c                # 60/120 Hz Frame-0 splash, VolDown console & Tier A/B bridge
|   |-- aaudio_ring_bridge.c & substrate_audio_ring.h  # Host AAudio LOW_LATENCY <-> 64 KB ASharedMemory
|   |-- native_runner_hostd.c                  # Bare-metal ELF supervisor, BLAKE3 cache & seccomp_unotify
|   |-- libsymbiote_loader.c                   # -nostdlib 39-bit VA interval W^X, CTR_EL0 & PROT_BTI
|   `-- crypto/                                # Vendored mldsa-native, slhdsa-c, blake3 & Argon2id/HKDF
|-- guest/
|   |-- build-guest-desktop.sh                 # Builds 6 native + 6 aarch64 GTK4/Libadwaita binaries
|   |-- initramfs/init.c                       # Static PID 1: dm-verity, zram0 swap, tmpfs & ramfs reclaim
|   |-- sbin/substrate_initd.c                 # PID 2 supervisor: cgroups, PSI, FUSE watchdog & sysdelta
|   |-- fuse/android_bridge_fs.c               # io_uring + FUSE_POLL + hostfs FUSE_PASSTHROUGH 11-domain FS
|   |-- audio/libspa_substrate_aaudio.c        # PipeWire 1.4.2 SPA sink plugin -> 64 KB ASharedMemory
|   |-- cli/                                   # native_run.c, apk_run.c, app_kill.c
|   |-- runner/libguest_vfs.c                  # glibc 2.41 LD_PRELOAD VFS & blocked-syscall translator
|   |-- greeter/debian_greeter.c               # GTK4 greeter, LUKS2 unlocker & two-lowerdir overlay pivot
|   `-- desktop/                               # substrate_async_io.h, workstation_shell.c,
|                                              # android_window_host.c, workstation_calls.c,
|                                              # workstation_settings.c, workstation_store.c
|-- tests/
|   |-- verify_end_to_end.sh                   # Full 6-gate cold build, tamper & packaging test runner
|   |-- test_toolchain_and_packer.py           # Toolchain, ELF alignment & APK packer unit tests
|   |-- test_pqc_and_hostc.c                   # Host C crypto, KDF, splash, audio & symbiote tests
|   |-- test_guest_core.c                      # Guest initd, SPA ring, FUSE3 & VFS unit tests
|   `-- test_java_crypto_and_spake2.java       # Java Ed25519 SPAKE2 & ControlBus/DpmAdmin unit tests
|-- docs/                                      # Static GitHub Pages 6-tap QR Installation Portal
|   |-- index.html, styles.css, install.js     # Zero-dependency installation & SHA-256 verification UI
|   `-- substrate-qr.png, substrate-qr.json, SHA256SUMS  # Verified v1.0.0-rc1 provisioning assets
|-- .github/workflows/
|   |-- deploy-pages.yml                       # Publishes docs/ to GitHub Pages
|   `-- release-candidate.yml                  # Builds full RC kernel, Debian 13.8 rootfs, APK & QR assets
`-- references/
    |-- README.md                              # Reference index & 54-file blueprint map
    |-- 01-*.md .. 12-*.md                     # Modular subsystem engineering reference guides
    `-- SUBSTRATE-MD-1.0: Rootless Android to Debian Substrate Master Specification.md
```

---

## 6. Zero-Sudo Build & Verification Quickstart

### Host Prerequisites (`x86_64` Linux)

Recommended build host: **Ubuntu 24.04 LTS** or **Debian 13 ("Trixie")** `x86_64` with zero `sudo` required during builds (`bootstrap.sh` downloads Zig `0.17.1`, `aapt2`, `r8`, `apksig`, Build-Tools `r37` `zipalign`, and a minimal NDK `r29` `API 28` `arm64` sysroot into `.toolchain/`):

- **Java:** `JDK 24+` (required for JCA `ML-DSA-87` `keytool` and APK Signature Scheme `v3.2`)
- **System & Packaging Tools:** `gcc`, `make`, `patch`, `python3`, `curl`, `jq`, `unzip`, `xz-utils`, `zstd`, `cpio` (optional; `build-initramfs.sh` includes a Python fallback), `minisign`, `mmdebstrap`, `uidmap` (`>= 65536` IDs in `/etc/subuid` & `/etc/subgid`, or `fakeroot` fallback), `squashfs-tools` (`mksquashfs`), `cryptsetup-bin` (`veritysetup`), `qrencode`, `binutils` (`nm`, `readelf`), `pkg-config`
- **Desktop & SPA Development Headers:** `libgtk-4-dev`, `libadwaita-1-dev`, `libgtk4-layer-shell-dev`, `libvte-2.91-gtk4-dev`, `libspa-0.2-dev`

### One-Command 6-Gate Verification Suite

Run the complete cold build and verification suite (executes `bootstrap.sh`, host unit tests, `initramfs.cpio.zst`, Linux `7.3.8` `--verify-patches` + `--stub` `libuml_kernel.so`, all 13 `aarch64` guest ELFs, `--smoke-stage` SquashFS/`dm-verity`/`SUBPQC02` + 1-bit tamper rejection, `build-apk.sh`, and `gen_qr.sh`):

```bash
./tests/verify_end_to_end.sh
```

### Step-by-Step Build Commands (Smoke vs. Full Device Builds)

```bash
# 1. Fetch verified < 120 MB micro-toolchain & generate 3-key APK v3.2 keystores
./bootstrap.sh

# 2. Build static aarch64 initramfs (/init, veritysetup, mkswap, swapon, cryptsetup)
./build-initramfs.sh

# 3. Verify Linux 7.3.8 UML patches cleanly (zero fuzz, zero rejects) and build kernel:
./build-kernel.sh --verify-patches
./build-kernel.sh --stub   # Fast launcher/3-tier probe stub for smoke/CI builds
# ./build-kernel.sh --full # Full Linux 7.3.8 ARCH=um SUBARCH=arm64 libuml_kernel.so for real devices

# 4. Build host PQC verity signer & generate PQC verity keys (skip if already run via verify_end_to_end.sh)
mkdir -p build/host-tools build/guest
cc -std=c11 -O2 -Wall -Wextra -Werror -Ihost-c -Ihost-c/crypto \
    tools/pqc_sign_verity.c host-c/crypto/*.c host-c/crypto/slhdsa-c/*.c \
    -o build/host-tools/pqc_sign_verity
./build/host-tools/pqc_sign_verity --keygen \
    --mldsa-pk .toolchain/keys/mldsa87.pk --mldsa-sk .toolchain/keys/mldsa87.sk \
    --slhdsa-pk .toolchain/keys/slhdsa256s.pk --slhdsa-sk .toolchain/keys/slhdsa256s.sk

# 5. Cross-compile all 13 guest aarch64 binaries into build/guest/
./.toolchain/bin/zig cc -target aarch64-linux-musl -static -std=c11 -O2 -pthread guest/sbin/substrate_initd.c -o build/guest/substrate-initd
./.toolchain/bin/zig cc -target aarch64-linux-musl -static -std=c11 -O2 -pthread guest/fuse/android_bridge_fs.c -o build/guest/android-bridge-fs
./.toolchain/bin/zig cc -target aarch64-linux-musl -static -std=c11 -O2 guest/cli/native_run.c -o build/guest/native-run
./.toolchain/bin/zig cc -target aarch64-linux-musl -static -std=c11 -O2 guest/cli/apk_run.c -o build/guest/apk-run
./.toolchain/bin/zig cc -target aarch64-linux-musl -static -std=c11 -O2 guest/cli/app_kill.c -o build/guest/app-kill
./.toolchain/bin/zig cc -target aarch64-linux-gnu -shared -fPIC -std=c11 -O2 $(pkg-config --cflags libspa-0.2) \
    -Wl,-soname,libspa-substrate-aaudio.so guest/audio/libspa_substrate_aaudio.c -lm -o build/guest/libspa-substrate-aaudio.so
./.toolchain/bin/zig cc -target aarch64-linux-gnu -shared -fPIC -std=c11 -O2 \
    -Wl,-soname,libguest_vfs.so guest/runner/libguest_vfs.c -ldl -o build/guest/libguest_vfs.so
./guest/build-guest-desktop.sh

# 6. Build SquashFS rootfs + dm-verity + SUBPQC02 signature
./build-rootfs.sh --smoke-stage   # Deterministic rootfs skeleton (skips WAN mmdebstrap for CI/smoke checks)
# ./build-rootfs.sh               # Full rootless mmdebstrap Debian 13.8 ("Trixie" arm64) workstation image

# 7. Compile, R8-shrink, 16 KB-align, and 3-key hybrid v3.2 sign mobile-debian.apk
./build-apk.sh [--uncompressed-libs] [--out build/mobile-debian.apk]
```

> [!NOTE]
> Use `./build-kernel.sh --stub` and `./build-rootfs.sh --smoke-stage` for fast offline CI verification of packaging, ELF alignment, `dm-verity`, and `SUBPQC02` tampering gates. Use `./build-kernel.sh --full` and `./build-rootfs.sh` (without `--smoke-stage`) to produce a bootable real-device APK.

### GitHub Actions Workflows (`release-candidate.yml` & `deploy-pages.yml`)

- [`.github/workflows/release-candidate.yml`](.github/workflows/release-candidate.yml) builds full real-device Release Candidates on `ubuntu-24.04` (host unit tests, full Linux `7.3.8` `ARCH=um SUBARCH=arm64` kernel via `./build-kernel.sh --full`, all 13 `aarch64` guest ELFs, full Debian `13.8` "Trixie" `arm64` SquashFS + `dm-verity` + `SUBPQC02` via `./build-rootfs.sh`, `16 KB`-aligned 3-key `v3.2` `mobile-debian.apk`, `substrate-qr.{png,json}`, and `SHA256SUMS`). The published `v1.0.0-rc1` build is available on the [**`v1.0.0-rc1` GitHub Release**](https://github.com/curica-dev/rootless-android-debian-substrate/releases/tag/v1.0.0-rc1).
- [`.github/workflows/deploy-pages.yml`](.github/workflows/deploy-pages.yml) deploys [`docs/`](docs/) to the **[Online 6-Tap QR Installation & Verification Portal](https://curica-dev.github.io/rootless-android-debian-substrate/)**.
- **Triggering a Release Candidate:**
  - **Tag push:** Push any `v*` tag (e.g., `git tag v1.0.0-rc1 && git push origin v1.0.0-rc1`); tags containing `-rc`, `-alpha`, or `-beta` automatically mark the GitHub Release as `prerelease: true`.
  - **Manual dispatch:** Run via the GitHub Actions UI or CLI:
    ```bash
    gh workflow run release-candidate.yml \
      -f release_tag=v1.0.0-rc1 \
      -f prerelease=true \
      -f publish_release=true
    ```
- **Persistent OTA Signing Keys (`SUBSTRATE_SIGNING_KEYS_B64`):** Optionally set the `SUBSTRATE_SIGNING_KEYS_B64` repository secret to a Base64-encoded `.tar.gz` (or `.tar`) archive of `.toolchain/keys/` (`substrate_legacy_p384.p12`, `substrate_hybrid_p384.p12`, `substrate_hybrid_mldsa87.p12`, `mldsa87.{pk,sk}`, `slhdsa256s.{pk,sk}`) so successive RCs preserve signing key continuity across OTA updates. When unset, the workflow generates fresh ephemeral keys per run.

---

## 7. 6-Tap QR Provisioning, On-Device CLI & Reversibility

### Online Portal & Scanning the Device Owner QR Code (`v1.0.0-rc1`)

1. Open the **[Online 6-Tap QR Installation Portal](https://curica-dev.github.io/rootless-android-debian-substrate/)** (or the [**`v1.0.0-rc1` GitHub Release**](https://github.com/curica-dev/rootless-android-debian-substrate/releases/tag/v1.0.0-rc1)), which hosts the verified `substrate-qr.png` (and Full-Screen Scan Mode):

   ![SUBSTRATE-MD-1.0 6-Tap Provisioning QR](docs/substrate-qr.png)

2. On a **factory-reset `aarch64` Android device** at the initial **Welcome** screen, **tap the screen 6 times** to launch Android Managed Provisioning and connect to Wi-Fi.
3. Scan the QR code above. Android downloads `mobile-debian.apk` over public HTTPS, verifies its `SHA-256` checksum against [`docs/SHA256SUMS`](docs/SHA256SUMS), enrolls `dev.substrate.debian/.engine.DpmAdmin` as Device Owner on headless User 0, and boots directly into the `#000000` OLED Frame-0 swirl and `debian-greeter`.
4. **Air-Gapped Offline / Private Fork Mode:** If provisioning without internet access or from a private fork, serve `mobile-debian.apk` over local Wi-Fi/hotspot HTTP (`python3 -m http.server 8080 --bind 0.0.0.0`) and generate a LAN QR code with [`tools/gen_qr.sh`](tools/gen_qr.sh) (or via the portal's interactive Air-Gapped LAN Helper):
   ```bash
   ./tools/gen_qr.sh --apk build/mobile-debian.apk --url http://<LAN-IP>:8080/mobile-debian.apk --out-dir build/qr
   ```
   (Omitting `--url` defaults to `http://192.168.43.1:8080/mobile-debian.apk`; outputs `build/qr/substrate-qr.json` and `build/qr/substrate-qr.png`.)

### On-Device Guest CLI Tools

```bash
# Run an unmodified aarch64 Linux ELF directly on the host SoC big cluster
native-run --cores=big --policy=auto /usr/bin/clang --version
# Flags: --cores=big|little|<hex_mask>  --policy=auto|tagged|manual|off  --cwd=<dir>  --detached

# Launch an Android app inside a resizable Phoc [APK] VirtualDisplay window with piped stdin
apk-run --geometry=1080x1920@420 --stdin=pipe --mime=text/plain org.videolan.vlc
# Flags: --stdin=pipe|input|raw  --mime=<type>  --geometry=WxH@DPI  --no-window

# Deterministic zero-fault leaf cgroup termination via /run/substrate-initd.sock
app-kill focused     # Kill currently focused foreground app scope
app-kill heaviest    # Kill highest-RSS scope in apps.slice
app-kill list        # List active app scopes
app-kill 12345       # Kill scope or native job by PID or name
```

### Hardware Emergency Chords & 1-Click Restore Stock Android

`LauncherTakeover.interceptHardwareChord()` intercepts physical keys inside `WorkstationActivity` **before** Wayland forwarding:

- **`Power + Volume Up` (`1.5 s`):** Fires instant zero-fault leaf `cgroup.kill` (`KILL_FOCUSED`) against the active foreground scope (`< 5 ms` recovery from runaway allocations).
- **`Volume Up + Volume Down` (`4.0 s`):** Calls `releaseToRecovery()` (stops `LockTask`, restores status bar and USB signaling) and opens the **Substrate Host Emergency Recovery** overlay (`Resume Workstation LockTask`, `Force Reboot Mobile Debian`, `Reconnect UID 2000 Bridge`, or **`1-Click Restore Stock Android`**).
- **`Volume Down` (Single press during boot):** Toggles the live `[  OK  ]` diagnostic boot console over the Frame-0 OLED splash.

**1-Click Restore Stock Android** (available in `Workstation Settings -> Governor, UID 2000 & OEM -> 1-Click Restore Stock Android`, from the `4.0 s` `Volume Up + Volume Down` Recovery overlay, or by writing `"confirm"` to `/android/system/oem/restore`) re-enables USB data signaling, clears `userControlDisabledPackages`, replays the `BLAKE3-256`-verified `oem_takeover_journal.json` managed in [`DpmAdmin.java`](host-java/dev/substrate/debian/engine/DpmAdmin.java) to unhide all quarantined OEM apps, restores `CATEGORY_HOME`, status bar, and keyguard, and calls `clearDeviceOwnerApp()`.

---

## 8. Engineering Reference Suite (`references/`)

| Document | Scope & Expanded Topics |
| :--- | :--- |
| [Reference Suite Index](references/README.md) | Baseline summary, reading paths by role, 54-path blueprint map & glossary |
| [01 — System Architecture, Execution Domains & Master Configuration](references/01-system-architecture-and-configuration.md) | `L0`–`L3` model, Standalone vs. `UID 2000` matrix, `substrate.toml` key reference & source contracts |
| [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox Security](references/02-cryptography-verity-and-strongbox.md) | `SUBPQC02` (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`), `Argon2id` + StrongBox LUKS2 & 3-key APK `v3.2` |
| [03 — Zero-Bloat Userspace Build System](references/03-zero-bloat-userspace-build-system.md) | `< 120 MB` `.toolchain/`, rootless `mmdebstrap`, `verify_elf_tls64.py` & `pack_align16.py` (`0xD935`) |
| [04 — Offline-Capable QR Takeover, Android 17 Compliance & `UID 2000`](references/04-qr-onboarding-device-owner-and-uid2000.md) | 6-tap QR flow, Android 12–17 DPC compliance, `LauncherTakeover` chords, `oem_takeover_journal.json` & Wireless ADB |
| [05 — Zero-Flicker Boot Splash, Two-Tier Graphics & Lock-Free Audio](references/05-boot-splash-graphics-and-audio.md) | Frame-0 OLED swirl, `Volume Down` console, Tier A Venus vs. Tier B Cairo, `oled_curtain` & PipeWire <-> `AAudio` |
| [06 — Multi-Core Linux 7.3.8 ARM64 UML & Two-Lowerdir Storage](references/06-uml-kernel-and-overlay-persistence.md) | SMP/ADPF, 3-tier `seccomp`/`ptrace`, ARMv9 PAC/SVE, `memfd` hole punching, `init.c` & A/B `sysdelta` |
| [07 — Zero-Freeze Per-App Linux Memory Governance](references/07-memory-governance-psi-and-app-kill.md) | `2`–`16 GB` dynamic budgets, cgroup v2 slices, 3-stage PSI ladder, `app-kill` & Screen-Off Deflation |
| [08 — The Non-Blocking `/android` Synthetic Filesystem](references/08-android-fuse3-synthetic-filesystem.md) | `io_uring`, `FUSE_POLL`, `hostfs` `FUSE_PASSTHROUGH`, `250 ms` deadline, `5 s` abort & all 11 `/android/*` trees |
| [09 — `native-run` & `apk-run` Execution Engines & Bidirectional `STDIO`](references/09-native-run-and-apk-run-engines.md) | `libsymbiote_loader.c` 39-bit `W^X`/`CTR_EL0`/`PROT_BTI`, `BLAKE3` cache, `libguest_vfs.c` & `[APK]` `VirtualDisplay` |
| [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](references/10-networking-dns-and-settings-sync.md) | Zero-NAT `passt`, `splice()` LAN forwards, RFC 8908 portal SOCKS5, DNS modes & host/guest settings sync |
| [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Unified Store](references/11-wayland-gtk4-desktop-and-store.md) | Non-blocking `GTask` contract, OEM surface map, `debian-greeter`, `Phoc`, `workstation-*` suite & store |
| [12 — Six-Milestone Implementation & Hardware Verification Gates](references/12-milestones-and-verification-gates.md) | Target Legacy vs. Target Modern profiles & quantitative `M1`–`M6` torture/acceptance gates |
| [SUBSTRATE-MD-1.0 Master Specification (Canonical Original)](references/SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md) | Unmodified canonical single-file master specification preserved byte-for-byte |
