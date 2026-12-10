# 01 — System Architecture, Execution Domains & Master Configuration

> **Navigation:** [Index](./README.md) | **Previous:** [Reference Index](./README.md) | **Next:** [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox](./02-cryptography-verity-and-strongbox.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Architectural Overview

`SUBSTRATE-MD-1.0` eliminates the traditional divide between "Linux chroot/proot containers under Android" and "custom ROM replacement" by running a **four-layer deterministic software architecture** completely inside `/data` on an unmodified, locked-bootloader Android smartphone.

Rather than modifying Android system partitions or running vulnerable `proot` `ptrace` traps over every libc call, Mobile Debian `13.8` ("Trixie" `arm64`, `glibc 2.41`) executes inside its own multi-core Linux `7.3.8` User-Mode Linux kernel (`libuml_kernel.so`) with full Linux `cgroup v2`, `dm-verity`, `zram0`, `OverlayFS`, `io_uring` FUSE3, and `PipeWire` control—while using Android strictly as a headless hardware, cellular baseband, radio, and GPU/audio hypervisor beneath it.

```mermaid
flowchart TB
    subgraph L3["L3: Mobile Debian Linux 13.8 + Linux 7.3.8 UML (ARCH=um SUBARCH=arm64)"]
        DE["Workstation Desktop (Phoc xwayland=false, GTK4, Libadwaita, GNOME 48, workstation-*)"]
        INITD["substrate-initd (PID 2, mlockall, SCHED_FIFO vCPU 0, PSI & sysdelta)"]
        FUSE["android-bridge-fs (/android 11-domain io_uring + FUSE_POLL + FUSE_PASSTHROUGH)"]
        SPA["libspa-substrate-aaudio (PipeWire 1.4.2 SPA Sink)"]
        NCLI["native-run / apk-run / app-kill"]
    end

    subgraph L2["L2: Substrate Bridge (dev.substrate.debian)"]
        APK["Host APK (u:r:untrusted_app: DPM, BootOrchestrator, ResourceGovernor, SurfaceInterceptor)"]
        BRIDGE["Host Native C11 (splash_wayland_bridge, aaudio_ring_bridge, pqc_verify_seal, libsymbiote_loader)"]
        UID2K["Optional Uid2000Server (u:r:shell:s0, <3s Wireless ADB Auto-Restore, logd demux, BLAKE3 cache)"]
    end

    subgraph L1["L1: Stock Android OS (API 28..37.2, Headless User 0, Device Owner)"]
        HAL["LockTaskMode (NONE), DeviceAdminService, WIU FGS, InCallService, MediaSession"]
        SUB["ANativeWindow, Vulkan/AHardwareBuffer, AAudio, ACameraManager, WifiManager, UsbManager, SensorDirectChannel"]
    end

    subgraph L0["L0: Physical Device (Locked Bootloader ARM64 SoC)"]
        HW["ARMv8.0-A..ARMv9-A (PAC/SVE/BTI), Adreno/Mali/Xclipse, UFS/eMMC, Dual-SIM Baseband, StrongBox/TEE"]
    end

    DE -->|"Wayland / PipeWire"| SPA
    DE -->|"GTask / GUnixInputStream"| FUSE
    NCLI -->|"AF_UNIX / FUSE RPC"| INITD
    INITD --> FUSE
    SPA -->|"64KB ASharedMemory SPSC + eventfd (Bypass FUSE)"| BRIDGE
    DE -->|"Tier A Venus (AHardwareBuffer) / Tier B Dirty-Rect ASharedMemory (Bypass FUSE)"| BRIDGE
    FUSE -->|"250ms ControlBus / ParcelFileDescriptor"| APK
    FUSE -->|"hostfs FUSE_PASSTHROUGH"| SUB
    APK <-->|"Binder External Provider"| UID2K
    APK --> HAL
    BRIDGE --> SUB
    UID2K -->|"am memory-limiter ignore / native ELF"| SUB
    HAL --> HW
    SUB --> HW
```

> [!IMPORTANT]
> **Critical Fast-Path Separation:** Real-time Wayland frames (Tier A VirtIO-GPU Venus or Tier B dirty-rectangle `ASharedMemory`), `48 kHz` `AAudio` ringbuffer audio, `FUSE_PASSTHROUGH` storage reads/writes, and bare-metal `native-run` ELF execution **never traverse synchronous FUSE RPCs**. They run over dedicated shared memory, `eventfd`, `hostfs` passthrough descriptors, or inherited host file descriptors so UI frame delivery and audio streams stay isolated from Android Binder stalls.

---

## Detailed Breakdown of the Four Execution Layers

### Layer 0 (L0): Physical Device (`aarch64` SoC)

`SUBSTRATE-MD-1.0` targets a single `aarch64` smartphone spanning **2 GB to 16+ GB of physical RAM**, `4 KB` or `16 KB` host Linux page sizes, and microarchitectures ranging from early **ARMv8.0-A** (e.g., Cortex-A53 without ARMv8-CE crypto extensions) up to **ARMv9-A** (with Pointer Authentication `PAC`, Scalable Vector Extensions `SVE`, and Branch Target Identification `BTI`).

Hardware components utilized through L1/L2 abstractions include:
* **Compute:** Heterogeneous big.LITTLE CPU clusters (`native-run` exposes masks in `/android/native/topology.json` and binds latency-critical host threads via ADPF).
* **Graphics:** Adreno, Mali, or Xclipse GPUs supporting Vulkan 1.1+ (`virglrenderer --venus` on conformant `4+ GB` devices) or falling back to CPU-rasterized 2D dirty-rect blitting.
* **Storage:** eMMC or UFS NAND flash protected by Android Verified Boot and `dm-verity`, accessed rootlessly inside `/data` using `O_DIRECT` (or `POSIX_FADV_DONTNEED`) and batched `fstrim` to prevent flash wear amplification.
* **Radios & Modems:** Single- or Dual-SIM (`DSDS`/`DSDA`) cellular basebands, Wi-Fi, Bluetooth Classic/BLE, GNSS, and IMU sensors.
* **Security Silicon:** StrongBox / TEE KeyMint hardware security modules used for `HMAC-SHA256` key unsealing shares, anti-rollback epoch protection, SSH key signing, and biometric gating.

### Layer 1 (L1): Stock Android OS (Headless User 0, `Device Owner`)

Android remains completely stock and unmodified across `/system`, `/vendor`, `/product`, and `boot`. Rather than fighting Android's lifecycle manager as an ordinary background app, `dev.substrate.debian` enrolls as **Device Owner** on a **credential-free Android User 0**:

* **No OEM Lockscreen or Launcher:** Because User 0 holds no Android PIN/pattern/password, `dpm.setKeyguardDisabled(admin, true)` is legally permitted at boot, ensuring Android never intercepts boot or wake with an OEM lockscreen. `WorkstationActivity` registers as the persistent `CATEGORY_HOME` launcher and locks into `LockTaskMode` (`LOCK_TASK_FEATURE_NONE`).
* **System-Level Keep-Alive:** Maintains a persistent `ACTION_DEVICE_ADMIN_SERVICE` binding (`SubstrateAdminService`), `setUserControlDisabledPackages` immunity against `cached_apps_freezer`, a `systemExempted` foreground service, and a While-In-Use (`mediaPlayback|phoneCall|connectedDevice`) foreground `MediaSession` service (`SubstrateMediaService`).
* **Reversible OEM Quarantine:** All OEM bloatware and overlay providers are listed in `BLAKE3-256`-signed `oem_takeover_journal.json` and hidden reversibly via `dpm.setApplicationHidden()`, never uninstalled from system partitions.
* **Framework Hardware Surfaces:** Exposes `ANativeWindow`, Vulkan / `AHardwareBuffer`, `AAudio`, `ACameraManager`, `WifiManager`, `IEthernetManager`, `UsbManager`, `TelecomManager` (`InCallService`), and `SensorDirectChannel` to Layer 2.

### Layer 2 (L2): Substrate Bridge (`dev.substrate.debian` + Optional `UID 2000` Broker)

Layer 2 is the translation and isolation boundary implemented in Java (`host-java/`) and C11 (`host-c/`) inside the Single-APK Device Owner package `dev.substrate.debian` (running as `u:r:untrusted_app`), optionally paired with an elevated local shell broker `Uid2000Server` (`u:r:shell:s0`, `UID 2000`):

* **Boot & Integrity:** `WorkstationActivity` + `splash_wayland_bridge.c` render the Frame-0 `#000000` OLED Debian swirl before `onCreate()` completes; `pqc_verify_seal.c` verifies `SUBPQC02` (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) and derives LUKS2 master key material from StrongBox + `Argon2id`.
* **Runtime Orchestration:** `BootOrchestrator` inspects `/sys/fs/cgroup/apps/uid_<self>/memory.high` and `memory.max`, runs the GPU conformance probe, launches `libuml_kernel.so` and `passt`, and manages `ResourceGovernor` (`MemoryBudgetManager`, ADPF sessions, and Screen-Off deflation).
* **Surface & Hardware Interception:** `SurfaceInterceptor` and `TelecomDialerService` capture OEM notifications (including `RemoteInput`), Dual-SIM calls, volume/brightness intents, Bluetooth pairing, and USB OTG events, forwarding them into L3 via `ControlBus` (`250 ms` timeout-bounded `AF_UNIX` RPC + Binder `ParcelFileDescriptor` exchange).
* **Execution Hosting:** `native_runner_hostd.c` + `libsymbiote_loader.c` supervise bare-metal `aarch64` ELF execution; `ApkStdioMux` bridges windowed/LockTask Android APKs and their `stdin`/`stdout`/`stderr` pipes.

### Layer 3 (L3): Mobile Debian `13.8` + Multi-Core Linux `7.3.8` ARM64 UML

Layer 3 provides an authentic, rootless, standard `aarch64` Debian `13.8` ("Trixie", `glibc 2.41`) operating system running inside a multi-core Linux `7.3.8` User-Mode Linux kernel (`libuml_kernel.so`):

* **Deterministic Boot & Persistence:** Static C11 `/init` verifies `dm-verity` on `/dev/ubda`, configures compressed `zram0` swap, mounts swappable `tmpfs` `/rw`, mounts the pre-auth overlay, reclaims 100% of `initramfs` RAM via `unlinkat()`, and execs `/sbin/substrate-initd`. Post-greeter authentication unlocks LUKS2 `/persist` and pivots to a two-lowerdir `OverlayFS` (`/persist/sysdelta.current:/ro`).
* **Consolidated Governance:** `substrate-initd` runs pinned in RAM (`mlockall`, `SCHED_FIFO` prio 50 on vCPU 0), enforcing per-app `cgroup v2` isolation (`critical.slice`, `apps.slice`, `batch.slice`), 3-stage PSI memory triggers, `app-kill`, dual-layer settings synchronization, and `dpkg`-lock-safe `sysdelta` flash checkpoints.
* **Synthetic Hardware & Pure-Wayland Desktop:** `android-bridge-fs` exposes all Android subsystems at `/android/*`; `Phoc` (`xwayland = false`), `phosh-osk-stub`, `debian-greeter`, `workstation-shell`, `workstation-calls`, `workstation-settings`, `workstation-store`, and the GNOME 48 pure-GTK4 app suite run atop PipeWire `1.4.2` and `libspa-substrate-aaudio`.

---

## Operating Mode & Hardware Envelope Matrix

`SUBSTRATE-MD-1.0` operates 100% out of the box as a **Standalone Device Owner**, and unlocks additional host-level scaling when paired once on-device via Wireless Debugging (`UID 2000`):

| Capability Dimension | Standalone Device Owner (Zero ADB) | Elevated `UID 2000` (`com.android.shell` Auto-Restore) |
| :--- | :--- | :--- |
| **Android 9–17 Host Compatibility** | Full (`API 28`–`API 37.2`), zero PC required. | API `30–37` self-paired on-device via GTK4 6-digit Wireless Debugging (`< 3 s` reboot auto-restore); API `28–29` via optional one-time USB `tcp:5555`. |
| **Memory Budget Enforcement** | Reads Android 17 `/sys/fs/cgroup/apps/uid_<self>/memory.high`; caps guest at `0.92 * Visible memory.high - Host Reserve`; uses `OLED Curtain` if `anon + zram0 > NotVis_Cap`. | Executes `am memory-limiter ignore dev.substrate.debian` and disables `PhantomProcessList` limits (`max_phantom_processes 2147483647`), unlocking **Expanded Guest Cap**. |
| **`native-run` Execution** | APK `native_runner_hostd` capped by `max_native_no_adb = 20` semaphore (safe under 32-process Phantom limit); `ASharedMemory` mapping. | Executed by `Uid2000Server` (`u:r:shell:s0`), escaping Zygote `seccomp` and app UID `memory.max`, plus `BLAKE3-256` demand-paged `.text` cache in `/data/local/tmp/substrate-native-cache/`. |
| **`apk-run` `stdout`/`stderr` & Storage** | `ApplicationExitInfo` + `ContentProvider` stream; `/android/storage/shared` & `external_sd` via `FUSE_PASSTHROUGH`. | Per-PID `logd` demux inside `Uid2000Server` (no Android 13–17 `60 s` `LogcatManagerService` prompt), `ADD_TRUSTED_DISPLAY` windowing, plus `/android/storage/{appdata,obb}` passthrough. |
| **Syscall Interception (UML Tier)** | Probes at boot: Tier 1 `CONFIG_UML_SECCOMP` (Linux 5.x+) -> Tier 2 `PTRACE_SYSEMU` (5.3+) -> Tier 3 `PTRACE_SYSCALL` (4.9–5.2). | Identical kernel tier selection; additionally lifts host process ceilings cleanly. |
| **Host Page Size & ISA** | `4 KB` and `16 KB` host pages (`16 KB` `PT_LOAD` / `64 B` `PT_TLS` on `.so`; transparent `4 KB` UML fallback for `W^X`-colliding guest ELFs); ARMv8.0-A to ARMv9-A (PAC/SVE/BTI). | Identical ELF alignment and ARMv9 hygiene across `Uid2000Server` children. |

---

## Master Configuration Schema (`substrate.toml`)

`substrate.toml` at the repository root is the single source of truth parsed by the build scripts, toolchain verifier, PQC signing/verification utilities, and runtime governance constants.

```toml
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

### Key-by-Key Configuration Reference

#### `[project]`

| Key | Value | Consumers | Architectural Rationale & Failure Guard |
| :--- | :--- | :--- | :--- |
| `app_id` | `"dev.substrate.debian"` | `AndroidManifest.xml`, `DpmAdmin`, `LauncherTakeover`, `Uid2000Server` | Unique Device Owner package ID; hardcoded across DPC grants and `am memory-limiter ignore`. |
| `version_name` | `"1.0.0"` | `build-apk.sh`, `aapt2`, `/android/system/info.json` | Semantic release version surfaced in host package metadata and Debian desktop about views. |
| `version_code` | `10000` | `build-apk.sh`, `aapt2` | Monotonic integer used by Android `PackageManager` and DPC upgrades. |
| `min_sdk` | `28` | `r8`, `aapt2`, `zig cc` (`android28`) | Android 9.0 Pie minimum (`4.9+` Linux kernel, `AAudio`, `LockTask` features, `DeviceAdminService`). |
| `target_sdk` | `37` | `AndroidManifest.xml`, `apksig` | Android 17 QPR2 (`API 37.2`) compliance (`ACCESS_LOCAL_NETWORK`, `0444` DSO loading, `v3.2` PQC signatures, `MemoryLimiter`). |

#### `[toolchain]`

| Key | Value | Consumers | Architectural Rationale & Failure Guard |
| :--- | :--- | :--- | :--- |
| `zig_version` | `"0.17.1"` | `bootstrap.sh`, `build-apk.sh`, `build-initramfs.sh` | Pinned cross-compiler (`zig cc` + `ld.lld`) providing `aarch64-linux-android28` and static `musl` builds without Gradle/NDK bloat. |
| `zig_minisign_pk` | `"RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"` | `bootstrap.sh` | Official Zig Minisign public key preventing supply-chain tampering on toolchain download. |
| `ndk_release` | `"r29"` | `bootstrap.sh`, `build-apk.sh` | Supplies minimal `12.0 MB` Bionic headers, `.so`/`.o` stubs, and `libclang_rt.builtins-aarch64-android.a`. |
| `ndk_api_level` | `28` | `build-apk.sh` | Aligns native C11 ABI linkage with `min_sdk = 28` so binaries run unmodified on Android 9 through 17. |
| `aapt2_version` | `"9.5.1-16666295"` | `bootstrap.sh`, `build-apk.sh` | Standalone Google Maven `aapt2` resource compiler (`3.5 MB`). |
| `r8_version` | `"9.3.28"` | `bootstrap.sh`, `build-apk.sh` | Compiles and shrinks Java bytecode into `classes.dex` (`--min-api 28`, `19.2 MB`). |
| `apksig_version` | `"9.5.0"` | `bootstrap.sh`, `SignApkHybrid.java` | Signs APK Signature Schemes `v2`, `v3.1`, and `v3.2` (`0.4 MB`). |
| `min_jdk_major` | `24` | `bootstrap.sh`, `SignApkHybrid.java` | JDK 24+ is mandatory for standard JCA `ML-DSA-87` `keytool` and `apksig` hybrid `v3.2` signing. |
| `linux_um_ver` | `"7.3.8"` | `build-kernel.sh` | Baseline guest User-Mode Linux kernel patched with `0001`–`0004`. |
| `debian_suite` | `"trixie"` | `build-rootfs.sh` | Debian `13.8` (`arm64`, `glibc 2.41`, GTK4 + Libadwaita + OpenSSL `3.5` + OpenSSH `10.0p1`). |

#### `[crypto.pqc]`

| Key | Value | Consumers | Architectural Rationale & Failure Guard |
| :--- | :--- | :--- | :--- |
| `manifest_format` | `"SUBPQC02"` | `pqc_sign_verity.c`, `pqc_verify_seal.c`, `BootOrchestrator` | 8-byte magic header identifying the 4 KB dual-signed `dm-verity` superblock. |
| `boot_domain_ctx` | `"SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1"` | `pqc_sign_verity.c`, `pqc_verify_seal.c` | Mandatory FIPS 204/205 domain-separation context string (`ctx`) preventing cross-protocol signature replay. |
| `verity_block_bytes` | `4096` | `build-rootfs.sh`, `pqc_verify_seal.c` | Block alignment invariant for SquashFS data, `dm-verity` Merkle hashes, and superblock validation. |
| `apk_v32_block_id` | `"0x70e1c89f"` | `SignApkHybrid.java`, `build-apk.sh` | Android 17 APK Signature Scheme `v3.2` APK Signing Block ID carrying hybrid `ECDSA P-384 + ML-DSA-87` proof-of-rotation. |
| `legacy_v3_keystore` | `".toolchain/keys/substrate_legacy_p384.p12"` | `bootstrap.sh`, `SignApkHybrid.java` | Isolated legacy `ECDSA P-384` (`legacy_k0`) key for Android 9–16 compatibility. |
| `hybrid_ec_keystore` | `".toolchain/keys/substrate_hybrid_p384.p12"` | `bootstrap.sh`, `SignApkHybrid.java` | Classical `ECDSA P-384` half (`hybrid_ec_k1`) of Android 17 Scheme `v3.2` hybrid signing. |
| `hybrid_pqc_keystore` | `".toolchain/keys/substrate_hybrid_mldsa87.p12"` | `bootstrap.sh`, `SignApkHybrid.java` | Post-quantum `ML-DSA-87` half (`hybrid_pqc_k1`) of Android 17 Scheme `v3.2` hybrid signing. |
| `max_keystore_aliases` | `16` | `host-c/pqc_verify_seal.c`, `/android/security/ssh-agent.sock` | Enforces Android 17 `AndroidKeyStore` key quota safety (`<= 14` SSH aliases + LUKS2/anti-rollback slots), preventing `ERROR_TOO_MANY_KEYS`. |

#### `[governance]`

| Key | Value | Consumers | Architectural Rationale & Failure Guard |
| :--- | :--- | :--- | :--- |
| `uml_vcpus_low_ram` | `2` | `BootOrchestrator.java`, `libuml_kernel.so` | `2–3 GB` RAM profile: vCPU 0 reserved for UI/Audio/FUSE/initd RT shield, vCPU 1 for elastic workloads. |
| `uml_vcpus_standard` | `4` | `BootOrchestrator.java`, `libuml_kernel.so` | `4+ GB` RAM profile: vCPU 0 RT shield + vCPUs `1..3` elastic workloads. |
| `host_headroom_ratio` | `0.92` | `BootOrchestrator.java`, `ResourceGovernor.java` | Leaves an 8% headroom below Android 17's host `memory.high` to prevent host kernel direct-reclaim throttling. |
| `per_app_max_ratio` | `0.65` | `substrate_initd.c` | Caps any individual `apps.slice/app-*.scope` at 65% of `apps.slice` so one leaky app throttles/OOMs only itself. |
| `page_report_sec` | `2` | `0004-page-report-odirect.patch`, `libuml_kernel.so` | Cadence (`2 s`) for `CONFIG_PAGE_REPORTING` `FALLOC_FL_PUNCH_HOLE` return of `>= 128 KB` guest buddy pages to host Android. |
| `fuse_rpc_timeout_ms` | `250` | `android_bridge_fs.c`, `ControlBus.java` | Hard deadline on synchronous `/android` scalar/JSON reads so Binder slowdowns never hang guest apps. |
| `fuse_stall_abort_sec` | `5` | `substrate_initd.c`, `android_bridge_fs.c` | Seconds of stalled `/run/substrate-fuse.hb` with pending `/sys/fs/fuse/connections/*/waiting` before triggering `abort` + `< 200 ms` respawn. |
| `max_native_no_adb` | `20` | `native_runner_hostd.c` | Semaphore cap on simultaneous bare-metal ELFs in No-ADB mode, keeping total host processes safely under Android's 32-process `PhantomProcessList` limit. |
| `psi_stage1_some_us` | `50000` | `substrate_initd.c` | `50 ms` per `1,000,000 us` window (`20 ms` margin beneath Android `lmkd`'s `70 ms` trigger); clamps `batch.slice` CPU to 20% and drops clean page cache. |
| `psi_stage2_some_us` | `150000` | `substrate_initd.c` | `150 ms` per `1 s` window; triggers proactive `32 MiB` cgroup `memory.reclaim`, unfocused scope freeze, and immediate `balloon_punch_now`. |
| `psi_stage3_full_us` | `80000` | `substrate_initd.c` | `80 ms` full memory stall per `1 s` window; executes surgical `cgroup.kill` on the heaviest unfocused app scope (with `1,000 ms` cooldown). |

---

## Complete Project Source Tree

```text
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

### Directory Contract Summary

| Directory | Execution Environment | Compilation & Packaging Constraints |
| :--- | :--- | :--- |
| `.` (root scripts) | Build host Linux userspace (`x86_64`) | Zero `sudo`; relies exclusively on `.toolchain/` (`< 120 MB`), JDK `24+`, `mmdebstrap --mode=unshare`, `mksquashfs`, `veritysetup`, and `minisign`. |
| `tools/` | Build host Python 3, Java 24+, C | Enforces `16 KB` `PT_LOAD` / `64 B` `PT_TLS`, flash-frugal `0xD935` APK zip alignment, dual-Merkle PQC signing, and offline QR JSON generation. |
| `patches/linux-7.3.8-um-arm64/` | Linux `7.3.8` `ARCH=um SUBARCH=arm64` tree | Compiles into position-independent `libuml_kernel.so` shipped inside `lib/arm64-v8a/` for direct `execve()` from `nativeLibraryDir`. |
| `res/` | Android APK resources | Compiled via `aapt2`; supplies Frame-0 `#000000` splash theme, `systemExempted` + WIU FGS declarations, and CT-SCT user CA exemption. |
| `host-java/` | Android ART (`minSdk = 28`, `targetSdk = 37`) | Compiled against `android-37-hidden.jar` and shrunk with `r8.jar` (`--min-api 28`) without Gradle. |
| `host-c/` | Android Bionic `aarch64-linux-android28` | Two-step `zig cc` + `ld.lld` (`-z max-page-size=16384`); staged `0444` read-only at runtime (`SubstrateApp.java`). |
| `guest/` | Debian `13.8` (`arm64`, `glibc 2.41`) & static `musl` | `init.c`, `substrate_initd.c`, and `app_kill.c` compile statically (`musl`) for zero-fault determinism; desktop apps use pure GTK4 + Libadwaita + async `GTask` I/O. |

---

> **Navigation:** [Index](./README.md) | **Previous:** [Reference Index](./README.md) | **Next:** [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox](./02-cryptography-verity-and-strongbox.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
