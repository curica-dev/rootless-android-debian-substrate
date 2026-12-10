# 12 — Six-Milestone Implementation & Hardware Verification Gates

> **Navigation:** [Index](./README.md) | **Previous:** [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) | **Next:** [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md) | [Reference Index](./README.md)

---

## Dual-Reference Hardware Test Envelope

Every milestone (`M1` through `M6`) must pass automated and interactive verification gates on **two physical reference smartphones** representing opposite boundaries of the supported Android/ARM64 compatibility envelope:

| Dimension | Target Legacy Device | Target Modern Device |
| :--- | :--- | :--- |
| **Android OS & API Level** | Android 9.0 Pie (`API 28`) | Android 17 QPR2 (`API 37` / `37.2`) |
| **Host Linux Kernel** | Vendor Linux `4.9` (`4.9–4.19` envelope) | Android GKI Linux `6.12+` |
| **Physical RAM & Host Page Size** | `2–3 GB` RAM, `4 KB` host kernel pages | `8+ GB` RAM, `16 KB` host kernel pages |
| **CPU Microarchitecture** | ARMv8.0-A Cortex-A53 (no ARMv8-CE) | ARMv9-A with active `PAC`, `SVE`, and `BTI` |
| **UML Syscall Interception Tier** | Tier 3 (`PTRACE_SYSCALL` + `NT_ARM_SYSTEM_CALL(-1)`) | Tier 1 (`CONFIG_UML_SECCOMP=y`) |
| **LUKS2 Storage Cipher** | `Adiantum` (`XChaCha20` + `AES`) | `AES-256-XTS` (ARMv8-CE hardware accelerated) |
| **APK Signature & Privilege Profile** | `ECDSA P-384` `v2`/`v3.1`, Standalone Device Owner | 3-Key `v3.2` (`0x70e1c89f`), `MemoryLimiter`, `< 3 s` Wireless ADB `UID 2000` |
| **Display & Wayland Tier** | Tier B (`GSK_RENDERER=cairo`, zero `libllvm19`, `gtk-enable-animations=false`) | Tier A (VirtIO-GPU Venus Vulkan `1.4`, `AHardwareBuffer`, `GSK_RENDERER=ngl`) |

### Implementation Dependency Progression

```mermaid
flowchart LR
    M1["M1: Micro-Toolchain, 3-Key PQC & Offline QR Takeover"] --> M2["M2: Boot Splash, Multi-Core ARMv9 UML & dm-verity Init"]
    M2 --> M3["M3: Two-Lowerdir Persistence, substrate-initd & app-kill"]
    M3 --> M4["M4: io_uring /android FUSE3 & Hardened native-run"]
    M4 --> M5["M5: Pure-Wayland Desktop, passt, Audio & Dual-Layer Settings"]
    M5 --> M6["M6: Auto-Restoring UID 2000, apk-run, Store & Full Restore"]
```

---

## Milestone M1: Micro-Toolchain, 3-Key PQC & Offline QR Takeover

### Deliverables
* **Build & Tooling:** `bootstrap.sh`, `build-apk.sh`, `tools/pack_align16.py`, `tools/verify_elf_tls64.py`, `tools/SignApkHybrid.java`, `tools/pqc_sign_verity.c`, `tools/gen_qr.sh`
* **Host Native & Manifest:** `host-c/pqc_verify_seal.c`, `res/AndroidManifest.xml`, `res/xml/network_security_config.xml`
* **Host Java DPC:** `SubstrateApp.java`, `DpmAdmin.java`, `SubstrateAdminService.java`, `SubstrateMediaService.java`, `LauncherTakeover.java`, `GetProvisioningModeActivity.java`, `AdminPolicyComplianceActivity.java`

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M1-G1** | Compile host `.so` binaries with `zig cc 0.17.1` + NDK `r29` (`API 28`), pack via `pack_align16.py`, run `verify_elf_tls64.py` and `zipalign -c -P 16 -v 4`, and load on Target Modern. | `100%` `PT_LOAD` `16 KB` aligned, `64 B` `PT_TLS` aligned, `zipalign` exit `0`, `.so` files marked `0444` read-only prior to `System.load()` on API 37. |
| **M1-G2** | Run `apksigner verify --verbose` on `mobile-debian.apk` and execute NIST ACVP `FIPS 204` (`ML-DSA-87`) + `FIPS 205` (`SLH-DSA-SHAKE-256s`) vector suite against `pqc_verify_seal`. | Valid 3-key `v2`, `v3.1` (stripping-protected), and `v3.2` (`0x70e1c89f`) signatures; `100%` pass across ACVP test vectors. |
| **M1-G3** | Factory reset both phones, tap Welcome screen 6 times, scan QR from air-gapped local Wi-Fi AP (`PROVISIONING_ALLOW_OFFLINE = true`), and soak 7 hours. | Clean enrollment into credential-free User 0; `dpm.isUsbDataSignalingEnabled() == false` while locked; `0` FGS timeout crashes over `7 hours`. |

---

## Milestone M2: Boot Splash, Multi-Core ARMv9 UML & `dm-verity` Init

### Deliverables
* `host-c/splash_wayland_bridge.c`, `WorkstationActivity.java`, `res/drawable/splash_debian_swirl.xml`
* `build-kernel.sh` (`libuml_kernel.so` with `patches/linux-7.3.8-um-arm64/0001..0004`)
* `build-initramfs.sh` (`guest/initramfs/init.c`)

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M2-G1** | Cold-launch `WorkstationActivity` and press `Volume Down` during boot stages `1..5`. | Frame `0` displays `#000000` + Debian swirl with **zero white flash**; `Volume Down` toggles live `[  OK  ]` kernel/init console cleanly. |
| **M2-G2** | Measure `SUBPQC02` verification latency on Target Legacy Cortex-A53; inject 1-bit flip inside `base-debian.sqsh` after mount and read affected 4 KB block. | Verification completes in **`< 180 ms`** on Cortex-A53; post-boot 1-bit tamper causes immediate kernel `dm-verity` **`EIO`** read halt. |
| **M2-G3** | Cold-boot multi-core Linux `7.3.8` (`CONFIG_SMP=y`) into Debian `13.8` (`glibc 2.41`) on Target Modern ARMv9 (`PAC`/`SVE`) and inspect `/` mounts/RAM. | Boot completes in **`< 2.5 s`**; `reclaim_initramfs_dir()` reclaims `100%` of uncompressed `initramfs` rootfs RAM. |

---

## Milestone M3: Two-Lowerdir Persistence, `substrate-initd` & `app-kill`

### Deliverables
* `build-rootfs.sh`, `guest/greeter/debian_greeter.c`, `guest/sbin/substrate_initd.c`, `guest/cli/app_kill.c`, `host-java/dev/substrate/debian/engine/ResourceGovernor.java`

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M3-G1** | Install Debian packages via `apt`, verify reboot persistence; then hard-kill the host APK mid-`apt` unpack and reboot. | Installed packages persist cleanly via `/persist/sysdelta.current:/ro`; mid-`apt` hard kill recovers cleanly to prior `BLAKE3` `sysdelta` slot with **zero `dpkg --audit` errors**. |
| **M3-G2** | **60 Hz Torture Gate:** Run a 4-thread CPU spin-bomb + unbounded `malloc()` memory bomb in `apps.slice` while dragging `nautilus` and playing audio in `amberol`; trigger `app-kill focused` and `Power + VolUp` (`1.5 s`). | `vCPU 0` + `critical.slice` sustains **`>= 58 FPS`** with **zero audio Xruns**; both kill triggers reap the runaway `.scope` in **`< 5 ms`**. |
| **M3-G3** | **Android 17 Screen-Off Gate:** Execute `500` rapid screen-off/on cycles under a `4 GB` `MemoryLimiter` profile (`1,024 MiB` Not-Visible limit), including during active compilation. | **`0` host `MemoryLimiter` kills** across all `500` cycles via `FALLOC_FL_PUNCH_HOLE` deflation and automatic OLED Curtain fallback. |

---

## Milestone M4: `io_uring` `/android` FUSE3 & Hardened `native-run`

### Deliverables
* `guest/fuse/android_bridge_fs.c`, `host-java/dev/substrate/debian/bus/ControlBus.java`
* `host-c/native_runner_hostd.c`, `host-c/libsymbiote_loader.c`, `guest/runner/libguest_vfs.c`, `guest/cli/native_run.c`

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M4-G1** | Open `24` concurrent readers on `*/events` + `6` APK `stdio` streams + parallel `/android/storage/shared` copies (`FUSE_PASSTHROUGH`), then pause `android-bridge-fs` (`SIGSTOP`) for `6 s`. | `/sys/fs/fuse/connections/*/waiting` stays **`< 16`** with zero `D`-state hangs; the `6 s` stall triggers `substrate-initd` `abort` + clean respawn in **`< 200 ms`**. |
| **M4-G2** | Run unmodified Debian `13.8` `clang` (`libllvm19` `> 256 MiB`, `PROT_BTI`), static Go/Rust binaries, and a `10-minute` `make -j8` workload via `native-run` on `16 KB` ARMv9 Android 17. | **Zero** `W^X` `SIGSEGV`, `SIGILL`, or `rseq`/`faccessat2`/`close_range` `SIGSYS` faults; `0` Android `PhantomProcessList` Signal 9 kills over `10 min`. |

---

## Milestone M5: Pure-Wayland Desktop, `passt`, Audio & Dual-Layer Settings

### Deliverables
* `guest/desktop/workstation_shell.c`, `guest/desktop/workstation_calls.c`
* `guest/audio/libspa_substrate_aaudio.c`, `host-c/aaudio_ring_bridge.c`
* `host-java/dev/substrate/debian/engine/{SurfaceInterceptor,SettingsSyncEngine,TelecomDialerService}.java`

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M5-G1** | Inspect `Phoc` config/runtime and query renderer status on both Target Modern and Target Legacy. | `Phoc` confirms `xwayland = false`; Target Modern activates Tier A VirtIO-GPU Venus Vulkan `1.4` (`GSK_RENDERER=ngl`); Target Legacy uses Tier B `GSK_RENDERER=cairo` with **zero `libllvm19` load**. |
| **M5-G2** | Inject **`500 ms` Binder latency** while exercising calls, SMS, USSD, BT pairing, USB prompts, `RemoteInput` notifications, and volume OSDs, plus `48 kHz` audio across screen-off transitions. | GTK4 UI sustains **`< 16.6 ms`** main-loop frame times (`GTask` + `GUnixInputStream`); PipeWire `1.4.2` streams audio with **zero underruns**. |
| **M5-G3** | Run `apt update`, `openssl s_client`, `passt` LAN port forwarding, and DNS switching (`parallel_dot` <-> `unified_lan_vpn`). | `OpenSSL 3.5` negotiates `X25519MLKEM768` in 1 RTT while retaining TLS 1.2 mirror fallback; `passt` `splice()` forwards and split-DNS operate cleanly. |

---

## Milestone M6: Auto-Restoring `UID 2000`, `apk-run`, Store & Full Restore

### Deliverables
* `host-java/dev/substrate/debian/engine/{AdbPrivilegeBridge,Uid2000Server,ApkStdioMux}.java`
* `guest/cli/apk_run.c`, `guest/desktop/{android_window_host,workstation_store,workstation_settings}.c`

### Verification Harnesses & Quantitative Pass Criteria

| Gate ID | Verification Procedure | Quantitative Pass Criterion |
| :--- | :--- | :--- |
| **M6-G1** | Reboot a previously Wireless-ADB-paired device with **no PC attached** and measure time to `UID 2000` attach and `adb_wifi_enabled` relock after Wi-Fi association. | `Uid2000Server` restores automatically within **`10 s`** of trusted Wi-Fi association and resets `adb_wifi_enabled == 0` in **`< 3 s`**. |
| **M6-G2** | Install an F-Droid APK silently via `workstation-store`, launch in `android-window-host` (and verify `FLAG_SECURE` / No-`ADD_TRUSTED_DISPLAY` `LockTask` fallback), stream `--stdin=pipe` PDFs, and soak `stdout`/`stderr` for `> 10 min` on Android 13–17. | Resizable `[APK]` `VirtualDisplay` reflows smoothly; RAM pipe delivers bytes cleanly; `> 10 min` continuous `logd` demux finishes with **zero `60 s` `LogcatManagerService` prompts**. |
| **M6-G3** | Trigger **1-Click Restore Stock Android** (`workstation-settings` or `/android/system/oem/restore`). | Re-enables USB signaling, clears `setUserControlDisabledPackages`, un-hides `100%` of `oem_takeover_journal.json` packages, and calls `clearDeviceOwnerApp()` cleanly. |

---

## Torture Harness Execution Notes & Failure Diagnostic Playbook

### Torture Harness Architecture

* **Host-Side Stressors (Target Modern):**
  1. Inject `500 ms` synthetic delay on `ControlBus` test RPC endpoints while scrolling `workstation-shell`, resizing `[APK]` windows, and handling simulated incoming calls (`workstation-calls`). Measure Wayland compositor commit delta via `Phoc` frame timestamps (`< 16.6 ms` across 100% of interactive frames).
  2. Run `500` automated `screen-off` / `screen-on` display cycles on a `4 GB` `MemoryLimiter` profile (`1,024 MiB` Not-Visible cap / `705 MiB` `NotVis_Cap`), checking `dumpsys meminfo dev.substrate.debian` and kernel `/sys/fs/fuse/connections/*/waiting` after every batch to confirm `FALLOC_FL_PUNCH_HOLE` deflation and automatic OLED Curtain engagement during compiles.
  3. Capture `logcat` continuously across the `7-hour` FGS soak (M1) and `10-minute` `make -j8` workload (M4) verifying zero `ForegroundServiceDidNotStartInTimeException`, zero `PhantomProcessList` Signal 9 terminations, and zero `LogcatManagerService` authorization popups during `> 10 min` `apk-run` stdio tests.
* **Guest-Side Stressors (`apps.slice`):**
  1. Launch a 4-thread CPU spin-bomb plus unbounded `malloc()` allocation inside an isolated `app-bomb-1.scope` under `/sys/fs/cgroup/apps.slice/`, while dragging `nautilus` and playing `48 kHz` audio in `amberol`.
  2. Monitor `critical.slice` (`vCPU 0` `SCHED_FIFO`, `memory.min`, `mlockall`) frame rate (`>= 58 FPS`), confirm zero `AAudio`/PipeWire Xruns (`quantum` auto-stepping `256 -> 1024`), and measure `< 5 ms` scope reap latency using both `app-kill focused` and `Power + VolUp` (`1.5 s`).
  3. Run `24` concurrent `*/events` readers + `6` active APK `io/{stdout,stderr}` streams + parallel `/android/storage/shared` copies (`FUSE_PASSTHROUGH`), inject a `6 s` `SIGSTOP` pause on `android-bridge-fs`, and verify `waiting < 16` + `< 200 ms` `abort` respawn without `D`-state hangs.

### Release Readiness Sign-Off Checklist

1. Build artifacts produced rootlessly (`bootstrap.sh` `< 120 MB` toolchain, `build-kernel.sh`, `build-initramfs.sh`, `build-rootfs.sh`, `build-apk.sh`) with zero `sudo` or Gradle dependencies.
2. `verify_elf_tls64.py`, `zipalign -c -P 16 -v 4`, and `apksigner verify` pass on every release `.so` and `mobile-debian.apk`.
3. Every milestone gate across `M1`–`M6` passes on both **Target Legacy** (Android 9, `4 KB`, Cortex-A53) and **Target Modern** (Android 17, `16 KB`, ARMv9).
4. **1-Click Restore Stock Android** verified cleanly at the conclusion of testing, returning `DevicePolicyManager.isDeviceOwnerApp("dev.substrate.debian") == false` with 100% of `oem_takeover_journal.json` packages restored.

### Quantitative Hardware Threshold Summary

| Metric | Milestone | Required Threshold |
| :--- | :--- | :--- |
| Host `.so` alignment & `zipalign` | `M1` | `16 KB` `PT_LOAD`, `64 B` `PT_TLS`, `chmod 0444` load |
| Continuous FGS keep-alive soak | `M1` | `>= 7 hours` with `0` timeouts |
| `SUBPQC02` verification (Cortex-A53) | `M2` | `< 180 ms` |
| Multi-core ARMv9 Debian `13.8` boot | `M2` | `< 2.5 s` with `100%` `initramfs` reclaim |
| `60 Hz` bomb torture frame rate / kill | `M3` | `>= 58 FPS`, `0` audio Xruns, `< 5 ms` reap |
| Screen-off/on soak (`4 GB` `MemoryLimiter`) | `M3` | `500` cycles with `0` kills |
| `/android` concurrent waiters & abort respawn | `M4` | `waiting < 16`, `< 200 ms` respawn |
| `make -j8` Phantom Process stability | `M4` | `>= 10 min` with `0` Signal 9 kills |
| GTK4 frame budget under `500 ms` Binder delay | `M5` | `< 16.6 ms` main-loop frame time |
| Reboot `UID 2000` attach & ADB relock | `M6` | `<= 10 s` post-Wi-Fi, `< 3 s` `adb_wifi_enabled == 0` |
| Bridged APK `logd` stdio soak (API 33–37) | `M6` | `> 10 min` with `0` `LogcatManagerService` prompts |

### Gate Failure Diagnostic Matrix

| Observed Failure Symptom | Likely Root Subsystem | Primary Component & Reference to Inspect |
| :--- | :--- | :--- |
| `dlopen()` / `System.load()` error on Android 14–17 (`16 KB` page or `PT_TLS` misalignment, or writable `.so`) | Build / Packaging / Runtime Permissions | `verify_elf_tls64.py`, `pack_align16.py`, `SubstrateApp.java` (`chmod 0444`) — [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `PackageManager` rejects APK Scheme `v3.2` hybrid signing | Keystore Lineage Mixing | `SignApkHybrid.java` (`legacy_k0` vs. `hybrid_ec_k1` + `hybrid_pqc_k1`) — [02 — Cryptography](./02-cryptography-verity-and-strongbox.md) |
| Android 17 `ERROR_TOO_MANY_KEYS` during SSH/LUKS operations | Keystore Quota Exhaustion | `max_keystore_aliases = 16` (`<= 14` SSH aliases) — [02 — Cryptography](./02-cryptography-verity-and-strongbox.md) |
| Host Signal 9 (`MemoryLimiter` or `PhantomProcessList`) | Guest Cap or Stub Overrun | `BootOrchestrator` (`0.92 * memory.high`), `max_native_no_adb = 20`, `ResourceGovernor` — [07 — Memory Governance](./07-memory-governance-psi-and-app-kill.md) |
| `W^X` `SIGSEGV` or `SIGSYS` (`rseq`, `close_range`) in `native-run` | `16 KB` Page Split or Static Syscall Filter | `libsymbiote_loader.c` (`out_needs_4k_uml_fallback`), `libguest_vfs.c`, `seccomp_unotify` — [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| Desktop UI drops below `60 FPS` during `500 ms` Binder latency | Blocking Main-Thread `/android/*` I/O | `GTask` + `GUnixInputStream` + `FUSE_POLL` — [08 — FUSE3 FS](./08-android-fuse3-synthetic-filesystem.md), [11 — Wayland Desktop](./11-wayland-gtk4-desktop-and-store.md) |
| Persistent `D`-state tasks on `/android/*` after host hang | FUSE Worker Pool Deadlock | `android_bridge_fs.c` (`250 ms` RPC cap, `1 Hz` HB) + `substrate_initd.c` (`5 s` `abort`) — [08 — FUSE3 FS](./08-android-fuse3-synthetic-filesystem.md) |
| `dpkg --audit` error following sudden host crash | Non-Atomic Overlay Checkpoint | `substrate_initd.c` (`flock(LOCK_SH \| LOCK_NB)` + A/B `BLAKE3` `sysdelta`) — [06 — UML Kernel & Persistence](./06-uml-kernel-and-overlay-persistence.md) |

---

> **Navigation:** [Index](./README.md) | **Previous:** [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) | **Next:** [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md) | [Reference Index](./README.md)
