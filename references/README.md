# SUBSTRATE-MD-1.0 Engineering Reference Suite

> [!NOTE]
> This `references/` directory contains the expanded, modular engineering documentation decomposed from [SUBSTRATE-MD-1.0: Rootless Android to Debian Substrate Master Specification](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md). Where the master specification defines the authoritative baseline concisely, each numbered reference document below expands its subsystem into complete wire protocols, state machines, architectural trade-offs, full reference source listings with line-by-line commentary, and hardware verification details.

---

## Specification Baseline & System Envelope

| Attribute | Authoritative Value |
| :--- | :--- |
| **Document ID** | `SUBSTRATE-MD-1.0` |
| **Version** | `1.0` (Definitive Release) |
| **Revision Date** | `10/12/2026` |
| **Target Hardware** | Single `aarch64` smartphone (`2 GB` to `16+ GB` RAM; ARMv8.0-A through ARMv9-A with PAC/SVE/BTI; `4 KB` and `16 KB` host kernel page sizes) |
| **Supported Host OS Envelope** | Android 9.0 Pie (`API 28`, Linux `4.9+`) through Android 17 QPR2 (`API 37.2`, Linux `6.12+`) |
| **Guest OS Baseline** | Mobile Debian `13.8` ("Trixie" `arm64`, `glibc 2.41`), Multi-Core Linux `7.3.8` User-Mode Linux (`ARCH=um SUBARCH=arm64`, `CONFIG_SMP=y`, `CONFIG_UML_SECCOMP=y`), `Phoc` Pure-Wayland compositor, Pure GTK4 + Libadwaita desktop |
| **Device Owner Identity** | `dev.substrate.debian` (`version_name = "1.0.0"`, `version_code = 10000`) |

---

## Design Philosophy & Zero-Root Security Invariants

`SUBSTRATE-MD-1.0` transforms a locked-bootloader `aarch64` Android smartphone into a native **Mobile Debian Linux** workstation immediately after a factory reset and a 6-tap Welcome screen QR scan—without unlocking the bootloader, flashing recovery/boot images, or sacrificing cellular radio, camera, or StrongBox hardware security functionality.

### Five Non-Negotiable Platform Guarantees

1. **Bootloader & Verified Boot Intact:** The bootloader stays locked; Android Verified Boot (AVB) and host `dm-verity` remain 100% intact.
2. **Immutable System Partitions:** `/system`, `/vendor`, `/product`, and `boot` partitions are never altered.
3. **Confined `/data` Footprint:** All runtime state, SquashFS root images, LUKS2 encrypted containers, and caches reside strictly inside `/data` within the Single-APK Device Owner (`dev.substrate.debian`) boundary (plus `/data/local/tmp/substrate-native-cache/` when optional `UID 2000` elevation is enabled).
4. **Complete OEM Surface Replacement:** Every stock OEM visual surface (launcher, lockscreen, status bar, navigation bar, volume/brightness HUD, power menu, incoming call screen, Bluetooth pairing dialog, USB attachment prompt, and notification shade) is intercepted at the Android framework boundary and replaced by adaptive GTK4 + Libadwaita interfaces inside `Phoc`.
5. **Guaranteed Reversibility:** Full restoration to factory Android is guaranteed at any time via **1-Click Restore Stock Android** (`oem_takeover_journal.json` replay + `clearDeviceOwnerApp()`) or a standard Android Factory Data Reset.

### Four-Layer Architecture Summary

```text
+-----------------------------------------------------------------------------------+
| L3: Mobile Debian 13.8 ("Trixie" arm64) + Multi-Core Linux 7.3.8 UML              |
|     Phoc (xwayland=false), GTK4/Libadwaita, PipeWire 1.4.2, substrate-initd,      |
|     android-bridge-fs (io_uring FUSE3), native-run, apk-run, app-kill             |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | 250ms ControlBus / ASharedMemory / hostfs
                                        v
+-----------------------------------------------------------------------------------+
| L2: Substrate Bridge (dev.substrate.debian + Optional Uid2000Server)              |
|     Frame-0 OLED Splash, SUBPQC02 Verifier, StrongBox+Argon2id LUKS2 Unseal,      |
|     MemoryLimiter/ADPF Governor, passt, AAudio Bridge, libsymbiote_loader         |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | Android Framework & Hardware APIs
                                        v
+-----------------------------------------------------------------------------------+
| L1: Stock Android OS (Headless Credential-Free User 0, Device Owner)              |
|     LockTaskMode (NONE), DeviceAdminService, WIU FGS, InCallService, MediaSession |
+-----------------------------------------------------------------------------------+
                                        ^
                                        | Kernel / HAL Drivers
                                        v
+-----------------------------------------------------------------------------------+
| L0: Physical Device (Locked-Bootloader ARM64 SoC)                                 |
|     ARMv8.0-A..ARMv9-A (PAC/SVE/BTI), GPU, UFS/eMMC, Dual-SIM Baseband, StrongBox |
+-----------------------------------------------------------------------------------+
```

### Operating Modes & Hardware Compatibility Snapshot

* **Standalone Device Owner (Zero ADB Required):** Functions 100% out of the box after the 6-tap Welcome QR scan across Android 9–17 (`API 28–37.2`), reading Android 17 `memory.high`, protecting active builds via `OLED Curtain`, capping bare-metal ELFs at `max_native_no_adb = 20`, and isolating `/persist` behind StrongBox + `Argon2id` LUKS2 (`AES-256-XTS` or `Adiantum`).
* **Optional `UID 2000` (`com.android.shell`) Elevation:** Paired once on-device via GTK4 6-digit Wireless Debugging (`API 30–37`), automatically restoring in `< 10 s` after trusted Wi-Fi association on reboot while resetting `adb_wifi_enabled = 0` in `< 3 s`. Unlocks `am memory-limiter ignore`, Phantom Process disarming, `/data/local/tmp/substrate-native-cache/` (`BLAKE3` shared `.text`), per-PID `logd` demux, and `/Android/{data,obb}` passthrough.

### Artifact & On-Device Footprint Summary

| Artifact / Storage Path | Typical Footprint | Security & Immutability Boundary |
| :--- | :--- | :--- |
| Host `.toolchain/` build tools | `< 120 MB` | Verified via Minisign (`zig 0.17.1`), Google Maven (`aapt2`, `r8`, `apksig`), NDK `r29` (`API 28`). |
| `base-debian.sqsh` + `.subpqc02` | `~240 MB` | `zstd` level 15 SquashFS verified at boot via `ML-DSA-87` + `SLH-DSA-SHAKE-256s` and enforced per-page via `dm-verity`. |
| `initramfs.cpio.zst` | `~2–4 MB` | Static `musl` `/init` verified via `SHA3-512`; 100% of pages reclaimed via `unlinkat()` before `substrate-initd` exec. |
| On-device `/persist` (`F2FS` LUKS2) | User-allocated `/data` slice | `AES-256-XTS` or `Adiantum` keyed via `Argon2id` + StrongBox `HMAC-SHA256`; houses `/home`, `apt-cache`, and A/B `sysdelta` slots. |

---

## Reference Document Map

| Document | Scope & Expanded Topics | Source Spec Section |
| :--- | :--- | :--- |
| [01 — System Architecture & Configuration](./01-system-architecture-and-configuration.md) | Four-layer execution model (`L0`–`L3`), Standalone vs. `UID 2000` capability matrix, full `substrate.toml` key-by-key reference, and complete repository file contracts. | Section 1 |
| [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox](./02-cryptography-verity-and-strongbox.md) | `pq-code-package` (`ML-DSA-87`, `SLH-DSA-SHAKE-256s`, `ML-KEM-1024`), `SUBPQC02` binary superblock, `host-c/pqc_verify_seal.c` line-by-line guide, StrongBox+`Argon2id` LUKS2 KDF, 3-key APK `v3.2` (`0x70e1c89f`), and OpenSSL 3.5 / OpenSSH 10.0p1 PQC. | Section 2 |
| [03 — Zero-Bloat Userspace Build System](./03-zero-bloat-userspace-build-system.md) | `< 120 MB` zero-sudo/zero-Gradle toolchain, `bootstrap.sh`, `build-kernel.sh`, `build-initramfs.sh`, `build-rootfs.sh`, `build-apk.sh`, `verify_elf_tls64.py` (`16 KB` `PT_LOAD` / `64 B` `PT_TLS`), and `pack_align16.py` (`0xD935`). | Section 3 |
| [04 — QR Onboarding, Device Owner & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md) | 6-tap offline QR provisioning (`gen_qr.sh`), Android 12–17 DPC compliance activities, `DpmAdmin` API 37 hardening, `LauncherTakeover.java` chords, `oem_takeover_journal.json`, and `< 3 s` self-restoring `UID 2000` Wireless ADB + Binder `ControlBus`. | Section 4 |
| [05 — Boot Splash, Two-Tier Graphics & Lock-Free Audio](./05-boot-splash-graphics-and-audio.md) | Frame-0 OLED swirl, `Volume Down` diagnostic console, Tier A VirtIO-GPU Venus Vulkan 1.4 (`GSK_RENDERER=ngl`) vs. Tier B zero-LLVM Cairo (`wl_surface.damage_buffer`), USB-C/HDMI external display + `oled_curtain`, and PipeWire `1.4.2` <-> `AAudio` `64 KB` ringbuffer. | Section 5 |
| [06 — Multi-Core ARM64 UML Kernel & Two-Lowerdir Storage](./06-uml-kernel-and-overlay-persistence.md) | Linux `7.3.8` (`libuml_kernel.so`) SMP/ADPF, 3-tier `seccomp`/`ptrace` engine, ARMv9 PAC/SVE signal hygiene, `O_DIRECT` + `2 s` `memfd` hole punching, `init.c` `dm-verity`/`zram0`/`ramfs` reclaim, and `sysdelta` A/B atomic persistence. | Section 6 |
| [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md) | `2 GB`–`16 GB` host-to-guest dynamic RAM budgets, `critical.slice`/`apps.slice`/`batch.slice` cgroup v2 hierarchy, `substrate_initd.c` 3-stage PSI ladder & `AF_UNIX` protocol, zero-fault `app-kill` triggers, and Android 17 Screen-Off Deflation. | Section 7 |
| [08 — The `/android` `io_uring` FUSE3 Filesystem](./08-android-fuse3-synthetic-filesystem.md) | `android-bridge-fs` (`io_uring`, `FUSE_POLL`, `FUSE_PASSTHROUGH`, `FOPEN_DIRECT_IO`, `250 ms` RPC deadline, `5 s` `abort` watchdog) and complete node-by-node schema specification across all 11 `/android/*` domains. | Section 8 |
| [09 — `native-run` & `apk-run` Execution Engines](./09-native-run-and-apk-run-engines.md) | Bare-metal `aarch64` `ELF64` supervision (`BLAKE3` cache, `libsymbiote_loader.c` interval `W^X`/`CTR_EL0`/`PROT_BTI`, `libguest_vfs.c`, `SECCOMP_RET_USER_NOTIF`), windowed `[APK]` `VirtualDisplay`/`LockTask` hosting, and bidirectional `STDIO`. | Section 9 |
| [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](./10-networking-dns-and-settings-sync.md) | Zero-NAT `passt` mirroring, `splice()` LAN port forwarding, RFC 8908 captive portal SOCKS5, `parallel_dot` vs. `unified_lan_vpn` DNS state machine, and transactional host/guest locale, timezone, CA, proxy, and APN sync. | Section 10 |
| [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) | Async `GTask` UI contract (`< 16.6 ms` frame budget), OEM surface replacement map, `debian-greeter`, `Phoc` + `phosh-osk-stub` + `workstation-shell`, `workstation-calls`, GNOME 48 suite, `workstation-settings`, and `workstation-store`. | Section 11 |
| [12 — Six-Milestone Implementation & Hardware Verification Gates](./12-milestones-and-verification-gates.md) | Target Legacy (Android 9, 4 KB, Cortex-A53) vs. Target Modern (Android 17, 16 KB, ARMv9) test profiles and full quantitative acceptance criteria & torture harnesses for Milestones `M1`–`M6`. | Section 12 |
| [SUBSTRATE-MD-1.0 Master Specification (Canonical Original)](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md) | Unmodified canonical single-file master specification preserved byte-for-byte. | All |

---

## Reading Paths by Engineering Role

* **Build, Toolchain & Security Engineer:** Start with [01 — System Architecture](./01-system-architecture-and-configuration.md), then read [02 — Post-Quantum Cryptography](./02-cryptography-verity-and-strongbox.md) and [03 — Build System](./03-zero-bloat-userspace-build-system.md) before executing M1 gates in [12 — Milestones & Gates](./12-milestones-and-verification-gates.md).
* **Kernel, Memory & Persistence Engineer:** Focus on [06 — UML Kernel & Persistence](./06-uml-kernel-and-overlay-persistence.md), [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md), and [09 — Execution Engines](./09-native-run-and-apk-run-engines.md).
* **Android Platform & Bridge Engineer:** Study [04 — QR Onboarding & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md), [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md), [08 — `/android` FUSE3 FS](./08-android-fuse3-synthetic-filesystem.md), and [10 — Networking & Settings](./10-networking-dns-and-settings-sync.md).
* **Wayland / GTK4 Desktop & QA Engineer:** Read [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md), [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md), and [12 — Milestones & Verification Gates](./12-milestones-and-verification-gates.md).

---

## Master Source Blueprint Cross-Reference (All 54 Repository Paths)

Every file defined in the `mobile-debian-substrate/` source tree is indexed below against its execution layer, primary verification milestone, and documenting reference file.

| Repository Path | Layer / Role | Milestone | Primary Reference |
| :--- | :--- | :--- | :--- |
| `substrate.toml` | Master configuration schema | `M1`–`M6` | [01 — System Architecture](./01-system-architecture-and-configuration.md) |
| `bootstrap.sh` | Zero-sudo micro-toolchain fetcher (`< 120 MB`) | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `build-kernel.sh` | Linux `7.3.8` `arm64/um` builder (`libuml_kernel.so`) | `M2` | [03 — Build System](./03-zero-bloat-userspace-build-system.md), [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `build-initramfs.sh` | Static C11 `/init` -> `initramfs.cpio.zst` | `M2` | [03 — Build System](./03-zero-bloat-userspace-build-system.md), [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `build-rootfs.sh` | Rootless `mmdebstrap` Debian `13.8` -> `verity` `base-debian.sqsh` | `M3` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `build-apk.sh` | Two-step Zig+NDK `r29` C11 & R8 build + 3-key `v3.2` sign | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `tools/pack_align16.py` | Zero-SDK APK packer (`4 B` DEX, `16 KB` `.so`, `0xD935`) | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `tools/verify_elf_tls64.py` | Enforces `16 KB` `PT_LOAD` & `64 B` `PT_TLS` on `.so` | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `tools/SignApkHybrid.java` | 3-key `ECDSA P-384` (`v2`/`v3.1`) + Hybrid `ML-DSA-87` (`v3.2`) signer | `M1` | [02 — Cryptography](./02-cryptography-verity-and-strongbox.md) |
| `tools/pqc_sign_verity.c` | Dual-Merkle (`SHA-256` + `BLAKE3`) `ML-DSA-87` + `SLH-DSA` signer | `M1` | [02 — Cryptography](./02-cryptography-verity-and-strongbox.md) |
| `tools/gen_qr.sh` | Offline 6-tap Device Owner QR JSON & PNG generator | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `patches/linux-7.3.8-um-arm64/0001-arm64-um-core-smp.patch` | `SUBARCH=arm64` + `CONFIG_UML_SUBARCH_SUPPORTS_SMP` (2–4 vCPUs) | `M2` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `patches/linux-7.3.8-um-arm64/0002-3tier-seccomp-ptrace.patch` | 3-tier `SECCOMP` -> `PTRACE_SYSEMU` -> `PTRACE_SYSCALL` | `M2` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `patches/linux-7.3.8-um-arm64/0003-armv9-pac-sve-signal.patch` | Dynamic SVE signal frames, PAC context & `AT_HWCAP` hygiene | `M2` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `patches/linux-7.3.8-um-arm64/0004-page-report-odirect.patch` | `CONFIG_PAGE_REPORTING` `memfd` hole-punch + `O_DIRECT` `ubd` | `M2` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `res/AndroidManifest.xml` | API 37 permissions, `systemExempted` & WIU FGS, DPC actions | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md), [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `res/xml/network_security_config.xml` | `127.0.0.1` cleartext & user Root CA CT-SCT exemption | `M1`, `M5` | [03 — Build System](./03-zero-bloat-userspace-build-system.md), [10 — Networking](./10-networking-dns-and-settings-sync.md) |
| `res/drawable/splash_debian_swirl.xml` | Pure `#000000` OLED Frame-0 vector Debian swirl | `M2` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `host-java/dev/substrate/debian/SubstrateApp.java` | Read-only `0444` `.so` loader, `HiddenApiBypass` & watchdog | `M1` | [03 — Build System](./03-zero-bloat-userspace-build-system.md) |
| `host-java/dev/substrate/debian/bus/ControlBus.java` | `250 ms`-bounded `AF_UNIX` RPC + Binder `ParcelFileDescriptor` mux | `M4` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md), [08 — FUSE3 FS](./08-android-fuse3-synthetic-filesystem.md) |
| `host-java/dev/substrate/debian/engine/DpmAdmin.java` | `DeviceAdminReceiver`, permissions, USB lock & `BLAKE3` journal | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-java/dev/substrate/debian/engine/SubstrateAdminService.java` | Persistent `ACTION_DEVICE_ADMIN_SERVICE` keep-alive | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-java/dev/substrate/debian/engine/SubstrateMediaService.java` | While-In-Use FGS (`mediaPlayback\|phoneCall\|connectedDevice`) | `M1`, `M5` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md), [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `host-java/dev/substrate/debian/engine/LauncherTakeover.java` | Headless User 0 `LockTask`, `4 s` Recovery & `1.5 s` Force-Kill chord | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-java/dev/substrate/debian/engine/BootOrchestrator.java` | `SUBPQC02` verifier, dynamic RAM sizer, UML & `passt` spawner | `M2` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md), [07 — Memory Governance](./07-memory-governance-psi-and-app-kill.md) |
| `host-java/dev/substrate/debian/engine/AdbPrivilegeBridge.java` | `< 3 s` ephemeral Wireless ADB reboot restore & `TCP:5555` client | `M6` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-java/dev/substrate/debian/engine/Uid2000Server.java` | Binder broker, `am memory-limiter ignore`, `logd` & `native-run` host | `M6` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md), [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `host-java/dev/substrate/debian/engine/ResourceGovernor.java` | Android 17 `MemoryBudgetManager`, ADPF session & Screen-Off deflator | `M3` | [07 — Memory Governance](./07-memory-governance-psi-and-app-kill.md) |
| `host-java/dev/substrate/debian/engine/SurfaceInterceptor.java` | `NotificationListener`, Volume/Brightness OSD, USB/BT hijacker | `M5` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `host-java/dev/substrate/debian/engine/ApkStdioMux.java` | `Uid2000` per-PID `logd` `stdout`/`stderr` demux + 3-mode `stdin` pipe | `M6` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `host-java/dev/substrate/debian/engine/SettingsSyncEngine.java` | Mutual-exclusion DNS, IP/ports, Locale, TZ, CA, Proxy & APN | `M5` | [10 — Networking & Settings](./10-networking-dns-and-settings-sync.md) |
| `host-java/dev/substrate/debian/engine/TelecomDialerService.java` | `InCallService`, API 28/29+ dialer role & Dual-SIM voice probe | `M5` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `host-java/dev/substrate/debian/ui/WorkstationActivity.java` | Frame-0 theme, cutout full-bleed, external display & OLED curtain | `M2`, `M5` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `host-java/dev/substrate/debian/ui/GetProvisioningModeActivity.java` | Mandatory Android 12–17 `GET_PROVISIONING_MODE` handler | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-java/dev/substrate/debian/ui/AdminPolicyComplianceActivity.java` | Mandatory Android 12–17 `ADMIN_POLICY_COMPLIANCE` handler | `M1` | [04 — QR Onboarding](./04-qr-onboarding-device-owner-and-uid2000.md) |
| `host-c/splash_wayland_bridge.c` | `60/120 Hz` splash, `VolDown` log, ADPF & dirty-rect/Venus bridge | `M2` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `host-c/aaudio_ring_bridge.c` | Host `AAudio` `LOW_LATENCY` stream wired to `64 KB` `ASharedMemory` | `M5` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `host-c/pqc_verify_seal.c` | `pq-code-package` FIPS 204/205 verifier & StrongBox+`Argon2id` KDF | `M1` | [02 — Cryptography](./02-cryptography-verity-and-strongbox.md) |
| `host-c/native_runner_hostd.c` | Bare-metal ELF supervisor, `BLAKE3` cache & `seccomp_unotify` VFS | `M4` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `host-c/libsymbiote_loader.c` | `-nostdlib` interval `W^X` mapper, 39-bit VA, `CTR_EL0` & `PROT_BTI` | `M4` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `guest/initramfs/init.c` | Static PID 1: `initramfs` unlink, `dm-verity`, `zram` swap & `tmpfs` | `M2` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md) |
| `guest/sbin/substrate_initd.c` | Multi-threaded C11 supervisor: cgroups, PSI, settings, sync & kill | `M3` | [07 — Memory Governance](./07-memory-governance-psi-and-app-kill.md) |
| `guest/fuse/android_bridge_fs.c` | `io_uring` + `FUSE_POLL` + `hostfs` `FUSE_PASSTHROUGH` 11-domain tree | `M4` | [08 — FUSE3 FS](./08-android-fuse3-synthetic-filesystem.md) |
| `guest/audio/libspa_substrate_aaudio.c` | Lock-free `ASharedMemory` + `eventfd` PipeWire `1.4.2` SPA sink | `M5` | [05 — Splash, Graphics & Audio](./05-boot-splash-graphics-and-audio.md) |
| `guest/cli/native_run.c` | `/usr/bin/native-run` -> `/android/native/exec` stdio/PTY client | `M4` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `guest/cli/apk_run.c` | `/usr/bin/apk-run` -> `/android/apk/*` launcher & stdio pipe | `M6` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `guest/cli/app_kill.c` | `/usr/bin/app-kill` -> zero-fault `AF_UNIX` leaf cgroup killer | `M3` | [07 — Memory Governance](./07-memory-governance-psi-and-app-kill.md) |
| `guest/runner/libguest_vfs.c` | `glibc 2.41` `LD_PRELOAD` VFS & blocked-syscall translator | `M4` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md) |
| `guest/greeter/debian_greeter.c` | GTK4 login, LUKS2 unlocker & two-lowerdir session overlay pivot | `M3` | [06 — UML Kernel](./06-uml-kernel-and-overlay-persistence.md), [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `guest/desktop/workstation_shell.c` | Layer-shell top bar, RAM-pill Task Killer, Quick Settings & OSDs | `M5` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `guest/desktop/android_window_host.c` | Resizable GTK4 `[APK]` `VirtualDisplay` window + `LockTask` fallback | `M6` | [09 — Execution Engines](./09-native-run-and-apk-run-engines.md), [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `guest/desktop/workstation_calls.c` | GTK4 Dual-SIM cellular dialer, call banner, USSD & SMS client | `M5` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `guest/desktop/workstation_settings.c` | Async `GTask` settings, network, governor & 1-Click OEM Restore | `M6` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |
| `guest/desktop/workstation_store.c` | Unified Debian `apt` (AppStream) + F-Droid `index-v2` manager | `M6` | [11 — Wayland Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) |

---

## Glossary of Terms & Core Mechanisms

* **ADPF (`APerformanceHintSession`):** Android Dynamic Performance Framework session binding UML vCPU 0, the `ANativeWindow` render thread, and the `AAudio` audio thread to the SoC Power HAL for deterministic interactive CPU/frequency boosting.
* **Device Owner (`DpmAdmin`):** Android enterprise management mode enrolled via 6-tap Managed Provisioning QR scan into headless User 0, granting `LockTaskMode` (`LOCK_TASK_FEATURE_NONE`), `setApplicationHidden`, `setUsbDataSignalingEnabled`, `setUserControlDisabledPackages`, and custom Root CA / APN policy control without root privileges.
* **`FUSE_PASSTHROUGH`:** Linux kernel FUSE optimization (`FUSE_DEV_IOC_BACKING_OPEN`, `max_stack_depth = 1`) pairing `/android/storage/*` with an internal `hostfs` mount (`/run/substrate-hostfs`) for zero-copy file I/O without userland daemon bounces.
* **`FUSE_POLL`:** Asynchronous readiness notification in FUSE3 (`fuse_lowlevel_ops.poll`) allowing `/android/*/events` and `/android/apk/packages/*/io/{stdout,stderr}` streams to wait passively with zero parked worker threads.
* **`libsymbiote_loader.c`:** A `-nostdlib` ARM64 bare-metal ELF mapper executing raw `svc #0` system calls to map Debian ELFs into host Android `ASharedMemory`/anonymous VA space below the 39-bit ceiling (`0x7800000000`) with merged `W^X` intervals, `CTR_EL0` cache coherency, and `PROT_BTI`.
* **MGLRU (`Multi-Gen LRU`):** Linux kernel page-reclaim subsystem enabled with `0x0007` and `min_ttl_ms` (`500`–`1500 ms`) to shield active desktop working sets from background `apt` or compiler thrashing.
* **OLED Curtain (`oled_curtain = 1`):** Pure `#000000` zero-watt smartphone panel blanking inside `WorkstationActivity` used either when driving an external USB-C/HDMI display natively or when background compiles exceed Android 17's halved `NotVis_Cap` budget.
* **PSI (Pressure Stall Information):** Kernel stall metrics (`/proc/pressure/memory`, `/proc/pressure/io`) monitored via `epoll` (`EPOLLPRI`) by `substrate-initd` at `50 ms` (`Stage 1`), `150 ms` (`Stage 2`), and `80 ms` full (`Stage 3`) thresholds.
* **`SKAS0` (Separate Kernel Address Space 0):** User-Mode Linux execution model where guest processes map into dedicated host stub processes (`mm` contexts), making host process conservation (`substrate-initd` thread consolidation and `PhantomProcessList` mitigation) critical.
* **`SUBPQC02`:** 4 KB binary manifest superblock authenticating `base-debian.sqsh` and `initramfs.cpio.zst` with dual independent PQC signature families (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`), dual Merkle roots (`SHA-256` + `BLAKE3-256`), and StrongBox anti-rollback epoch enforcement.
* **`sysdelta`:** Atomic A/B checkpoint mechanism syncing authenticated session changes from `/rw/session_upper` into `/persist/sysdelta.current` under `dpkg` non-blocking shared locks and `16 MB/s` `batch.slice` pacing.
* **Tier A vs. Tier B Graphics:** Adaptive Wayland rendering split between **Tier A** (VirtIO-GPU Venus Vulkan `1.4` + zero-copy `AHardwareBuffer` + `GSK_RENDERER=ngl` on `4+ GB` conformant devices) and **Tier B** (zero-LLVM 2D dirty-rectangle `wl_surface.damage_buffer` over triple-buffered `ASharedMemory` + `GSK_RENDERER=cairo`).
* **`Uid2000Server`:** Optional `com.android.shell` (`u:r:shell:s0`) Binder broker bootstrapped via on-device Wireless Debugging (`AdbPrivilegeBridge.java`), elevating `am memory-limiter ignore`, Phantom Process limits, `logd` `stdout`/`stderr` demux, `/Android/{data,obb}` passthrough, and `BLAKE3` native ELF `.text` caching while locking `adb_wifi_enabled = 0` in `< 3 s`.
