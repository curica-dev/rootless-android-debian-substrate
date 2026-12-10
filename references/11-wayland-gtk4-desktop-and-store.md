# 11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Unified Store

> **Navigation:** [Index](./README.md) | **Previous:** [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](./10-networking-dns-and-settings-sync.md) | **Next:** [12 — Six-Milestone Implementation & Hardware Verification Gates](./12-milestones-and-verification-gates.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Pure-Wayland Unified Stack & Asynchronous UI Invariant

Every user-facing desktop application inside `base-debian.sqsh` (`~240 MB`) shares a single cohesive runtime: **GTK4 + Libadwaita + GStreamer 1.0 + PipeWire `1.4.2`**. Standardizing on a single modern toolkit eliminates duplicated X11, GTK3, Qt, or Electron dependencies—preserving scarce flash capacity on `16–32 GB` phones and ensuring uniform adaptive layouts, touch scrolling, and dark/light styling across every screen.

The graphical session executes atop **`Phoc`** with XWayland permanently disabled (`xwayland = false` in `/etc/phosh/phoc.ini`, cutting `+3.1 ms` compositor latency and eliminating X11 protocol attack surfaces) and edge-gesture protection enabled via `View.setSystemGestureExclusionRects()` inside `WorkstationActivity.java`.

```mermaid
flowchart LR
    GTK["GTK4 / Libadwaita Main Thread (< 16.6 ms Frame Budget)"] -->|"Spawn Async Request"| GTask["GLib GTask Worker Pool"]
    GTK -->|"Poll Non-Blocking Stream"| GUIS["GUnixInputStream (FUSE_POLL)"]
    GTask -->|"/android/* Read/Write (250 ms Deadline)"| FUSE["android-bridge-fs (io_uring)"]
    GUIS -->|"/android/*/events JSONL"| FUSE
    FUSE -->|"Even under 500 ms Binder Delay"| GTK
```

> [!IMPORTANT]
> **Mandatory Non-Blocking GTK Main-Loop Contract:** Every custom Substrate GTK4 binary (`debian-greeter`, `workstation-shell`, `android-window-host`, `workstation-calls`, `workstation-settings`, `workstation-store`) is strictly prohibited from executing synchronous `open()`/`read()`/`write()` calls to `/android/*` on the GTK main loop. All scalar reads/writes execute on asynchronous **`GTask`** worker threads, while event streams (`*/events`, `sms_inbox.jsonl`, notification updates) attach as non-blocking **`GUnixInputStream`** sources driven by `FUSE_POLL`. Even when `500 ms` of synthetic Android Binder latency is injected at Layer 2, Wayland compositing sustains `< 16.6 ms` frame times (`60+ FPS`).

---

## Complete OEM Surface Interception & Replacement Matrix

`SUBSTRATE-MD-1.0` ensures the user never drops abruptly into stock OEM Android UI chrome. Every system overlay is intercepted at Layer 1/2 (`SurfaceInterceptor.java`, `TelecomDialerService.java`, `LauncherTakeover.java`, `DpmAdmin.java`) and replaced by adaptive Libadwaita components inside `Phoc`:

| Suppressed OEM Visual Surface | Host Interception Mechanism (L1/L2) | `/android/*` Bridge Endpoint | GTK4 / Wayland Replacement (L3) |
| :--- | :--- | :--- | :--- |
| **Stock OEM Launcher & Recents** | `addPersistentPreferredActivity(CATEGORY_HOME)` + `LockTaskMode` (`LOCK_TASK_FEATURE_NONE`) + `setApplicationHidden` | `/android/system/oem/*` | `workstation-shell` (`Phoc` mobile home & app grid) |
| **OEM Lockscreen / Keyguard** | `dpm.setKeyguardDisabled(admin, true)` on credential-free User 0 | `/android/security/{luks_seal,biometric/*}` | `debian-greeter` (touch PIN pad, OSK & fingerprint unlock) |
| **Android Status & Navigation Bars** | `dpm.setStatusBarDisabled(admin, true)` + `WindowInsetsController.hide()` + `setSystemGestureExclusionRects()` | `/android/ui/display/cutout_mode` | `workstation-shell` cutout-aware `libgtk4-layer-shell0` top bar |
| **Stock OEM Volume & Brightness HUD** | `LauncherTakeover.interceptHardwareChord()` (`KEYCODE_VOLUME_UP/DOWN`) + brightness hooks | `/android/ui/audio/*`, `/android/ui/display/brightness` | `workstation-shell` transient Libadwaita OSD pills |
| **Android Power / Restart Menu** | Hardware chord override + `4.0 s VolUp + VolDown` host recovery escalation | `/android/system/power_ctl` | `workstation-shell` Power / Lock / Reboot / Recovery dialog |
| **Stock Incoming Call & In-Call Screen** | `TelecomDialerService` (`InCallService` + `ROLE_DIALER` / `ACTION_CHANGE_DEFAULT_DIALER`) | `/android/telephony/*` | `workstation-calls` + `workstation-shell` call banner |
| **Android Notification Shade** | `SurfaceInterceptor` (`NotificationListenerService` + inline `RemoteInput` capture) | `/android/ui/notifications/*` | `workstation-shell` interactive notification banners & drawer |
| **Bluetooth Pairing PIN / Confirm Modal** | `SurfaceInterceptor` pairing request broadcast capture | `/android/bluetooth/pairing/*` | `workstation-shell` / `workstation-settings` GTK4 pairing dialog |
| **USB OTG Attachment Prompt** | `SurfaceInterceptor` (`UsbManager` attachment receiver) + locked `setUsbDataSignalingEnabled` | `/android/hw/usb/*` | `workstation-shell` / `workstation-settings` USB claim prompt |

---

## Core Desktop, Greeter & Mobile Subsystem Specifications

### 1. Login, Lockscreen & Session Unlocker (`guest/greeter/debian_greeter.c`)

* **Immutable Pre-Login Isolation:** Executes inside `critical.slice` atop the ephemeral `/rw/greeter_upper` overlay while `/persist` remains LUKS2-encrypted and physical host USB data signaling stays cut (`dpm.setUsbDataSignalingEnabled(false)`).
* **Authentication Modes & Backoff:**
  * Adaptive touch PIN pad for quick phone unlock plus full UTF-8 passphrase input driven by `phosh-osk-stub`.
  * Optional hardware fingerprint/biometric verification via `/android/security/biometric/{available,start,stop,events}`.
  * Exponential retry backoff (`0, 0, 0, 30, 60, 300 s`) enforced at Layer 2 by `pqc_verify_seal.c` and rendered cleanly inside `debian-greeter` without locking out boot diagnostics.
* **Post-Authentication Session Pivot:**
  1. Sends greeter secret over `/android/security/luks_seal` (`0600`) -> receives 64-byte derived key via `memfd`.
  2. Executes `cryptsetup open --allow-discards --persistent --perf-no_read_workqueue --perf-no_write_workqueue`, runs `fsck.f2fs -a` if needed, and mounts `F2FS` `/persist` (`noatime,lazytime,nodiscard`).
  3. Re-enables host USB data signaling (`setLockedUsbProtection(false)`).
  4. Triggers `substrate-initd` to perform the two-lowerdir `/persist/sysdelta.current:/ro` session pivot, bind-mounting `/persist/home` and `/persist/apt-cache` and launching the user's `workstation-shell` session.

### 2. Pure-Wayland Compositor, OSK & Shell (`Phoc` + `phosh-osk-stub` + `workstation-shell`)

* **`Phoc` & `phosh-osk-stub` (with `squeekboard`):**
  * Delivers fluid `60/120 Hz` gesture navigation, orientation tracking, predictive completion, terminal extra-key bar (`Ctrl`, `Alt`, `Esc`, `Tab`, arrows), and dedicated numeric/PIN layouts.
* **`guest/desktop/workstation_shell.c` (`libgtk4-layer-shell0`):**
  * **Cutout-Aware Top Bar:** Reads `/android/settings/display/cutout_mode` to pad safely around punch-hole cameras and display notches while rendering clock, Dual-SIM signal strength, Wi-Fi state, battery telemetry, and the live **RAM Pill**.
  * **Zero-Fault RAM-Pill Task Killer:** Tapping the RAM indicator pill opens an `mlockall`-resident popover listing active `/sys/fs/cgroup/apps.slice/app-*.scope` entries sorted by `memory.current` with one-tap **Force Kill** triggers; long-pressing any window's close button dispatches `KILL_SCOPE <scope>` directly to `substrate-initd` with zero disk or swap page faults.
  * **Quick Settings Drawer:** Instant async `GTask` toggles for Wi-Fi, Cellular data, Hotspot, Bluetooth, External Monitor (`mirror` vs. `native_curtain`), OLED Curtain (`oled_curtain = 1`), Torch, and Auto-Brightness.
  * **OSD Pills & Interactive Notification Banners:** Transient Libadwaita volume/brightness pills, plus live notifications supporting inline UTF-8 `RemoteInput` replies (`/android/ui/notifications/items/<id>/reply`) and button actions.
  * **Swipe-Down Terminal Drawer:** Always-accessible **`libvte-2.91-gtk4-0`** slide-down terminal anchored directly inside the shell.

### 3. Dual-SIM Cellular Telephony (`guest/desktop/workstation_calls.c`)

* Connects via `GTask` + `GUnixInputStream` (`FUSE_POLL`) to `/android/telephony/*` (`TelecomDialerService.java` `InCallService`).
* Manages `DSDS` and `DSDA` Dual-SIM defaults (`default_voice`, `default_data`, `default_sms`) and reads per-SIM carrier/signal/VoLTE/5G state from `/android/telephony/sims/<slot_id>/info.json`.
* Provides incoming call banners over `Phoc`, active-call controls (Answer, Hangup, Hold, Mute, DTMF dialpad, audio routing across `earpiece`, `speaker`, `bluetooth`, and `wired`), optional `16 kHz` `s16le` downlink capture (`audio_rx.pcm` when `voice_pcm_rx == true`), interactive carrier **USSD** short-code runner, and threaded **SMS** chat views.

### 4. GNOME 48 Pure-GTK4 Application Suite

| Application | Binary / Package | Mobile Debian Integration |
| :--- | :--- | :--- |
| **Terminal** | `ptyxis` | Container-aware profiles switching cleanly between **UML Debian Shell** and **`native-run` Bare-Metal Session** (with big.LITTLE core affinity options). |
| **Files** | `nautilus` | Seamless file management across `/home` (`F2FS` LUKS2) and zero-copy `FUSE_PASSTHROUGH` `/android/storage/{shared,external_sd,appdata,obb}`. |
| **Text & Documents** | `gnome-text-editor`, `papers`, `loupe` | Lightweight pure-GTK4 text/code editor, PDF/document viewer (accepting RAM pipes from `apk-run`), and image viewer. |
| **Media Playback** | `clapper`, `amberol` | GStreamer `1.0` video and music players streaming through `PipeWire 1.4.2` -> `libspa-substrate-aaudio`. |
| **Daily Utilities** | `gnome-calculator`, `gnome-clocks` | Adaptive mobile-width GTK4 utilities synced to IANA timezone settings. |

### 5. Unified Settings (`workstation-settings`) & Store (`workstation-store`)

* **`guest/desktop/workstation_settings.c` (`AdwNavigationSplitView`):**
  * Adaptive multi-pane configuration UI covering `/android/settings/*` (locales/XKB, timezone/NTP, Root CAs, HTTP/PAC proxy, override APNs, UI scale, `sysdelta` schedule), `/android/net/*` (`parallel_dot` vs. `unified_lan_vpn`, `passt` forwards, Wi-Fi/Ethernet static IP, hotspot), `/android/bluetooth/*`, and `/android/apk/governor/*`.
  * Provides the guided on-device 6-digit **Wireless Debugging (`UID 2000`) Pairing Wizard** (`/android/system/uid2000/*`) and the confirmation-guarded **1-Click Restore Stock Android** button (`/android/system/oem/restore`).
* **`guest/desktop/workstation_store.c` & `guest/desktop/android_window_host.c`:**
  * **Debian `apt` (AppStream):** Browses, installs, and removes Debian `13.8` packages inside `batch.slice`, automatically invoking `DPkg::Post-Invoke` -> `sysdelta` atomic persistence.
  * **F-Droid (`index-v2.json`):** Downloads and cryptographically verifies F-Droid `index-v2.json` catalogs and `.apk` hashes/signatures, triggers silent Device Owner installation via `/android/apk/install`, fetches `/android/apk/packages/<pkg>/icon.png` + `info.json`, and generates native `.desktop` launcher entries:
    ```ini
    [Desktop Entry]
    Type=Application
    Name=VLC
    Icon=/var/lib/substrate/apk-icons/org.videolan.vlc.png
    Exec=/usr/bin/apk-run org.videolan.vlc
    Categories=AudioVideo;Player;
    ```
  * **`android-window-host`:** Wraps launched APKs inside resizable **`[APK]` `VirtualDisplay` GTK4 windows** inside `Phoc`, sending live `WxH@DPI` resize commands to `/android/apk/packages/<pkg>/resize` and automatically transitioning cleanly to `LockTask` handoff when an APK sets `FLAG_SECURE` or runs on platforms lacking `ADD_TRUSTED_DISPLAY`.

---

## Asynchronous GTK4 Implementation Pattern (`GTask` + `GUnixInputStream`)

Every custom Substrate GTK4 binary enforces strict separation between Wayland UI rendering and `/android/*` FUSE3 I/O so `Phoc` frame pacing never degrades under host Binder stalls:

1. **Scalar State Writes & Telemetry Reads (`GTask`):**
   * Control actions (toggling Wi-Fi, setting brightness, triggering `app-kill`, sending USSD codes, or initiating 1-Click OEM Restore) dispatch a `GTask` onto GLib's thread pool (`g_task_run_in_thread()`).
   * The worker performs `open()` / `read()` / `write()` / `close()` against `/android/*` (bounded by `android-bridge-fs`'s `250 ms` `ControlBus` timeout) and posts UI widget updates back onto the GTK main thread via `g_task_return_pointer()` / `GAsyncReadyCallback`.
2. **Passive Event Feeds (`GUnixInputStream` + `FUSE_POLL`):**
   * Continuous JSONL feeds (`/android/system/events`, `/android/telephony/events`, `/android/ui/notifications/events`, `/android/net/events`) are opened with `O_NONBLOCK` and wrapped via `g_unix_input_stream_new()` + `g_pollable_input_stream_create_source()`.
   * Because `android-bridge-fs` services `poll()` using `FUSE_POLL` without blocking worker threads, idle GTK4 UI components wake strictly when new bytes enter the `64 KB` ringbuffer—sustaining `< 16.6 ms` (`60+ FPS`) frame times even under `500 ms` injected Android Binder latency.

## Dual-SIM Telephony State Flow (`workstation-calls`)

```mermaid
stateDiagram-v2
    [*] --> Idle: Monitoring /android/telephony/events
    Idle --> Ringing: JSONL RINGING (Incoming E.164 + SIM slot 1/2)
    Idle --> Dialing: Write "<slot> <e164>" to calls/start
    Ringing --> Active: Write call_id to calls/answer
    Ringing --> Idle: Write call_id to calls/stop (Reject)
    Dialing --> Active: JSONL ACTIVE
    Active --> Held: Write "1" to calls/hold
    Held --> Active: Write "0" to calls/hold
    Active --> Idle: JSONL ENDED / calls/stop
```

* **Telephony Controls:** While `Active`, users switch audio outputs dynamically via `/android/telephony/calls/route` (`earpiece`, `speaker`, `bluetooth`, `wired`), emit `DTMF` digits (`0..9`, `*`, `#`), mute uplink audio (`calls/mute`), or capture `16 kHz` `s16le` downlink frames (`calls/audio_rx.pcm`) when the modem HAL reports `voice_pcm_rx == true`.
* **Integrated SMS & USSD:** `workstation-calls` binds `/android/telephony/sims/<1|2>/sms_inbox.jsonl` (`FUSE_POLL`), `sms_send`, and `O_RDWR` `ussd` transactions cleanly within the same Libadwaita application.

## Unified Software Store Verification Pipeline (`workstation-store`)

1. **Debian `apt` Track:**
   * Queries `AppStream` catalogs inside `batch.slice` (`cpu.weight = 25`, `io.max = 16 MB/s`, `memory.high = 25%` of `apps.slice`) and executes `apt` transactions over `OpenSSL 3.5` hybrid PQC TLS (`X25519MLKEM768`).
   * Upon `dpkg` completion, `/etc/apt/apt.conf.d/99-substrate-sync` runs `/usr/bin/app-kill --notify-apt-sync`, triggering `substrate-initd` to stage `/rw/session_upper` safely into the next `BLAKE3` A/B `/persist/sysdelta.current` slot.
2. **F-Droid (`index-v2.json`) Track:**
   * Fetches signed `index-v2.json` metadata over PQC TLS, verifies package cryptographic signatures and SHA-256 digests prior to touching Device Owner install APIs, and writes the verified `.apk` path to `/android/apk/install`.
   * Once `DpmAdmin` finishes silent installation, `workstation-store` fetches `/android/apk/packages/<pkg>/icon.png` and `info.json` and writes the `.desktop` entry targeting `apk-run` / `android-window-host`.

## Ergonomics, Edge Gestures & OSK Adaptation

* **Edge-Gesture Immunity:** `WorkstationActivity` sets `View.setSystemGestureExclusionRects()` along screen margins so Android's gesture-navigation swipe areas never hijack `workstation-shell` drawer swipes or `Phoc` window drags.
* **Cutout & Notch Safety:** `workstation-shell` reads `/android/settings/display/cutout_mode` on startup and orientation changes to keep top-bar status icons, clock, and RAM Pill clear of front-facing camera cutouts.
* **Hardware Keyboard vs. Touch OSK:** `phosh-osk-stub` (with `squeekboard` layout definitions) raises automatically on text-entry focus during touch operation, offering terminal control rows (`Ctrl`, `Alt`, `Esc`, `Tab`, directional arrows) in `ptyxis` and numeric grids in `debian-greeter` and `workstation-calls`, while retracting when external USB/Bluetooth keyboards attach.

### `workstation-shell` Layer-Shell Surface Layout (`libgtk4-layer-shell0`)

| Shell Region | Layer-Shell Anchor / Pinning | Primary Interactive Elements |
| :--- | :--- | :--- |
| **Top Status Bar** | Top edge, cutout-padded (`cutout_mode`) | Time/date, Dual-SIM signal & carrier, Wi-Fi/hotspot icon, battery %, and **RAM Pill**. |
| **RAM-Pill Task Killer Drawer** | `mlockall`-pinned overlay in `critical.slice` | Lists `/sys/fs/cgroup/apps.slice/app-*.scope` ranked by `memory.current` with zero-fault **Force Kill** triggers. |
| **Quick Settings Shade** | Swipe-down top overlay | Toggles for Wi-Fi, Cellular, Hotspot, Bluetooth, `native_curtain` / `mirror`, `oled_curtain`, Torch, Brightness, and Volume. |
| **Notification Banners & OSDs** | Transient top overlay | Interactive Android notification cards (`RemoteInput` inline replies & actions) plus smooth GTK4 Volume/Brightness OSD pills. |
| **Terminal Drawer** | Swipe-down `libvte-2.91-gtk4-0` panel | Instant overlay Linux shell accessible over any running desktop or `[APK]` window. |

### `workstation-settings` Panel Map (`AdwNavigationSplitView`)

| Settings Category | Underlying `/android/*` Nodes | Key Interactive Controls |
| :--- | :--- | :--- |
| **Network & DNS** | `/android/net/{wifi,ethernet,dns.json,ports/forward.json,hotspot}` | Wi-Fi AP picker, static IP editor, `parallel_dot` vs. `unified_lan_vpn` selector, `passt` LAN port rules, SoftAP hotspot config. |
| **Locale, Time & Proxy** | `/android/settings/{locale.json,datetime/*,network/proxy.json,security/ca_certs}` | Region/XKB selector (`localedef`), IANA timezone, NTP server, HTTP/PAC proxy, custom Root CA importer. |
| **Display & Storage** | `/android/ui/display/*`, `/android/settings/storage/sync_policy.json` | Brightness, `60/90/120 Hz` refresh rate, scale, external `native_curtain` vs. `mirror`, `sysdelta` sync schedule. |
| **Cellular & APNs** | `/android/telephony/*`, `/android/settings/cellular/apns.json` | Dual-SIM default voice/data/SMS switcher, roaming toggle, custom MVNO/IoT override APN editor. |
| **Privileges & Recovery** | `/android/system/{uid2000/*,oem/restore}`, `/android/apk/governor/*` | Guided 6-digit Wireless Debugging pairing wizard, APK memory governor tiers, **1-Click Restore Stock Android**. |

### `ptyxis` Container-Aware Terminal Profiles

| Profile | Execution Target | Intended Use |
| :--- | :--- | :--- |
| **Mobile Debian (UML)** | Guest bash inside `apps.slice/app-ptyxis-*.scope` | Full Debian `13.8` POSIX shell, `apt`, `systemctl`/`app-kill`, `/android/*` inspection, legacy 4 KB compatibility. |
| **Bare-Metal Host (`native-run`)** | `/usr/bin/native-run --cores=big /bin/bash` | High-throughput native builds (`clang`, `make -j8`, `zstd`, Go/Rust) directly on host big cores without UML syscall cost. |

---

> **Navigation:** [Index](./README.md) | **Previous:** [10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings](./10-networking-dns-and-settings-sync.md) | **Next:** [12 — Six-Milestone Implementation & Hardware Verification Gates](./12-milestones-and-verification-gates.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
