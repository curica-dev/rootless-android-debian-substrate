# 05 — Zero-Flicker Boot Splash, Two-Tier Graphics & Lock-Free Audio

> **Navigation:** [Index](./README.md) | **Previous:** [04 — QR Onboarding, Device Owner & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md) | **Next:** [06 — Multi-Core ARM64 UML Kernel & Two-Lowerdir Storage](./06-uml-kernel-and-overlay-persistence.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Frame-0 (`0 ms`) OLED Boot Splash & Diagnostic Console

Cold launch of a graphical Linux environment inside Android traditionally suffers from white/black activity flashes, uncomposited frames while native shared libraries unpack, or opaque stalls when storage verification runs. `SUBSTRATE-MD-1.0` eliminates every visual glitch through a deterministic **Frame-0 to `Phoc` cross-fade** coordinated across XML starting-window theming, `WorkstationActivity.java`, and `host-c/splash_wayland_bridge.c`.

```mermaid
sequenceDiagram
    participant SF as "SurfaceFlinger (Host)"
    participant Act as "WorkstationActivity (@style/Theme.MobileDebian.Boot)"
    participant Splash as "host-c/splash_wayland_bridge.c"
    participant Boot as "BootOrchestrator + UML /init"
    participant Phoc as "Phoc + debian-greeter"

    Note over SF,Act: 0 ms — Pre-onCreate Window Starting Theme
    SF->>Act: Composite #000000 OLED window + splash_debian_swirl.xml
    Act->>Splash: Hand over ANativeWindow & register ADPF render TID
    Boot->>Splash: Emit SUBSTRATE_STAGE=1 (SUBPQC02 verify + GPU/RAM probe)
    Splash->>SF: Animate #D70A53 progress bar (60/90/120 Hz)
    Boot->>Splash: Emit SUBSTRATE_STAGE=2..4 (dm-verity, zram0, FUSE3, passt, PipeWire)
    Note over Splash: Volume Down toggles live [  OK  ] console overlay
    Boot->>Phoc: Emit SUBSTRATE_STAGE=5 (Launch Phoc xwayland=false)
    Phoc->>Splash: Commit first complete debian-greeter Wayland frame
    Splash->>SF: Execute 150 ms alpha cross-fade -> live Wayland desktop
```

### Pre-`onCreate()` Frame-0 Construction

1. **Zero-Delay Window Starting Background:**
   * `WorkstationActivity` declares `android:theme="@style/Theme.MobileDebian.Boot"` inside `res/AndroidManifest.xml`.
   * Its `android:windowBackground` paints pure **`#000000`** OLED black behind the centered vector Debian swirl (`res/drawable/splash_debian_swirl.xml`).
   * SurfaceFlinger displays this starting window at `0 ms` before `Activity.onCreate()` executes, preventing any white flash or launcher bleed-through.
2. **Cutout-Aware Full-Bleed Surface Handover:**
   * `LauncherTakeover.engageTakeover()` sets `LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS` (`API 30+`) or `SHORT_EDGES` (`API 28–29`) and hides system bars cleanly so the `ANativeWindow` surface passed to `splash_wayland_bridge.c` matches physical panel dimensions 1:1.

### Five Live Progress Markers (`SUBSTRATE_STAGE=1..5`)

`host-c/splash_wayland_bridge.c` drives a hardware-vsync-paced (`60 Hz` / `90 Hz` / `120 Hz`) Debian-crimson (**`#D70A53`**) progress bar across five verifiable boot milestones:

| Marker | Emitting Component | Active Operations Rendered on Progress Bar (`#D70A53`) |
| :--- | :--- | :--- |
| **`SUBSTRATE_STAGE=1`** | `BootOrchestrator.java` | Verifies `SUBPQC02` (`ML-DSA-87` + `SLH-DSA-SHAKE-256s` + `initramfs` `SHA3-512`), reads host `memory.high`, and runs the Vulkan/Venus conformance probe. |
| **`SUBSTRATE_STAGE=2`** | `guest/initramfs/init.c` | Mounts `/proc`, `/sys`, `/dev`, runs kernel `veritysetup open` on `/dev/ubda` (`base-debian.sqsh`), and initializes `zram0` swap (`lz4`/`zstd`). |
| **`SUBSTRATE_STAGE=3`** | `guest/initramfs/init.c` | Mounts `/rw` `tmpfs` and pre-auth overlay, reclaims 100% of `initramfs` rootfs pages via `reclaim_initramfs_dir()`, pivots to `/newroot`, and execs `/sbin/substrate-initd`. |
| **`SUBSTRATE_STAGE=4`** | `substrate-initd` | Configures `critical.slice`/`apps.slice`/`batch.slice`, mounts `/android` (`android-bridge-fs`), starts `passt`, and initializes PipeWire + `libspa-substrate-aaudio`. |
| **`SUBSTRATE_STAGE=5`** | `Phoc` + `debian-greeter` | `Phoc` commits the first complete `debian-greeter` Wayland frame onto the bridge surface, triggering the `150 ms` cross-fade. |

### Interactive `[  OK  ]` Diagnostic Console (`Volume Down`)

* Pressed **Volume Down** events are captured inside `LauncherTakeover.interceptHardwareChord()` (`!volUpHeld && ev.getRepeatCount() == 0`) before input forwarding attaches.
* Toggling diagnostic mode renders real-time `/dev/console` status lines (`[  OK  ] Verified base-debian.sqsh via dm-verity`, etc.) directly over the `#000000` OpenGL/2D canvas inside `splash_wayland_bridge.c` without pausing boot or surfacing Android dialogs.
* When `Phoc` signals its initial frame commit, `splash_wayland_bridge.c` performs a smooth **`150 ms` alpha cross-fade** straight into `debian-greeter`.

---

## Adaptive Two-Tier Wayland & GPU Display Pipeline

Loading LLVM/Mesa software rasterizers (`libllvm19`) on `2–3 GB` devices or older SoC GPU drivers consumes over `100 MiB` of precious RAM while still dropping frames. At boot, `BootOrchestrator.java` executes a host Vulkan `1.1+` / `virglrenderer --venus` conformance probe paired with RAM tier checks to select either **Tier A** or **Tier B**:

```mermaid
flowchart TD
    Boot["BootOrchestrator GPU & RAM Probe"] --> Check{"RAM >= 4 GB AND Vulkan 1.1+ Venus Probe Pass?"}
    Check -->|"Yes (Tier A)"| Venus["Attach host virglrenderer --venus via virtio_uml"]
    Venus --> AHB["Zero-Copy AHardwareBuffer Swapchains"]
    AHB --> NGL["Set GSK_RENDERER=ngl in Phoc / GTK4 + mesa-vulkan-drivers"]
    NGL --> SF["ANativeWindow Composite (60/90/120 Hz + ADPF Render Thread)"]

    Check -->|"No (Tier B: 2-3 GB or Vendor Driver Fail)"| Cairo["Zero-LLVM 2D Pipeline: GSK_RENDERER=cairo"]
    Cairo --> Anim["gtk-enable-animations=false (<= 3 GB RAM)"]
    Anim --> Dirty["wl_surface.damage_buffer Dirty-Rect Blit over 3x ASharedMemory"]
    Dirty --> SF
```

### Tier A vs. Tier B Engineering Comparison

| Property | Tier A: Hardware VirtIO-GPU Venus Vulkan `1.4` | Tier B: Zero-LLVM 2D Dirty-Rectangle Pipeline |
| :--- | :--- | :--- |
| **Activation Criteria** | `4+ GB` RAM **and** host passes Vulkan `1.1+` / `virglrenderer --venus` conformance probe. | `2–3 GB` RAM devices **or** vendor GPUs failing the Venus conformance probe (including Target Legacy Cortex-A53). |
| **Buffer Transport** | `virtio_uml` attached to host `virglrenderer --venus` exchanging zero-copy `AHardwareBuffer` swapchain handles across UML. | Triple-buffered `ASharedMemory` ring allocated across host/guest; `splash_wayland_bridge.c` blits strictly across changed `wl_surface.damage_buffer` regions. |
| **GTK4 / Mesa Environment** | `GSK_RENDERER=ngl` + `mesa-vulkan-drivers` hardware acceleration inside `Phoc` and GTK4 apps. | `GSK_RENDERER=cairo` with **zero `libllvm19` load** (`~0 MiB` shader compiler RSS); forces `gtk-enable-animations=false` on `<= 3 GB` devices. |
| **Frame Pacing & ADPF** | `splash_wayland_bridge.c` binds the `ANativeWindow` render thread TID to ADPF `APerformanceHintSession`, driving `60`, `90`, or `120 Hz` (`/android/ui/display/refresh_rate`). | Identical `60` / `120 Hz` `ANativeWindow` pacing and ADPF render-thread frequency boosting with minimal CPU/RAM footprint. |
| **Runtime Resilience** | Telemetry reported via `/android/ui/display/info.json`. | Zero software-shader OOM risk; immune to vendor Vulkan driver crashes. |

### Triple-Buffered Dirty-Rectangle Blitting Mechanics (Tier B)

1. Guest `Phoc` maintains three rotating `ASharedMemory` framebuffers shared directly with `host-c/splash_wayland_bridge.c` via Binder `ParcelFileDescriptor`.
2. When GTK4/Cairo renders a partial update (for example, typing in `ptyxis` or dragging a slider), `Phoc` tracks exact `wl_surface.damage_buffer` bounding boxes.
3. `splash_wayland_bridge.c` wakes only for damaged regions, copies solely the modified pixel spans into the locked `ANativeWindow` buffer (`ANativeWindow_lock` with dirty `ARect`), and posts at vsync (`60`/`120 Hz`), keeping memory bandwidth and CPU overhead low even on quad-core Cortex-A53 SoCs.

---

## External USB-C / HDMI Monitor Mode & OLED Curtain

`WorkstationActivity` registers a `DisplayManager.DisplayListener` to track external USB-C DisplayPort Alt-Mode and HDMI monitors under Android 17 `LockTask` secondary-display rules:

```mermaid
stateDiagram-v2
    [*] --> PhoneInternal: Built-in Panel Active
    PhoneInternal --> NativeCurtain: External 16:9/16:10 Monitor Attached (mode="native_curtain")
    NativeCurtain --> PhoneInternal: External Monitor Detached
    PhoneInternal --> MirrorMode: Write /android/ui/display/external_mode = "mirror"
    MirrorMode --> PhoneInternal: External Monitor Detached
    PhoneInternal --> HeadlessCurtain: Screen-Off w/ Build > NotVis_Cap OR Manual oled_curtain=1
    HeadlessCurtain --> PhoneInternal: User Wake / Build Complete
```

### Monitor Mode Behaviors

* **`"native_curtain"` (Automatic Default on `16:9` / `16:10` External Attach):**
  * Queries the external display's native pixel resolution and refresh rate via Android `Display.Mode`.
  * Resizes `Phoc`'s primary Wayland output cleanly to match the external monitor (delivering true desktop proportions with zero smartphone letterboxing).
  * Sets `/android/ui/display/oled_curtain = 1` on the phone screen, painting pure `#000000` zero-watt OLED pixels while keeping `WorkstationActivity` `Visible` to prevent `MemoryLimiter` throttling.
* **`"mirror"`:** Mirrors the primary compositor canvas directly onto the secondary display.
* **Display Controls (`/android/ui/display/`):** `brightness` (`0..255`), `auto_brightness` (`1|0`), `refresh_rate` (`60|90|120`), `dpi`, `external_mode`, and `oled_curtain` (`1|0`).

---

## Lock-Free PipeWire `1.4.2` <-> Host `AAudio` Real-Time Audio

Audio never crosses `/android` FUSE3 (`android-bridge-fs`). Routing `48 kHz` audio through FUSE RPCs would incur allocator stalls, userland context-switch jitter, and dropouts under memory pressure. Instead, `SUBSTRATE-MD-1.0` runs a lock-free shared-memory pipeline directly between PipeWire and Android `AAudio`:

```mermaid
flowchart LR
    Apps["Debian Apps (Amberol, Clapper, Browser, PipeWire-Pulse/ALSA)"] --> PW["PipeWire 1.4.2 + WirePlumber (critical.slice, vCPU 0 SCHED_FIFO)"]
    PW --> SPA["guest/audio/libspa_substrate_aaudio.c"]
    SPA -->|"Lock-Free SPSC Write (48 kHz Interleaved PCM)"| SHM["64 KB ASharedMemory Ringbuffer"]
    SPA -->|"Notify Consumer"| EFD["eventfd (Cross-Domain Signal)"]
    SHM --> AAB["host-c/aaudio_ring_bridge.c (ADPF Callback Thread)"]
    EFD --> AAB
    AAB -->|"AAUDIO_PERFORMANCE_MODE_LOW_LATENCY"| HAL["Android AAudio / AudioHAL"]
    Media["SubstrateMediaService (WIU FGS + MediaSession)"] -.->|"Keeps Audio Active on Screen-Off"| AAB
```

### Shared-Memory SPSC Ringbuffer & Adaptive Quantum Protocol

1. **Guest PipeWire SPA Sink (`guest/audio/libspa_substrate_aaudio.c`):**
   * Installed at `/usr/lib/aarch64-linux-gnu/spa-0.2/substrate/libspa-substrate-aaudio.so`, serving `pipewire`, `pipewire-pulse`, `pipewire-alsa`, and `wireplumber`.
   * Executes inside `critical.slice` on **vCPU 0** (`SCHED_FIFO`), writing `48,000 Hz` interleaved PCM frames into a **`64 KB` `ASharedMemory`** lock-free single-producer/single-consumer ringbuffer using acquire/release atomic read/write cursors and signaling the host bridge via **`eventfd`**.
2. **Host Low-Latency `AAudio` Consumer (`host-c/aaudio_ring_bridge.c`):**
   * Opens an `AAudioStream` with **`AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`** and registers its real-time callback TID with Android's **ADPF `APerformanceHintSession`** (alongside UML vCPU 0 and the `ANativeWindow` render thread).
   * Binds **`SubstrateMediaService`** (`mediaPlayback` While-In-Use FGS + active `MediaSession`) so Android 17 keeps audio priority intact during screen-off transitions.
   * On Bluetooth A2DP/LE-Audio or wired headset connect/disconnect (`AAUDIO_ERROR_DISCONNECTED`), an asynchronous host error handler tears down and reopens the `AAudioStream` transparently without breaking PipeWire client links.
3. **PSI-Driven Dynamic Quantum Scaling (`/android/ui/audio/state.json`):**
   * **Normal Desktop (`256/48000`):** `5.3 ms` buffer quantum for low-latency UI audio, calls, and video playback.
   * **PSI Stage 1 / Contention (`1024/48000`):** Automatically increases PipeWire's quantum to `21.3 ms`, ensuring **zero audio Xruns** even under the 4-thread CPU+RAM bomb or `make -j8` saturation.
4. **Zero-HUD Volume Mixer (`/android/ui/audio/`):**
   * `volume_media`, `volume_call`, `volume_ring` (`"0".."100"`), and `mute_mic` (`"1"|"0"`) adjust Android audio streams directly while `LauncherTakeover` intercepts physical `KEYCODE_VOLUME_UP`/`DOWN` keys so OEM volume bars never appear.

---

## ADPF Real-Time Thread Binding & Diagnostics

To prevent Android's Energy-Aware Scheduler (EAS) from scheduling interactive rendering or audio callbacks onto underclocked efficiency cores during bursts, `WorkstationActivity` and `BootOrchestrator` enroll three exact host Linux TIDs into a unified Android Dynamic Performance Framework (**`APerformanceHintSession`**) targeting the active frame deadline (`16.6 ms` at `60 Hz` / `8.3 ms` at `120 Hz`):

| Enrolled Host Linux TID | Owner Component | Latency Guarantee |
| :--- | :--- | :--- |
| **UML `vCPU 0` Thread** | `libuml_kernel.so` (`0001-arm64-um-core-smp.patch`) | Keeps guest `Phoc`, `PipeWire`, `android-bridge-fs`, and `substrate-initd` boosted on big/mid cores cleanly. |
| **`ANativeWindow` Render Thread** | `host-c/splash_wayland_bridge.c` | Eliminates SurfaceFlinger buffer submission stalls in both Tier A Venus and Tier B Cairo dirty-rect modes. |
| **`AAudio` Stream Callback Thread** | `host-c/aaudio_ring_bridge.c` | Sustains glitch-free `48 kHz` consumer draining of the `64 KB` `ASharedMemory` ringbuffer across screen-off transitions. |

### Display & Audio Runtime Inspection Checklist

* Verify `Phoc` pure-Wayland mode: confirm `/etc/phosh/phoc.ini` sets `xwayland = false` and `XWayland` processes are absent (`pgrep -a Xwayland` returns non-zero).
* Confirm active display tier: `cat /android/ui/display/info.json` reports `"venus_vulkan"` (`GSK_RENDERER=ngl`) on `4+ GB` conformant flagships or `"cairo_dirty_rect"` (`GSK_RENDERER=cairo`, zero `libllvm19` mapped in `/proc/*/maps`) on Target Legacy devices.
* Monitor PipeWire SPA quantum scaling: `cat /android/ui/audio/state.json` confirms `48000 Hz` sample rate and clean `256` <-> `1024` quantum shifts without `Xrun` counter increments during CPU/RAM load.

```json
// /android/ui/display/info.json
{
  "tier": "venus_vulkan",
  "gsk_renderer": "ngl",
  "internal": { "width": 1080, "height": 2400, "refresh_hz": 120, "dpi": 420 },
  "external": { "connected": false, "mode": "native_curtain" },
  "oled_curtain": 0
}
```

```json
// /android/ui/audio/state.json
{
  "sample_rate_hz": 48000,
  "quantum_frames": 256,
  "ring_bytes": 65536,
  "xruns": 0,
  "route": "speaker"
}
```

---

> **Navigation:** [Index](./README.md) | **Previous:** [04 — QR Onboarding, Device Owner & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md) | **Next:** [06 — Multi-Core ARM64 UML Kernel & Two-Lowerdir Storage](./06-uml-kernel-and-overlay-persistence.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
