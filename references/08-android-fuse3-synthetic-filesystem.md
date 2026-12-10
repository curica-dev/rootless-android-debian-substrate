# 08 — The Non-Blocking `/android` Synthetic Filesystem (11 Orthogonal Domains)

> **Navigation:** [Index](./README.md) | **Previous:** [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md) | **Next:** [09 — `native-run` & `apk-run` Execution Engines](./09-native-run-and-apk-run-engines.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Non-Blocking FUSE3 Engine Architecture (`guest/fuse/android_bridge_fs.c`)

`android-bridge-fs` executes inside `critical.slice` (`mlockall`, `oom_score_adj = -950`) and mounts the unified `/android` bridge hierarchy. To prevent traditional FUSE thread-pool exhaustion and Android Binder stalls from putting desktop callers into `D`-state deadlock, it enforces four strict transport guarantees:

```mermaid
flowchart LR
    Callers["Guest Desktop (GTask) & CLI (native-run / apk-run)"] -->|"FUSE_POLL + O_NONBLOCK 64KB Rings"| KernelFUSE["UML Kernel FUSE (io_uring, max_bg=128, FOPEN_DIRECT_IO)"]
    StorageCallers["Guest File Apps (Nautilus / Compilers)"] -->|"/android/storage/*"| Pass["FUSE_PASSTHROUGH (max_stack_depth=1)"]
    Pass --> HostFS["/run/substrate-hostfs (hostfs)"]
    KernelFUSE --> Daemon["android-bridge-fs (critical.slice, mlockall, 1 Hz HB)"]
    Daemon -->|"250 ms Deadline AF_UNIX / Binder"| Host["ControlBus.java (L2 Host)"]
    Initd["substrate-initd"] -->|"Reads /run/substrate-fuse.hb + waiting"| Watchdog["5 s Stall -> abort + < 200 ms Respawn"]
    Watchdog -.-> KernelFUSE
```

1. **`CONFIG_FUSE_IO_URING=y` Shared-Memory Ring Transport:** Sets `/sys/module/fuse/parameters/enable_uring = 1` at startup and mounts `/android` with `-o io_uring,max_background=128,congestion_threshold=96`, avoiding per-operation kernel/userspace `read`/`write` copy overhead.
2. **Zero-Thread-Parking `FUSE_POLL` Ring Buffers:** Every `*/events` JSONL stream and `/android/apk/packages/<pkg>/io/{stdout,stderr}` pipe implements `fuse_lowlevel_ops.poll` (`FUSE_POLL`) backed by `O_NONBLOCK` `64 KB` lock-free ring buffers. Idle event watchers consume **zero parked FUSE worker threads** and **zero `max_background` slots**.
3. **Same-Kernel `FUSE_PASSTHROUGH` Storage:** Mounts Android's `/storage/emulated/0` (and removable microSD, plus `/Android/{data,obb}` when `UID 2000` is active) onto a root-only internal UML `hostfs` mountpoint (`/run/substrate-hostfs`). `android-bridge-fs` registers backing file descriptors via `ioctl(fuse_fd, FUSE_DEV_IOC_BACKING_OPEN, &map)` (`max_stack_depth = 1`), delivering true zero-copy kernel I/O under `/android/storage/*`.
4. **Direct I/O & `250 ms` Circuit Breaker:** All synthetic JSON/control nodes set `FOPEN_DIRECT_IO` and explicit `open` handlers (eliminating page-cache writeback reclaim deadlocks). Synchronous scalar/JSON `ControlBus` RPCs enforce a **`250 ms`** hard deadline (`fuse_rpc_timeout_ms = 250`, returning `-ETIMEDOUT` / cached telemetry on stall). Meanwhile, `android-bridge-fs` increments `/run/substrate-fuse.hb` at `1 Hz`; if `substrate-initd` sees pending requests in `/sys/fs/fuse/connections/*/waiting` for `5 s` without heartbeat progress (`fuse_stall_abort_sec = 5`), it writes `"1"` to `abort` and respawns `android-bridge-fs` in **`< 200 ms`**.

---

## Complete `/android` Filesystem Tree

```text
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

---

## Domain-by-Domain Node & Protocol Specifications

### 1. `/android/system/` — Host Hypervisor, Privileges & Recovery

*Backing Host Classes:* `BootOrchestrator.java`, `ResourceGovernor.java`, `AdbPrivilegeBridge.java`, `DpmAdmin.java`.

| Node Path | Mode / Transport | Read / Write / Poll Contract | Schema & Notes |
| :--- | :--- | :--- | :--- |
| `info.json` | `0444`, `FOPEN_DIRECT_IO` | `R`: `250 ms` RPC | `{"api_level":37,"oem":"...","soc":"...","kernel":"6.12...","uml_tier":"seccomp\|sysemu\|syscall","page_size":16384,"device_owner":true}` |
| `events` | `0444`, `FUSE_POLL` | `R/Poll`: `64 KB` JSONL | Emits `THERMAL_STATE`, `MEM_TRIM`, `SCREEN_OFF`, `SCREEN_ON`, `UID2000_STATE`, `DPM_POLICY` events. |
| `power_ctl` | `0200` | `W`: Command token | `"lock"` (engages greeter + USB data off), `"balloon_punch_now"` (immediate `memfd` `PUNCH_HOLE`), `"reboot_debian"`, `"recovery"`, `"poweroff"`. Invalid token -> `-EINVAL`. |
| `uid2000/state` | `0444` | `R`: String | `"active"`, `"disconnected"`, `"pairing"`, or `"unsupported"`. |
| `uid2000/start` | `0200` | `W`: String | `"wifi_pair"`, `"reconnect"`, or `"tcp:5555"`. |
| `uid2000/pair_code` | `0200` | `W`: `"<code> <port>"` | Submits 6-digit Wireless Debugging pairing code & ephemeral port to `AdbPrivilegeBridge`. |
| `uid2000/stop` | `0200` | `W`: `"1"` | Detaches `Uid2000Server` cleanly. |
| `oem/journal.json` | `0400` | `R`: JSON | `BLAKE3-256`-signed `oem_takeover_journal.json` recording hidden OEM packages & original launcher. |
| `oem/restore` | `0200` | `W`: `"confirm"` | Executes full 1-Click Restore Stock Android (`-EINVAL` unless exact `"confirm"`). |

### 2. `/android/settings/` — Transactional Dual-Layer Settings

*Backing Host Class:* `SettingsSyncEngine.java` <-> `substrate-initd` settings worker thread.

| Node Path | Mode | Contract | Format & Side Effects |
| :--- | :--- | :--- | :--- |
| `locale.json` | `0644` | `R/W` JSON | `{"lang":"en_US.UTF-8","lc":{"time":"pt_BR.UTF-8"},"xkb_layout":"us","xkb_variant":""}`. Compiles locales via `localedef`, updates `Phoc`/`phosh-osk-stub`, and syncs Android `LocaleList`. |
| `hostname` | `0644` | `R/W` String | Syncs Linux kernel hostname, `/etc/hosts`, Avahi mDNS, and Android Bluetooth adapter name. |
| `datetime/timezone` | `0644` | `R/W` IANA String | e.g. `"America/Cuiaba"`; syncs `/etc/localtime` and `dpm.setTimeZone()`. |
| `datetime/auto_time` | `0644` | `R/W` `"1"\|"0"` | Toggles NITZ/NTP automatic time synchronization across host & guest. |
| `datetime/ntp_server` | `0644` | `R/W` Hostname | Custom NTP server synchronized across both layers. |
| `datetime/format_24h` | `0644` | `R/W` `"1"\|"0"` | Controls 12h vs. 24h clock format in `workstation-shell` and Android settings. |
| `network/proxy.json` | `0644` | `R/W` JSON | `{"mode":"manual\|pac\|none","host":"...","port":8080,"pac_url":"...","bypass":["127.0.0.1"]}`. Syncs DPM global proxy + `/etc/environment` + `apt`. |
| `security/ca_certs/` | `0755` | Dir (Create/Read/Unlink `.crt`/`.pem`) | Dropping a Root CA calls `dpm.installCaCert()` (CT-exempt via `network_security_config.xml`) and `update-ca-certificates`. |
| `cellular/apns.json` | `0600` | `R/W` JSON Array | Custom carrier/MVNO/IoT APN entries installed via `dpm.addOverrideApn()`. |
| `display/cutout_mode` | `0644` | `R/W` String | Safe punch-hole top-bar padding profile consumed by `workstation-shell`. |
| `display/scale` | `0644` | `R/W` Float String | Unified GTK4 fractional/integer UI scale + Android `font_scale`. |
| `storage/sync_policy.json` | `0644` | `R/W` JSON | `{"interval_min":15,"mode":"5m\|15m\|manual","zram_cap_pct":30}`. |

### 3. `/android/native/` — Bare-Metal `aarch64` ELF Execution

*Backing Host Services:* `Uid2000Server.java` (when active) or `native_runner_hostd.c` + `libsymbiote_loader.c` (`20`-slot No-ADB semaphore).

| Node Path | Mode | Contract | Format & Notes |
| :--- | :--- | :--- | :--- |
| `exec` | `0755` | Synchronous trampoline | Executed by `/usr/bin/native-run`; inherits TTY, `fd 0/1/2`, and forwards `SIGWINCH`. |
| `start` | `0644` (`O_RDWR`) | Write JSON -> Read `<guest_pid>` | `{"exe":"/usr/bin/clang","argv":[...],"env":[...],"cwd":"...","cores":"0xf0"}` -> returns `<guest_pid>`. |
| `stop` / `kill` | `0200` | `W`: `"<guest_pid>"` (`stop` accepts `"all"`) | Sends `SIGTERM` (`stop`) or `SIGKILL` (`kill`). |
| `policy` | `0644` | `R/W` Enum | `"auto"`, `"tagged"`, `"manual"`, or `"off"`. |
| `promote` / `demote` | `0200` | `W`: ELF path | Sets or clears `user.exec_mode="baremetal"` xattr on Debian binaries. |
| `topology.json` | `0444` | `R` JSON | `{"clusters":[{"mask":"0x0f","max_mhz":1800},{"mask":"0xf0","max_mhz":3200}],"page_size":16384,"bti":true}`. |
| `cache/{stats.json,purge}` | `0444`/`0200` | `R` JSON / `W` `"1"` | Tracks hit rate and bytes in `/data/local/tmp/substrate-native-cache/` (`UID 2000` only). |
| `jobs/<guest_pid>/*` | Dir | Per-job telemetry & control | `state` (`R\|S\|D\|T\|Z`), `host_pid`, `cores` (`R/W` hex CPU mask), `stats.json` (PSS bytes, user/sys CPU ns, I/O bytes), `stop`, `kill`, and `io/{stdin,stdout,stderr}` FIFOs. |

### 4. `/android/apk/` — Android Apps & OEM Governor

*Backing Host Services:* `DpmAdmin.java`, `ResourceGovernor.java`, `ApkStdioMux.java`, `Uid2000Server.java`.

| Node Path | Mode | Contract | Format & Notes |
| :--- | :--- | :--- | :--- |
| `list.json` | `0444` | `R` JSON | Array of installed Android packages (`pkg`, `label`, `versionCode`, `tier`, `state`). |
| `events` | `0444`, `FUSE_POLL` | `R/Poll` JSONL | `INSTALL`, `CRASH`, `VDM_FALLBACK` (LockTask fallback), `WINDOW_CLOSE` events. |
| `install` | `0200` | `W`: Verified `.apk` path | Silent Device Owner `PackageInstaller` installation (`-EINVAL` / `-EACCES` on malformed/untrusted path). |
| `governor/{enabled,processes.json,trim_now}` | `0644`/`0444`/`0200` | Control OEM RAM governor | `processes.json` reports per-UID PSS RAM, wakeups, and enforcement stage; `trim_now` forces reclaim on `TIER_POLICED` apps. |
| `packages/<pkg>/info.json` | `0444` | `R` JSON | `{"pkg":"...","label":"...","versionCode":1,"flag_secure":false,"permissions":[...]}`. |
| `packages/<pkg>/icon.png` | `0444` | `R` PNG binary | Direct launcher icon stream for `workstation-store` `.desktop` generation. |
| `packages/<pkg>/state` | `0444` | `R` Enum | `"running_windowed"`, `"running_locktask"`, `"stopped"`, or `"hidden"`. |
| `packages/<pkg>/tier` | `0644` | `R/W` Enum | `"firstclass"`, `"policed"`, or `"immune"`. |
| `packages/<pkg>/start` | `0644` (`O_RDWR`) | `W`: `"WxH@DPI [stdin_mode]"` -> `R`: ID | Starts `VirtualDisplay` (or `LockTask` fallback) and returns display/session ID. |
| `packages/<pkg>/resize` | `0200` | `W`: `"WxH@DPI"` | Live `VirtualDisplay` geometry reflow driven by `android-window-host` inside `Phoc`. |
| `packages/<pkg>/{stop,freeze,uninstall}` | `0200` / `0644` | Control commands | `stop` (`"1"`) closes task & idles UID; `freeze` (`"1"\|"0"`) maps to `dpm.setApplicationHidden()`; `uninstall` (`"1"`). |
| `packages/<pkg>/io/{stdin,stdout,stderr}` | `FUSE_POLL` | Bridged Android STDIO | `stdin` feeds RAM pipe URI, UI text stream, or raw socketpair; `stdout`/`stderr` emit per-PID `logd` (`UID 2000`) or `ApplicationExitInfo`+`ContentProvider` streams. |

### 5. `/android/telephony/` — Dual-SIM Voice, SMS & USSD

*Backing Host Class:* `TelecomDialerService.java` (`InCallService`, default dialer role, `SubscriptionManager`, `SmsManager`).

| Node Path | Mode | Contract | Format & Notes |
| :--- | :--- | :--- | :--- |
| `info.json` | `0444` | `R` JSON | `{"modems":2,"mode":"DSDS\|DSDA","active_slots":[1,2],"voice_pcm_rx":true\|false}`. |
| `events` | `0444`, `FUSE_POLL` | `R/Poll` JSONL | `RINGING`, `ACTIVE`, `ENDED`, `DTMF`, `SMS_RECEIVED`. |
| `default_{voice,data,sms}` | `0644` | `R/W` `"1"\|"2"` | Selects active Dual-SIM default subscription slot. |
| `calls/{list.json,start,answer,stop,hold,mute,route,dtmf,audio_rx.pcm}` | Mixed | Voice Call Control | `start`: `"<slot> <e164_number>"`; `answer`/`stop`: `"<call_id>\|current\|all"`; `hold`/`mute`: `"1"\|"0"`; `route`: `"earpiece\|speaker\|bluetooth\|wired"`; `dtmf`: `"0".."9"\|"*"\|"#"`; `audio_rx.pcm`: `16 kHz` `s16le` downlink stream when probed `voice_pcm_rx == true`. |
| `sims/<slot_id>/{info.json,sms_inbox.jsonl,sms_send,ussd}` | Mixed | Per-SIM (`1`, `2`) | `info.json` (carrier, MCC/MNC, E.164, dBm, VoLTE/5G); `sms_send` writes `{"to":"+55...","body":"..."}`; `ussd` (`O_RDWR`) writes `"*8000#"` and reads carrier USSD reply. |

### 6. `/android/net/` — `passt`, DNS, Wi-Fi, Ethernet, Hotspot & Captive Portal

*Backing Host Classes:* `BootOrchestrator.java`, `SettingsSyncEngine.java`, `WifiManager`, `IEthernetManager`, `VpnService`.

| Subtree | Key Nodes | Contract & Semantics |
| :--- | :--- | :--- |
| Root & DNS | `info.json`, `events` (`FUSE_POLL`), `dns.json` (`R/W`) | `dns.json`: `{"mode":"parallel_dot\|unified_lan_vpn","upstreams":[...],"hosts":{...}}`. |
| Port Forwards | `ports/forward.json` (`R/W`) | Maps host LAN ports (`>= 1024`) via `passt` `splice()` -> guest `127.0.0.1:<port>` + mDNS registration. |
| Wi-Fi | `wifi/{enabled,state.json,scan,networks.json,connect,static_ip.json,disconnect}` | `connect` takes `{"ssid":"...","psk":"..."}`; `static_ip.json` configures per-SSID manual IP/prefix, gateway, DNS, and MAC policy. |
| Ethernet & Cellular | `ethernet/ip.json`, `cellular/{enabled,roaming,usage.json}` | DHCP vs. static IPv4/IPv6 on USB-C Ethernet; cellular data/roaming toggle & counters. |
| Hotspot | `hotspot/{state,config.json,start,stop,clients.json}` | `state`: `"off"\|"starting"\|"active"\|"error"`; `start`: `"wifi"\|"usb"\|"ethernet"`; `stop`: `"wifi"\|"usb"\|"all"`. |
| Captive Portal | `captive_portal/{active,info.json,proxy.sock,dismiss}` | Exposes RFC 8908 portal URL/SSID and `proxy.sock` SOCKS5 proxy bound strictly to the quarantined Wi-Fi `Network` handle for GTK4 browser login. |

### 7. `/android/bluetooth/` — Classic & BLE Pairing & Device Management

*Backing Host Class:* `SurfaceInterceptor.java` + Android `BluetoothAdapter`.

* **Adapter Control:** `enabled` (`R/W` `"1"|"0"`), `discoverable` (`R/W` `"1"|"0"`), `scan` (`W` `"start"|"stop"`), `events` (`FUSE_POLL` JSONL).
* **Interactive GTK4 Pairing:** `pairing/pending.json` (active MAC, device name, passkey/PIN mode), `pairing/confirm` (`W` `"1"`), `pairing/pin` (`W` `"<pin>"`), `pairing/reject` (`W` `"1"`).
* **Per-Device Nodes (`devices/<mac_addr>/`):** `info.json`, `connect`, `disconnect`, `unpair`.

### 8. `/android/ui/` — Display, Zero-HUD Audio, Clipboard & Notifications

*Backing Host Classes:* `WorkstationActivity.java`, `SurfaceInterceptor.java`, `aaudio_ring_bridge.c`.

* **Display (`ui/display/`):** `info.json` (built-in & external modes, Venus vs. Cairo tier), `brightness` (`0`..`255`), `auto_brightness` (`1|0`), `refresh_rate` (`60|90|120`), `dpi`, `external_mode` (`mirror|native_curtain`), `oled_curtain` (`1|0`).
* **Audio (`ui/audio/`):** `state.json` (live SPA ring quantum `256..1024` & sample rate), `volume_media`/`volume_call`/`volume_ring` (`0`..`100`, suppressing OEM Volume HUD), `mute_mic` (`1|0`).
* **Clipboard (`ui/clipboard/`):** `text` (`R/W` bidirectional UTF-8 Wayland <-> Android clipboard), `events` (`FUSE_POLL`).
* **Notifications (`ui/notifications/`):** `events` (`FUSE_POLL`), `list.json`, `clear_all`, and `items/<notif_id>/{info.json,icon.png,reply,action,dismiss}` (`reply` fires Android `RemoteInput` inline).

### 9. `/android/hw/` — Hardware Sensors, Cameras, Thermals & USB-OTG

* **`battery/`:** `info.json`, `capacity` (`0..100`), `status`, `temp_c`, `power_uw`.
* **`thermal/`:** `zones.json`, `duty_guard_c` (thermal governor threshold).
* **`feedback/`:** `vibrate`, `torch`.
* **`sensors/`:** `list.json`, `shm_ring` (`SensorDirectChannel` shared memory), `accel`, `gyro`, `mag`, `baro`, `light`.
* **`gnss/`:** `enabled`, `fix.json`, `nmea`.
* **`cameras/`:** `list.json`, `rear`, `front` (`ACameraManager` frames).
* **`usb/`:** `events` (`FUSE_POLL`), `list.json`, `devices/<bus_dev>/{info.json,claim,release}` (libusb / UsbDeviceConnection descriptor handoff).

### 10. `/android/security/` — Attestation, LUKS2 Unsealing & Hardware SSH Agent

* **`attestation.json` (`0444`):** Boot verification report recording `ML-DSA-87` + `SLH-DSA-SHAKE-256s` signatures, `dm-verity` `SHA-256` root, `initramfs` `SHA3-512`, and StrongBox epoch.
* **`luks_seal` (`0600` root/greeter socket):** Backoff-guarded StrongBox `HMAC-SHA256` + `Argon2id` unsealing endpoint (`0, 0, 0, 30, 60, 300 s`).
* **`ssh-agent.sock`:** OpenSSH-compatible agent backed by StrongBox/TEE hardware keys (enforcing `<= 14` aliases under `max_keystore_aliases = 16`).
* **`biometric/{available,start,stop,events}`:** Exposes hardware fingerprint/biometric prompt state to `debian-greeter` and `workstation-shell`.

### 11. `/android/storage/` — Zero-Copy `FUSE_PASSTHROUGH` Android Mounts

Backed by UML's root-only `/run/substrate-hostfs` and `FUSE_DEV_IOC_BACKING_OPEN` (`max_stack_depth = 1`):
* **`shared/`:** `/storage/emulated/0` (available in all modes).
* **`external_sd/`:** Removable microSD storage if inserted.
* **`appdata/`:** `/Android/data/<pkg>` (unlocked when `UID 2000` is active).
* **`obb/`:** `/Android/obb/<pkg>` (unlocked when `UID 2000` is active).

---

> **Navigation:** [Index](./README.md) | **Previous:** [07 — Memory Governance, PSI & `app-kill`](./07-memory-governance-psi-and-app-kill.md) | **Next:** [09 — `native-run` & `apk-run` Execution Engines](./09-native-run-and-apk-run-engines.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
