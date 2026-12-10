# 10 — `passt` Networking, Mutual-Exclusion DNS & Dual-Layer Settings

> **Navigation:** [Index](./README.md) | **Previous:** [09 — `native-run` & `apk-run` Execution Engines](./09-native-run-and-apk-run-engines.md) | **Next:** [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Rootless Zero-NAT `passt` Data Plane (`/android/net/`)

Mobile Debian `13.8` operates transparently across Wi-Fi, 4G/5G Cellular, and USB-C Ethernet without root `iptables` NAT chains, `netd` modifications, or double-NAT packet mangling. At guest boot, `BootOrchestrator.java` spawns **`passt`**, translating guest Ethernet/IP frames directly into standard unprivileged Android host `socket()`/`connect()`/`bind()` calls while keeping network telemetry synchronized with Android's `ConnectivityManager`.

```mermaid
flowchart LR
    GuestApps["Debian Apps (apt, ssh, curl, servers)"] --> GuestNet["UML Network Interface (Mirrored IPv4/IPv6)"]
    GuestNet -->|"AF_UNIX Frame Socket"| Passt["passt Host Process (L2 Host)"]
    Passt -->|"Outbound TCP/UDP/ICMP Sockets"| HostNet["Android ConnectivityManager Uplinks (wlan0 / rmnet / eth0)"]
    HostNet -->|"Inbound Port >= 1024 + splice()"| Passt
    DNS["RAM dnsmasq (127.0.0.53)"] --> Passt
    Portal["Captive Portal SOCKS5 (proxy.sock)"] -->|"Bound via Network.getSocketFactory()"| HostNet
```

### Uplink Mirroring, `splice()` Port Forwarding & Interface Controls

1. **Address, Gateway & Link-Transition Mirroring (`/android/net/info.json`, `events`):**
   * `BootOrchestrator` monitors Android `ConnectivityManager.NetworkCallback` transitions across Wi-Fi, cellular (`rmnet`), and USB-C Ethernet (`eth0`), updating the guest's mirrored IPv4/IPv6 addresses, subnet prefixes, gateways, and `metered` flags dynamically.
   * Relies on **`ACCESS_LOCAL_NETWORK`** (explicitly pre-granted by `DpmAdmin` for `targetSdkVersion = 37`) so `127.0.0.1` loopback, LAN sockets, and mDNS broadcasts remain permitted on Android 17.
   * `/android/net/events` streams `LINK_UP`, `LINK_DOWN`, `UPLINK_SWITCH`, `RSSI_SHIFT`, and `CAPTIVE_PORTAL` JSONL notifications passively via `FUSE_POLL`.
2. **Zero-Copy Inbound LAN Server Ports (`/android/net/ports/forward.json`):**
   * Exposes Debian network services onto the host LAN by binding unprivileged ports (`>= 1024`) on `wlan0` or USB-C Ethernet and splicing payloads directly into Debian loopback listeners (`127.0.0.1`) via **`passt` `splice()`**, paired with automatic **`avahi-daemon`** mDNS service advertisement (`<hostname>.local`):

   ```json
   [
     { "proto": "tcp", "host_if": "wlan0", "host_port": 2222, "guest_port": 22, "mdns_service": "_ssh._tcp" },
     { "proto": "tcp", "host_if": "eth0",  "host_port": 8080, "guest_port": 8080, "mdns_service": "_http._tcp" }
   ]
   ```

3. **Wi-Fi, Static IP & USB-C Ethernet Management (`/android/net/{wifi,ethernet,cellular}/`):**
   * `wifi/connect` accepts `{"ssid":"...","psk":"..."}` and associates natively via Android `WifiManager`; `wifi/static_ip.json` applies per-SSID manual IPv4/IPv6 addressing, prefix length, gateway, DNS servers, and MAC randomization policy via `IWifiManager`:

   ```json
   {
     "ssid": "Lab-5G",
     "mode": "static",
     "ipv4_addr": "192.168.10.42",
     "prefix_len": 24,
     "gateway": "192.168.10.1",
     "dns": ["192.168.10.1"],
     "mac_policy": "persistent_per_ssid"
   }
   ```

   * `ethernet/ip.json` toggles DHCP vs. manual static IPv4/IPv6 for USB-C Ethernet dongles via `IEthernetManager`.
   * `cellular/{enabled,roaming,usage.json}` manages mobile data, roaming state, and per-SIM byte counters.
4. **Hotspot Orchestration (`/android/net/hotspot/`):**
   * Configures SoftAP SSID, WPA2/WPA3 passphrase, band (`2.4G`/`5G`), and max client count in `config.json`, triggers Wi-Fi, USB, or Ethernet tethering via `start`, and reports live lease state in `clients.json`.
5. **Quarantined Captive Portal Solver (`/android/net/captive_portal/`):**
   * When joining hotel, campus, or airport Wi-Fi networks that trigger `NET_CAPABILITY_CAPTIVE_PORTAL` (or RFC 8908 portal APIs), Android keeps the Wi-Fi network quarantined from default routing.
   * `BootOrchestrator` publishes portal metadata in `info.json`, sets `active = "1"`, and binds **`proxy.sock`** (a local SOCKS5 proxy) directly to that quarantined `Network` handle via `network.getSocketFactory()`.
   * GTK4 browsers inside Debian traverse `proxy.sock` to complete captive portal login cleanly without leaking cellular traffic or disabling system VPN isolation, then write `"1"` to `dismiss`.

---

## Mutual-Exclusion Multi-Tier DNS (`/android/net/dns.json`)

Running Android Private DNS (`DoT`) simultaneously with a local Android `VpnService` DNS interceptor causes circular DNS resolution deadlocks across Android 9–17. `SettingsSyncEngine.java` and `substrate-initd` prevent this deadlock by enforcing **two mutually exclusive DNS modes** governed by `/android/net/dns.json`:

```mermaid
stateDiagram-v2
    [*] --> ParallelDoT: Default Boot State
    ParallelDoT --> UnifiedLanVpn: Write mode="unified_lan_vpn"
    UnifiedLanVpn --> ParallelDoT: Write mode="parallel_dot"
    UnifiedLanVpn --> ExternalVpnYield: User launches external VPN app
    ExternalVpnYield --> UnifiedLanVpn: External VPN disconnects

    state ParallelDoT {
        [*] --> ActiveDoT
        ActiveDoT: Android Private DNS (dpm.setGlobalPrivateDnsModeSpecifiedHost)
        ActiveDoT: Debian RAM dnsmasq (127.0.0.53) -> matching DoT/DoH upstream
        ActiveDoT: Android VpnService slot remains FREE for external VPNs
    }

    state UnifiedLanVpn {
        [*] --> ActiveSplitDNS
        ActiveSplitDNS: Android Private DNS automatically DISABLED
        ActiveSplitDNS: Local VpnService forwards APK DNS into Debian dnsmasq
        ActiveSplitDNS: Resolves split-horizon .lan & local host entries uniformly
    }
```

### Configuration Schema & Mode Comparison

```json
{
  "mode": "parallel_dot",
  "upstreams": ["1.1.1.1#cloudflare-dns.com", "9.9.9.9#dns.quad9.net"],
  "hosts": {
    "workstation.lan": "127.0.0.1",
    "nas.lan": "192.168.1.50"
  }
}
```

| Mode | Android Private DNS | Debian `dnsmasq` (`127.0.0.53`) | External User VPN Compatibility | Target Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`parallel_dot`** *(Default)* | Configured via `dpm.setGlobalPrivateDnsModeSpecifiedHost()` to match upstream DoT host. | RAM-resident `dnsmasq` forwards Debian queries to matching DoT/DoH upstreams + local `/etc/hosts`. | **100% compatible:** Android `VpnService` slot stays completely free for WireGuard, Tailscale, or OpenVPN. | Standard encrypted DNS across Wi-Fi & 5G alongside third-party Android VPN apps. |
| **`unified_lan_vpn`** | Automatically **disabled** (`PRIVATE_DNS_MODE_OFF`) to eliminate circular lookup loops. | Serves both Mobile Debian and Android APKs uniformly through Substrate's local `VpnService` -> `dnsmasq`. | **Yields automatically:** Detaches local DNS `VpnService` whenever a user starts an external VPN, restoring on disconnect. | Split-horizon `.lan` homelab or corporate DNS shared identically across Linux tools and Android apps. |

---

## Transactional Dual-Layer Settings Engine (`SettingsSyncEngine.java`)

`SettingsSyncEngine.java` (L2 host) and `substrate-initd`'s settings worker thread (L3 guest) keep Android system policy and Debian `/etc` configurations synchronized transactionally. Every update is tagged with a monotonic sequence token and **write-origin attribution** (`GUEST_FUSE` vs. `HOST_OBSERVER`) so Android settings listeners never echo guest mutations back into infinite update loops.

### Domain Synchronization Specifications

1. **Locales & Keyboard Layouts (`/android/settings/locale.json`):**
   ```json
   {
     "lang": "en_US.UTF-8",
     "lc": { "time": "pt_BR.UTF-8", "numeric": "en_US.UTF-8" },
     "xkb_layout": "us",
     "xkb_variant": "intl"
   }
   ```
   * **Guest:** Compiles missing locales on demand via **`localedef`** into `/rw/session_upper` (persisted atomically across reboots by `sysdelta`), updates `/etc/locale.conf`, and switches `Phoc` + `phosh-osk-stub` XKB layouts immediately.
   * **Host:** Updates Android's `LocaleList` via `IActivityManager.updatePersistentConfiguration()`.
2. **Hostname & mDNS Identity (`/android/settings/hostname`):**
   * Synchronizes Linux kernel hostname (`sethostname()`), `/etc/hosts`, `avahi-daemon` (`<hostname>.local`), and Android Bluetooth/Wi-Fi P2P adapter names.
3. **Timezone, NTP & `CLOCK_BOOTTIME` Resync (`/android/settings/datetime/*`):**
   * Aligns `/etc/localtime` to the specified IANA zone (e.g., `"America/Cuiaba"`) alongside **`dpm.setTimeZone()`**, `auto_time`, `ntp_server`, and `format_24h` (`"1"|"0"`).
   * Monitors **`CLOCK_BOOTTIME`** across Android deep-sleep/doze cycles so UML guest clocks resynchronize instantaneously upon resume, preventing TLS certificate or `apt` `Valid-Until` signature rejections after overnight sleep.
4. **CT-Exempt Custom Root CAs (`/android/settings/security/ca_certs/`):**
   * Dropping a `.crt`/`.pem` Root CA installs it into `/usr/local/share/ca-certificates/` (`update-ca-certificates`) and calls **`dpm.installCaCert()`** on Android.
   * `res/xml/network_security_config.xml` explicitly trusts user/DPM Root CAs while exempting them from Certificate Transparency SCT enforcement (`CT-SCT`), enabling corporate/homelab TLS proxies cleanly across both layers:
   ```xml
   <network-security-config>
       <domain-config cleartextTrafficPermitted="true">
           <domain includeSubdomains="false">127.0.0.1</domain>
       </domain-config>
       <base-config>
           <trust-anchors>
               <certificates src="system" />
               <certificates src="user" />
           </trust-anchors>
       </base-config>
   </network-security-config>
   ```
5. **Global HTTP/PAC Proxy (`/android/settings/network/proxy.json`):**
   * Syncs manual HTTP host/port or PAC script URL to `/etc/environment` (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`), `apt`, and Android DPM `setRecommendedGlobalProxy()`.
6. **Custom Carrier & MVNO APNs (`/android/settings/cellular/apns.json`):**
   * Installs private LTE, IoT, or custom MVNO override APNs via **`dpm.addOverrideApn()`**.
7. **Display Geometry & Storage Policy (`/android/settings/{display,storage}/*`):**
   * Synchronizes `display/cutout_mode` (camera punch-hole safe inset for `Phoc`), unified `display/scale` (GTK4 UI scaling + Android `font_scale`), and `storage/sync_policy.json` (`sysdelta` `5m`/`15m`/`manual` flush interval + `zram0` cap).

### Representative `/android/settings/*` Control Payloads

```json
// /android/settings/network/proxy.json
{
  "mode": "manual",
  "host": "10.0.0.2",
  "port": 3128,
  "pac_url": "",
  "bypass": ["127.0.0.1", "localhost", "*.lan"]
}
```

```json
// /android/settings/storage/sync_policy.json
{
  "mode": "15m",
  "interval_min": 15,
  "zram_cap_pct": 30,
  "pause_on_io_psi_avg10": 10.0
}
```

### Quarantined Captive Portal Solver Sequence (`/android/net/captive_portal/`)

1. Host Android joins a restricted Wi-Fi SSID and flags `NET_CAPABILITY_CAPTIVE_PORTAL` (keeping cellular or background tunnels untouched).
2. `BootOrchestrator` opens `/android/net/captive_portal/proxy.sock`, binding every accepted SOCKS5 connection through the quarantined `Network.getSocketFactory()`.
3. `/android/net/captive_portal/info.json` surfaces `{"ssid":"HotelWiFi","portal_url":"http://...","rfc8908":true}` while `active` reads `"1"`.
4. A Debian browser or GTK4 login sheet connects via `proxy.sock` to accept terms; once Android re-validates internet reachability (or the user writes `"1"` to `dismiss`), `active` drops to `"0"` and normal `passt` uplinks resume.

---

> **Navigation:** [Index](./README.md) | **Previous:** [09 — `native-run` & `apk-run` Execution Engines](./09-native-run-and-apk-run-engines.md) | **Next:** [11 — Mobile Debian 13.8 Pure-Wayland GTK4 Desktop & Store](./11-wayland-gtk4-desktop-and-store.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
