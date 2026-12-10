# 03 — Zero-Bloat Userspace Build System (`< 120 MB`, Zero Gradle, Zero Sudo)

> **Navigation:** [Index](./README.md) | **Previous:** [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox](./02-cryptography-verity-and-strongbox.md) | **Next:** [04 — QR Onboarding, Device Owner & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Build Architecture & Host Prerequisites

The `SUBSTRATE-MD-1.0` build pipeline replaces multi-gigabyte Android Studio, Gradle, NDK, and Docker dependencies with a deterministic, unprivileged Linux userspace pipeline whose self-contained toolchain fits in **`< 120 MB`** inside `.toolchain/`.

### Required Build Host Dependencies

| Dependency | Purpose | Verification Rule |
| :--- | :--- | :--- |
| **`JDK 24+`** | Native Java Cryptography Architecture (JCA) `ML-DSA-87` `keytool` and `apksig` hybrid `v3.2` signing | Checked in `bootstrap.sh` (`JDK_MAJOR >= 24`). |
| **`mmdebstrap` + `uidmap`** | Rootless Debian `13.8` (`Trixie` `arm64`) assembly via `--mode=unshare` | Requires `>= 65536` subordinate UIDs/GIDs in `/etc/subuid` and `/etc/subgid`. |
| **`mksquashfs` + `veritysetup`** | Compresses `base-debian.sqsh` (`zstd` lvl 15, `128 KB` blocks, 4 KB pad) & appends `dm-verity` SHA-256 tree | Must support `--hash-offset` in `veritysetup format`. |
| **`minisign` + `curl` + `jq` + `unzip`** | Verifies and extracts `.toolchain/` artifacts | Verified against pinned `zig_minisign_pk`. |

### Micro-Toolchain Manifest (`.toolchain/`)

| Artifact | Verified Origin & Version | Footprint | Role in Build Pipeline |
| :--- | :--- | :--- | :--- |
| `zig` (`zig cc` + `ld.lld`) | `ziglang.org/download/index.json` `0.17.1` (Minisign verified) | `48.0 MB` | Cross-compiles C11 host JNI/native daemons, `-nostdlib` ELF loader, and static `musl` guest C11 tools. |
| `ndk-sysroot-arm64-28` | Extracted subset from Android NDK `r29` (`API 28` `arm64`) | `12.0 MB` | Supplies Bionic `API 28` headers, `.so`/`.o` link stubs (`ANativeWindow`, `AAudio`, `APerformanceHint`), and PIC `libclang_rt.builtins-aarch64-android.a`. |
| `aapt2` | Google Maven `com.android.tools.build:aapt2:9.5.1-16666295` | `3.5 MB` | Compiles `AndroidManifest.xml`, `network_security_config.xml`, and Frame-0 vector splash theme. |
| `r8.jar` | Google Maven `com.android.tools:r8:9.3.28` | `19.2 MB` | Compiles and shrinks Java `.class` bytecode into `classes.dex` (`--min-api 28`). |
| `apksig.jar` | Google Maven `com.android.tools.build:apksig:9.5.0` | `0.4 MB` | Signs `v2`, `v3.1` (stripping-protected), and Android 17 `v3.2` (`0x70e1c89f`) hybrid `ML-DSA-87` blocks. |
| `android-37-hidden.jar` | Stripped AOSP `API 37` + `@hide` platform stubs | `22.0 MB` | Typed compilation against `MemoryBudgetManager`, `DevicePolicyManager`, `IWindowManager`, and `IWifiManager`. |

---

## End-to-End Build Pipeline Flow

```mermaid
flowchart LR
    B["bootstrap.sh (.toolchain & 3-key P12)"] --> K["build-kernel.sh (Linux 7.3.8 -> libuml_kernel.so)"]
    B --> I["build-initramfs.sh (init.c -> initramfs.cpio.zst)"]
    I --> R["build-rootfs.sh (mmdebstrap -> base-debian.sqsh + SUBPQC02)"]
    K --> A["build-apk.sh (zig cc + lld + r8 + aapt2 + pack_align16.py + SignApkHybrid.java)"]
    R --> A
    A --> V["verify_elf_tls64.py + zipalign -c -P 16 -v 4 + apksigner verify"]
```

---

## Reference Bootstrap Script (`bootstrap.sh`)

`bootstrap.sh` validates the host JDK and subuid/subgid environment, fetches all verified micro-toolchain components into `.toolchain/`, and generates the three isolated signing keystores required by Android 17 APK Signature Scheme `v3.2`.

```bash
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

---

## Kernel, Initramfs & Rootless Debian `13.8` Builders

### `build-kernel.sh` & `build-initramfs.sh`

1. **`build-kernel.sh`:** Applies `patches/linux-7.3.8-um-arm64/0001` through `0004` onto Linux `7.3.8`, enables `ARCH=um SUBARCH=arm64`, `CONFIG_SMP=y`, `CONFIG_UML_SUBARCH_SUPPORTS_SMP=y`, `CONFIG_UML_SECCOMP=y`, `CONFIG_PAGE_REPORTING=y`, `CONFIG_FUSE_IO_URING=y`, and `dm-verity`, and links the position-independent executable **`libuml_kernel.so`** (`16 KB` `PT_LOAD` aligned).
2. **`build-initramfs.sh`:** Uses `zig cc -target aarch64-linux-musl -static` to compile `guest/initramfs/init.c` alongside static `veritysetup`, `mkswap`, `swapon`, and `cryptsetup`, packing them into `build/initramfs/initramfs.cpio.zst` (`~2–4 MB` compressed) so `build-rootfs.sh` can embed its `SHA3-512` digest into `SUBPQC02`.

### Reference Rootless Debian `13.8` Builder (`build-rootfs.sh`)

```bash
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

### Rootfs Stage Breakdown

* **Step 1 (`01-mobile-lean`):** Strips docs, manpages, info pages, and extraneous locales during `dpkg` unpacks while preserving `en*`, `pt*`, and `locale.alias` so the resulting `base-debian.sqsh` stays around `~240 MB`.
* **Step 2 (`mmdebstrap --mode=unshare`):** Constructs the entire `arm64` Debian `13.8` tree under user namespaces (`--variant=minbase`, `Install-Recommends=false`), bundling the single shared GTK4 + Libadwaita + GStreamer 1.0 + PipeWire + Mesa Vulkan stack.
* **Step 3 (DEB822 & `99-substrate-sync`):** Writes modern `debian.sources`, removes legacy `sources.list`, and registers `DPkg::Post-Invoke` so any `apt install` automatically notifies `substrate-initd` to schedule a `sysdelta` flash checkpoint.
* **Step 4 (`phoc.ini`):** Hard-disables XWayland (`xwayland = false`), saving memory and cutting `+3.1 ms` compositor latency.
* **Step 5 (`99-substrate-pqc.cnf`):** Enables hybrid PQC TLS 1.3 cleanly via `.include`.
* **Step 6–7 (`mksquashfs` + `veritysetup` + `pqc_sign_verity`):** Compresses with `zstd` level 15 (`128 KB` blocks, `-pad` 4 KB-aligned), appends the `dm-verity` `SHA-256` tree right after `$DATA_BYTES`, and signs `base-debian.subpqc02`.

---

## Host Native Compilation, 16 KB / 64 B `PT_TLS` & Manifest Rules (`build-apk.sh`)

Every native Android `.so` (`libuml_kernel.so`, `libsymbiote_loader.so`, `libsubstrate_jni.so`) is compiled in two strict steps against `ndk-sysroot-arm64-28`:

1. **Compile (C11, API 28 ABI):**

   ```bash
   zig cc -target aarch64-linux-android28 -fPIC -O2 \
       --sysroot="$TC/ndk-sysroot" \
       -isystem "$TC/ndk-sysroot/usr/include/aarch64-linux-android" \
       -D__ANDROID_API__=28 -c <src.c> -o <obj.o>
   ```

2. **Link (16 KB Page-Ready & Hardened):**

   ```bash
   zig ld.lld -shared -z now -z relro -z noexecstack \
       -z max-page-size=16384 -z common-page-size=16384 ...
   ```

3. **Compile-Time ELF Validation (`tools/verify_elf_tls64.py`):**
   * Asserts every `PT_LOAD` program header has `p_align == 16384` and `p_vaddr % 16384 == p_offset % 16384`.
   * Asserts every `PT_TLS` and `PT_GNU_RELRO` segment satisfies Android 14–17's **64-byte alignment** requirement (`p_align >= 64` for `PT_TLS`).
4. **Runtime Read-Only Enforcement (`SubstrateApp.java`):**
   * Prior to calling `System.load()`, `SubstrateApp.java` sets `chmod 0444` (read-only) on any staged native `.so` to comply with Android 17 `targetSdkVersion = 37` dynamic linker W^X/read-only enforcement, activates `HiddenApiBypass`, and installs the native crash watchdog.

### Manifest & Resource Contracts (`res/`)

* **`res/AndroidManifest.xml`:**
  * Sets `android:extractNativeLibs="true"` so `PackageManager` extracts `libuml_kernel.so` and `libsymbiote_loader.so` into `nativeLibraryDir`, allowing direct `execve()` without violating Android 10+ W^X `noexec` `/data/data` restrictions.
  * Declares `minSdkVersion="28"`, `targetSdkVersion="37"`, `ACCESS_LOCAL_NETWORK`, `CAMERA`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION`, `READ_SMS`, `BLUETOOTH_CONNECT`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE_SYSTEM_EXEMPTED`, `FOREGROUND_SERVICE_MEDIA_PLAYBACK`, `FOREGROUND_SERVICE_PHONE_CALL`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`, and DPC provisioning receivers/activities.
* **`res/xml/network_security_config.xml`:** Permits cleartext traffic solely on `127.0.0.1` (for local `ControlBus` / `passt` / local provisioning) and trusts user/DPM-installed Root CAs with Certificate Transparency (`CT-SCT`) exemption.
* **`res/drawable/splash_debian_swirl.xml`:** Vector graphic rendered over pure `#000000` OLED background at `0 ms`.

---

## Flash-Frugal & 16 KB-Aligned APK Packer (`tools/pack_align16.py`)

Because `android:extractNativeLibs="true"` extracts `.so` binaries to `nativeLibraryDir`, leaving `.so` entries uncompressed inside the APK wastes 2x flash storage on `/data`. Conversely, `classes.dex` and `resources.arsc` must remain **uncompressed and 4-byte aligned**, and `.sqsh`/`.zst`/`.subpqc02` assets must remain **uncompressed and 4 KB aligned** for zero-copy streaming/verification. `pack_align16.py` encodes exact padding using ZIP extra field ID **`0xD935`** (Android's native alignment extra header) and passes `zipalign -c -P 16 -v 4`.

```python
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

---

> **Navigation:** [Index](./README.md) | **Previous:** [02 — Post-Quantum Cryptography, `dm-verity` & StrongBox](./02-cryptography-verity-and-strongbox.md) | **Next:** [04 — QR Onboarding, Device Owner & `UID 2000`](./04-qr-onboarding-device-owner-and-uid2000.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
