#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT_DIR/build/rootfs"
STAGE="$OUT/stage-trixie"
SMOKE_STAGE=0

for arg in "$@"; do
    case "$arg" in
        --smoke-stage)
            SMOKE_STAGE=1
            ;;
        --help|-h)
            echo "Usage: $0 [--smoke-stage]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

rm -rf "$STAGE"
mkdir -p "$OUT"

# 1. Assemble pure-Wayland GTK4/Libadwaita Debian 13.8 (Trixie) arm64 userland
if [ "$SMOKE_STAGE" -eq 1 ]; then
    echo "[build-rootfs] --smoke-stage mode: staging deterministic rootfs skeleton (skipping WAN mmdebstrap)."
    mkdir -p "$STAGE/sbin" "$STAGE/usr/bin" "$STAGE/usr/lib/aarch64-linux-gnu/spa-0.2/substrate" \
             "$STAGE/usr/lib/substrate" "$STAGE/etc/ssl" "$STAGE/var/lib/dpkg" \
             "$STAGE/proc" "$STAGE/sys" "$STAGE/dev" "$STAGE/run" "$STAGE/tmp" \
             "$STAGE/home" "$STAGE/android" "$STAGE/persist"
    cat << 'EOF' > "$STAGE/etc/os-release"
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13.8 (trixie)"
ID=debian
EOF
    touch "$STAGE/etc/ssl/openssl.cnf"
else
    MM_MODE="fakeroot"
    if [ "$(id -u)" -eq 0 ]; then
        MM_MODE="root"
    elif grep -q "^$(id -un):" /etc/subuid 2>/dev/null && \
         grep -q "^$(id -un):" /etc/subgid 2>/dev/null && \
         unshare --user --map-root-user true >/dev/null 2>&1; then
        MM_MODE="unshare"
    else
        echo "[build-rootfs] /etc/subuid unpopulated or userns restricted; auto-selecting mmdebstrap --mode=fakeroot."
    fi

    mmdebstrap --mode="$MM_MODE" --variant=minbase --arch=arm64 \
        --aptopt='Apt::Install-Recommends "false"' \
        --dpkgopt='path-exclude=/usr/share/doc/*' \
        --dpkgopt='path-exclude=/usr/share/man/*' \
        --dpkgopt='path-exclude=/usr/share/info/*' \
        --dpkgopt='path-exclude=/usr/share/locale/*' \
        --dpkgopt='path-include=/usr/share/locale/en*' \
        --dpkgopt='path-include=/usr/share/locale/pt*' \
        --dpkgopt='path-include=/usr/share/locale/locale.alias' \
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
fi

# 2. Keep future apt installations compact on 16-32 GB smartphones
mkdir -p "$STAGE/etc/dpkg/dpkg.cfg.d" "$STAGE/etc/apt/apt.conf.d" \
         "$STAGE/etc/apt/sources.list.d" "$STAGE/etc/ssl/openssl.cnf.d" \
         "$STAGE/etc/phosh"
cat << 'EOF' > "$STAGE/etc/dpkg/dpkg.cfg.d/01-mobile-lean"
path-exclude=/usr/share/doc/*
path-exclude=/usr/share/man/*
path-exclude=/usr/share/info/*
path-exclude=/usr/share/locale/*
path-include=/usr/share/locale/en*
path-include=/usr/share/locale/pt*
path-include=/usr/share/locale/locale.alias
EOF
rm -f "$STAGE/etc/dpkg/dpkg.cfg.d/99mmdebstrap"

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

# 4. Disable XWayland in Phoc & register PipeWire AAudio sink
cat << 'EOF' > "$STAGE/etc/phosh/phoc.ini"
[core]
xwayland = false
EOF
mkdir -p "$STAGE/etc/pipewire/pipewire.conf.d"
cat << 'EOF' > "$STAGE/etc/pipewire/pipewire.conf.d/50-substrate-aaudio.conf"
context.spa-libs = {
    api.substrate.aaudio.* = substrate/libspa-substrate-aaudio
}
context.objects = [
    { factory = adapter
      args = {
          factory.name     = api.substrate.aaudio.sink
          node.name        = "substrate-aaudio-sink"
          node.description = "Mobile Debian AAudio Low-Latency Sink"
          media.class      = "Audio/Sink"
          audio.format     = "S16LE"
          audio.rate       = 48000
          audio.channels   = 2
      }
    }
]
EOF

# 5. Chain OpenSSL 3.5 hybrid PQC preferences safely without disturbing [provider_sect]
if [ ! -f "$STAGE/etc/ssl/openssl.cnf" ]; then
    touch "$STAGE/etc/ssl/openssl.cnf"
fi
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
GUEST_BINS=(
    "build/guest/substrate-initd:$STAGE/sbin/substrate-initd"
    "build/guest/android-bridge-fs:$STAGE/usr/bin/android-bridge-fs"
    "build/guest/libspa-substrate-aaudio.so:$STAGE/usr/lib/aarch64-linux-gnu/spa-0.2/substrate/libspa-substrate-aaudio.so"
    "build/guest/native-run:$STAGE/usr/bin/native-run"
    "build/guest/apk-run:$STAGE/usr/bin/apk-run"
    "build/guest/app-kill:$STAGE/usr/bin/app-kill"
    "build/guest/libguest_vfs.so:$STAGE/usr/lib/substrate/libguest_vfs.so"
    "build/guest/debian-greeter:$STAGE/usr/bin/debian-greeter"
    "build/guest/workstation-shell:$STAGE/usr/bin/workstation-shell"
    "build/guest/android-window-host:$STAGE/usr/bin/android-window-host"
    "build/guest/workstation-calls:$STAGE/usr/bin/workstation-calls"
    "build/guest/workstation-settings:$STAGE/usr/bin/workstation-settings"
    "build/guest/workstation-store:$STAGE/usr/bin/workstation-store"
)

for mapping in "${GUEST_BINS[@]}"; do
    src="${mapping%%:*}"
    dst="${mapping#*:}"
    if [ -f "$ROOT_DIR/$src" ]; then
        install -Dm755 "$ROOT_DIR/$src" "$dst"
    elif [ "$SMOKE_STAGE" -eq 1 ]; then
        echo "[build-rootfs] --smoke-stage: $src not yet built; creating placeholder for SquashFS stage check."
        mkdir -p "$(dirname "$dst")"
        printf '#!/bin/sh\nexit 0\n' > "$dst"
        chmod 0755 "$dst"
    else
        echo "FATAL: Required guest binary missing: $src" >&2
        exit 1
    fi
done

# 7. Build 4KB-padded SquashFS, append dm-verity SHA-256 Merkle tree, and dual-sign SUBPQC02
rm -f "$OUT/base-debian.sqsh" "$OUT/base-debian.subpqc02"
mksquashfs "$STAGE" "$OUT/base-debian.sqsh" -comp zstd -Xcompression-level 15 -b 131072 -noappend -all-root
DATA_BYTES="$(stat -c '%s' "$OUT/base-debian.sqsh")"
if [ $((DATA_BYTES % 4096)) -ne 0 ]; then
    PAD_BYTES=$(( ((DATA_BYTES + 4095) / 4096) * 4096 ))
    truncate -s "$PAD_BYTES" "$OUT/base-debian.sqsh"
    DATA_BYTES="$PAD_BYTES"
fi

VERITY_OUT="$(veritysetup format --data-block-size=4096 --hash-block-size=4096 \
    --hash-offset="$DATA_BYTES" "$OUT/base-debian.sqsh" "$OUT/base-debian.sqsh")"
ROOT_HASH="$(printf '%s\n' "$VERITY_OUT" | awk '/Root hash:/ {print $3}')"
echo "[build-rootfs] SquashFS DATA_BYTES=$DATA_BYTES verity ROOT_HASH=$ROOT_HASH"

if [ ! -x "$ROOT_DIR/build/host-tools/pqc_sign_verity" ]; then
    echo "FATAL: Missing $ROOT_DIR/build/host-tools/pqc_sign_verity (required to sign SUBPQC02)." >&2
    exit 1
fi
if [ ! -f "$ROOT_DIR/build/initramfs/initramfs.cpio.zst" ]; then
    echo "FATAL: Missing $ROOT_DIR/build/initramfs/initramfs.cpio.zst. Run ./build-initramfs.sh first." >&2
    exit 1
fi
if [ ! -f "$ROOT_DIR/.toolchain/keys/mldsa87.sk" ] || [ ! -f "$ROOT_DIR/.toolchain/keys/slhdsa256s.sk" ]; then
    echo "FATAL: Missing PQC verity signing keys in .toolchain/keys/." >&2
    exit 1
fi

"$ROOT_DIR/build/host-tools/pqc_sign_verity" \
    --sqsh "$OUT/base-debian.sqsh" \
    --data-bytes "$DATA_BYTES" \
    --hash-offset "$DATA_BYTES" \
    --verity-root "$ROOT_HASH" \
    --initramfs "$ROOT_DIR/build/initramfs/initramfs.cpio.zst" \
    --mldsa-sk "$ROOT_DIR/.toolchain/keys/mldsa87.sk" \
    --slhdsa-sk "$ROOT_DIR/.toolchain/keys/slhdsa256s.sk" \
    --out "$OUT/base-debian.subpqc02"

ls -lh "$OUT/base-debian.sqsh" "$OUT/base-debian.subpqc02"
echo "[build-rootfs] Built & dual-signed $OUT/base-debian.subpqc02 successfully."
