#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TC="$ROOT_DIR/.toolchain"
TMP_DIR="$(mktemp -d /tmp/substrate-e2e-XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

log() {
    printf '[verify_e2e] %s\n' "$*"
}

fail() {
    printf '[verify_e2e] FAIL: %s\n' "$*" >&2
    exit 1
}

discover_jdk24() {
    local candidates=()
    [ -n "${JAVA_HOME:-}" ] && candidates+=("$JAVA_HOME")
    candidates+=(
        "/usr/lib/jvm/java-25-openjdk-amd64"
        "/usr/lib/jvm/java-24-openjdk-amd64"
        "/usr/lib/jvm/default-java"
    )
    if [ -d /usr/lib/jvm ]; then
        while IFS= read -r d; do
            candidates+=("$d")
        done < <(find /usr/lib/jvm -maxdepth 1 -mindepth 1 -type d | sort -r)
    fi
    if command -v java >/dev/null 2>&1; then
        candidates+=("$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")")
    fi

    local home ver
    for home in "${candidates[@]}"; do
        [ -x "$home/bin/java" ] && [ -x "$home/bin/javac" ] || continue
        ver="$("$home/bin/java" -version 2>&1 | awk -F '[\".]' '/version/ {print ($2 == "1") ? $3 : $2; exit}')"
        if [ "${ver:-0}" -ge 24 ]; then
            echo "$home"
            return 0
        fi
    done
    return 1
}

log "=== 1/6 Bootstrap Micro-Toolchain, PKCS#12 Keystores & PQC Verity Keys ==="
"$ROOT_DIR/bootstrap.sh"

for req in \
    "$TC/READY" \
    "$TC/bin/zig" \
    "$TC/bin/aapt2" \
    "$TC/bin/zipalign" \
    "$TC/jars/r8.jar" \
    "$TC/jars/apksig.jar" \
    "$TC/jars/android-37-hidden.jar" \
    "$TC/ndk-sysroot/usr/lib/aarch64-linux-android/28/libc.so" \
    "$TC/keys/substrate_legacy_p384.p12" \
    "$TC/keys/substrate_hybrid_p384.p12" \
    "$TC/keys/substrate_hybrid_mldsa87.p12"; do
    [ -e "$req" ] || fail "Missing bootstrapped artifact: $req"
done

mkdir -p "$ROOT_DIR/build/host-tools" "$ROOT_DIR/build/host-c" "$ROOT_DIR/build/guest-core" "$ROOT_DIR/build/guest" "$ROOT_DIR/build/qr"

log "Building host PQC verity signer (build/host-tools/pqc_sign_verity)..."
cc -std=c11 -O2 -Wall -Wextra -Werror \
    -I"$ROOT_DIR/host-c" \
    -I"$ROOT_DIR/host-c/crypto" \
    "$ROOT_DIR/tools/pqc_sign_verity.c" \
    "$ROOT_DIR"/host-c/crypto/*.c \
    "$ROOT_DIR"/host-c/crypto/slhdsa-c/*.c \
    -o "$ROOT_DIR/build/host-tools/pqc_sign_verity"

if [ ! -f "$TC/keys/mldsa87.pk" ] || [ ! -f "$TC/keys/mldsa87.sk" ] || \
   [ ! -f "$TC/keys/slhdsa256s.pk" ] || [ ! -f "$TC/keys/slhdsa256s.sk" ]; then
    log "Generating PQC verity keypairs in .toolchain/keys/..."
    "$ROOT_DIR/build/host-tools/pqc_sign_verity" --keygen \
        --mldsa-pk "$TC/keys/mldsa87.pk" \
        --mldsa-sk "$TC/keys/mldsa87.sk" \
        --slhdsa-pk "$TC/keys/slhdsa256s.pk" \
        --slhdsa-sk "$TC/keys/slhdsa256s.sk"
fi

[ "$(stat -c '%s' "$TC/keys/mldsa87.pk")" -eq 2592 ] || fail "Invalid mldsa87.pk size"
[ "$(stat -c '%s' "$TC/keys/mldsa87.sk")" -eq 4896 ] || fail "Invalid mldsa87.sk size"
[ "$(stat -c '%s' "$TC/keys/slhdsa256s.pk")" -eq 64 ] || fail "Invalid slhdsa256s.pk size"
[ "$(stat -c '%s' "$TC/keys/slhdsa256s.sk")" -eq 128 ] || fail "Invalid slhdsa256s.sk size"

log "=== 2/6 Running Host Unit Tests ==="
python3 "$ROOT_DIR/tests/test_toolchain_and_packer.py"

cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -DSYMBIOTE_NO_START \
    -I"$ROOT_DIR/host-c" \
    -I"$ROOT_DIR/host-c/crypto" \
    "$ROOT_DIR/tests/test_pqc_and_hostc.c" \
    "$ROOT_DIR/host-c/pqc_verify_seal.c" \
    "$ROOT_DIR/host-c/splash_wayland_bridge.c" \
    "$ROOT_DIR/host-c/aaudio_ring_bridge.c" \
    "$ROOT_DIR/host-c/native_runner_hostd.c" \
    "$ROOT_DIR/host-c/libsymbiote_loader.c" \
    "$ROOT_DIR"/host-c/crypto/*.c \
    "$ROOT_DIR"/host-c/crypto/slhdsa-c/*.c \
    -ldl -lm \
    -o "$ROOT_DIR/build/host-c/test_pqc_and_hostc"
"$ROOT_DIR/build/host-c/test_pqc_and_hostc"

SPA_CFLAGS="$(pkg-config --cflags libspa-0.2)"
# shellcheck disable=SC2086
cc -std=c11 -O2 -Wno-format-truncation -pthread $SPA_CFLAGS \
    "$ROOT_DIR/tests/test_guest_core.c" \
    -ldl -lm \
    -o "$ROOT_DIR/build/guest-core/test_guest_core"
"$ROOT_DIR/build/guest-core/test_guest_core"

JDK_HOME="$(discover_jdk24)" || fail "JDK 24+ not found"
JAVA_TEST_DIR="$TMP_DIR/java-test-classes"
mkdir -p "$JAVA_TEST_DIR"
"$JDK_HOME/bin/javac" --release 17 -cp "$TC/jars/android-37-hidden.jar" \
    -d "$JAVA_TEST_DIR" \
    "$ROOT_DIR"/host-java/dev/substrate/debian/SubstrateApp.java \
    "$ROOT_DIR"/host-java/dev/substrate/debian/bus/*.java \
    "$ROOT_DIR"/host-java/dev/substrate/debian/engine/*.java \
    "$ROOT_DIR"/host-java/dev/substrate/debian/ui/*.java \
    "$ROOT_DIR/tests/test_java_crypto_and_spake2.java"
"$JDK_HOME/bin/java" -cp "$JAVA_TEST_DIR:$TC/jars/android-37-hidden.jar" test_java_crypto_and_spake2

log "=== 3/6 Building & Inspecting Initramfs (aarch64 static /init) ==="
"$ROOT_DIR/build-initramfs.sh"
INITRAMFS="$ROOT_DIR/build/initramfs/initramfs.cpio.zst"
[ -s "$INITRAMFS" ] || fail "Missing $INITRAMFS"

zstd -dc "$INITRAMFS" > "$TMP_DIR/initramfs.cpio"
python3 - "$TMP_DIR/initramfs.cpio" <<'PY'
import os, struct, sys

data = open(sys.argv[1], "rb").read()
off = 0
entries = {}
while off + 110 <= len(data):
    hdr = data[off:off + 110]
    assert hdr[:6] == b"070701", f"Bad cpio magic at {off}: {hdr[:6]!r}"
    mode = int(hdr[14:22], 16)
    filesize = int(hdr[54:62], 16)
    namesize = int(hdr[94:102], 16)
    off += 110
    name = data[off:off + namesize].rstrip(b"\x00").decode("utf-8")
    off += namesize
    off = (off + 3) & ~3
    payload = data[off:off + filesize]
    off += filesize
    off = (off + 3) & ~3
    if name == "TRAILER!!!":
        break
    entries[name] = (mode, payload)

for req in ("init", "sbin/veritysetup", "sbin/cryptsetup", "bin/mkswap", "bin/swapon"):
    assert req in entries, f"Missing {req} inside initramfs.cpio.zst"
    mode, payload = entries[req]
    assert (mode & 0o111) != 0, f"{req} is not executable in initramfs"
    assert len(payload) > 64, f"{req} payload too small"

init_elf = entries["init"][1]
assert init_elf[:4] == b"\x7fELF" and init_elf[4] == 2 and init_elf[5] == 1, "/init is not ELF64 LE"
e_type, e_machine = struct.unpack_from("<HH", init_elf, 16)
assert e_type == 2 and e_machine == 183, f"/init expected static AArch64 ET_EXEC, got type={e_type} mach={e_machine}"
e_phoff, = struct.unpack_from("<Q", init_elf, 32)
e_phentsize, e_phnum = struct.unpack_from("<HH", init_elf, 54)
for i in range(e_phnum):
    p_type, = struct.unpack_from("<I", init_elf, e_phoff + i * e_phentsize)
    assert p_type != 3, "/init unexpectedly has PT_INTERP"
print(f"[verify_e2e] initramfs /init verified: static AArch64 ELF64 ({len(init_elf)} bytes, {len(entries)} entries)")
PY

log "=== 4/6 Verifying Linux 7.3.8 UML Patches & Building 16 KB libuml_kernel.so ==="
"$ROOT_DIR/build-kernel.sh" --verify-patches
"$ROOT_DIR/build-kernel.sh" --stub
[ -f "$ROOT_DIR/build/kernel/libuml_kernel.so" ] || fail "Missing build/kernel/libuml_kernel.so"
python3 "$ROOT_DIR/tools/verify_elf_tls64.py" "$ROOT_DIR/build/kernel/libuml_kernel.so"

log "=== 5/6 Cross-Compiling All 13 Guest aarch64 Binaries, SquashFS, dm-verity & SUBPQC02 ==="
ZIG="$TC/bin/zig"

"$ZIG" cc -target aarch64-linux-musl -static -std=c11 -O2 -pthread \
    "$ROOT_DIR/guest/sbin/substrate_initd.c" -o "$ROOT_DIR/build/guest/substrate-initd"
"$ZIG" cc -target aarch64-linux-musl -static -std=c11 -O2 -pthread \
    "$ROOT_DIR/guest/fuse/android_bridge_fs.c" -o "$ROOT_DIR/build/guest/android-bridge-fs"
"$ZIG" cc -target aarch64-linux-musl -static -std=c11 -O2 \
    "$ROOT_DIR/guest/cli/native_run.c" -o "$ROOT_DIR/build/guest/native-run"
"$ZIG" cc -target aarch64-linux-musl -static -std=c11 -O2 \
    "$ROOT_DIR/guest/cli/apk_run.c" -o "$ROOT_DIR/build/guest/apk-run"
"$ZIG" cc -target aarch64-linux-musl -static -std=c11 -O2 \
    "$ROOT_DIR/guest/cli/app_kill.c" -o "$ROOT_DIR/build/guest/app-kill"
# shellcheck disable=SC2086
"$ZIG" cc -target aarch64-linux-gnu -shared -fPIC -std=c11 -O2 $SPA_CFLAGS \
    -Wl,-soname,libspa-substrate-aaudio.so \
    "$ROOT_DIR/guest/audio/libspa_substrate_aaudio.c" -lm \
    -o "$ROOT_DIR/build/guest/libspa-substrate-aaudio.so"
"$ZIG" cc -target aarch64-linux-gnu -shared -fPIC -std=c11 -O2 \
    -Wl,-soname,libguest_vfs.so \
    "$ROOT_DIR/guest/runner/libguest_vfs.c" -ldl \
    -o "$ROOT_DIR/build/guest/libguest_vfs.so"

"$ROOT_DIR/guest/build-guest-desktop.sh"

ALL_13_GUEST=(
    substrate-initd
    android-bridge-fs
    libspa-substrate-aaudio.so
    native-run
    apk-run
    app-kill
    libguest_vfs.so
    debian-greeter
    workstation-shell
    android-window-host
    workstation-calls
    workstation-settings
    workstation-store
)
for g in "${ALL_13_GUEST[@]}"; do
    gp="$ROOT_DIR/build/guest/$g"
    [ -x "$gp" ] || fail "Missing guest binary: $gp"
    readelf -h "$gp" | grep -q "AArch64" || fail "Guest binary not AArch64: $gp"
done
nm -D "$ROOT_DIR/build/guest/libspa-substrate-aaudio.so" | grep -q "spa_handle_factory_enum" || \
    fail "libspa-substrate-aaudio.so missing spa_handle_factory_enum"
nm -D "$ROOT_DIR/build/guest/libguest_vfs.so" | grep -q "setresuid" || \
    fail "libguest_vfs.so missing setresuid hook"
log "Verified all 13 AArch64 guest binaries in build/guest/"

"$ROOT_DIR/build-rootfs.sh" --smoke-stage
SQSH="$ROOT_DIR/build/rootfs/base-debian.sqsh"
SUBPQC="$ROOT_DIR/build/rootfs/base-debian.subpqc02"
[ -s "$SQSH" ] && [ -s "$SUBPQC" ] || fail "Missing SquashFS or SUBPQC02 output"

# Verify staged SquashFS actually embedded all 13 ELF binaries (not shell placeholders)
for g in \
    "$ROOT_DIR/build/rootfs/stage-trixie/sbin/substrate-initd" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/android-bridge-fs" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/lib/aarch64-linux-gnu/spa-0.2/substrate/libspa-substrate-aaudio.so" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/native-run" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/apk-run" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/app-kill" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/lib/substrate/libguest_vfs.so" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/debian-greeter" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/workstation-shell" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/android-window-host" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/workstation-calls" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/workstation-settings" \
    "$ROOT_DIR/build/rootfs/stage-trixie/usr/bin/workstation-store"; do
    readelf -h "$g" | grep -q "AArch64" || fail "Staged rootfs binary not real AArch64 ELF: $g"
done

# Build direct pqc_verify_seal host verifier harness against host-c/pqc_verify_seal.c
cat << 'EOF' > "$TMP_DIR/pqc_verify_seal_cli.c"
#include "substrate_pqc.h"
#include <stdio.h>
#include <stdlib.h>

static int read_exact(const char *path, void *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    int extra = fgetc(f);
    fclose(f);
    return (n == len && extra == EOF) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "Usage: %s <subpqc02> <initramfs> <sqsh> <mldsa.pk> <slhdsa.pk> <min_epoch>\n", argv[0]);
        return 99;
    }
    substrate_pqc_verity_manifest_t mf;
    uint8_t init_sha3[64];
    uint8_t mldsa_pk[MLDSA87_PK_BYTES];
    uint8_t slhdsa_pk[SLHDSA_SHAKE256S_PK_BYTES];
    uint64_t min_epoch = strtoull(argv[6], NULL, 10);

    if (read_exact(argv[1], &mf, sizeof(mf)) != 0 ||
        substrate_sha3_512_file(argv[2], init_sha3) != 0 ||
        read_exact(argv[4], mldsa_pk, sizeof(mldsa_pk)) != 0 ||
        read_exact(argv[5], slhdsa_pk, sizeof(slhdsa_pk)) != 0) {
        return 98;
    }

    int rc = substrate_verify_boot_manifest(&mf, init_sha3, min_epoch, mldsa_pk, slhdsa_pk);
    if (rc != 0) {
        printf("PQC_VERIFY_SEAL_RC=%d\n", rc);
        return -rc;
    }

    uint8_t b3[32];
    if (substrate_blake3_file(argv[3], mf.data_bytes, b3) != 0) {
        return 97;
    }
    for (size_t i = 0; i < 32; i++) {
        if (b3[i] != mf.install_blake3_root[i]) {
            printf("PQC_VERIFY_SEAL_RC=-6\n");
            return 6;
        }
    }
    printf("PQC_VERIFY_SEAL_RC=0\n");
    return 0;
}
EOF

cc -std=c11 -O2 -Wall -Wextra -Werror \
    -I"$ROOT_DIR/host-c" \
    -I"$ROOT_DIR/host-c/crypto" \
    "$TMP_DIR/pqc_verify_seal_cli.c" \
    "$ROOT_DIR/host-c/pqc_verify_seal.c" \
    "$ROOT_DIR"/host-c/crypto/*.c \
    "$ROOT_DIR"/host-c/crypto/slhdsa-c/*.c \
    -o "$TMP_DIR/pqc_verify_seal_cli"

"$TMP_DIR/pqc_verify_seal_cli" "$SUBPQC" "$INITRAMFS" "$SQSH" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" 0
"$ROOT_DIR/build/host-tools/pqc_sign_verity" --verify \
    --manifest "$SUBPQC" --initramfs "$INITRAMFS" --sqsh "$SQSH" \
    --mldsa-pk "$TC/keys/mldsa87.pk" --slhdsa-pk "$TC/keys/slhdsa256s.pk"

# Verify dm-verity Merkle tree over base-debian.sqsh
read -r MF_EPOCH DATA_OFF DM_ROOT_HEX < <(python3 - "$SUBPQC" <<'PY'
import struct, sys
d = open(sys.argv[1], "rb").read(64)
epoch, data_bytes, hash_off = struct.unpack_from("<QQQ", d, 8)
assert data_bytes == hash_off and (data_bytes % 4096) == 0
print(epoch, hash_off, d[32:64].hex())
PY
)
veritysetup verify --hash-offset="$DATA_OFF" "$SQSH" "$SQSH" "$DM_ROOT_HEX"
log "veritysetup verify + pqc_verify_seal passed cleanly on base-debian.sqsh + base-debian.subpqc02"

# 1-bit tamper rejection suite
cp "$SUBPQC" "$TMP_DIR/tamper_magic.subpqc02"
python3 -c 'p=bytearray(open("'"$TMP_DIR/tamper_magic.subpqc02"'","rb").read()); p[0]^=1; open("'"$TMP_DIR/tamper_magic.subpqc02"'","wb").write(p)'
set +e
"$TMP_DIR/pqc_verify_seal_cli" "$TMP_DIR/tamper_magic.subpqc02" "$INITRAMFS" "$SQSH" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" 0
rc_magic=$?
set -e
[ "$rc_magic" -eq 1 ] || fail "Expected -1 (exit 1) on magic tamper, got $rc_magic"

cp "$SUBPQC" "$TMP_DIR/tamper_sig.subpqc02"
python3 -c 'p=bytearray(open("'"$TMP_DIR/tamper_sig.subpqc02"'","rb").read()); p[32]^=1; open("'"$TMP_DIR/tamper_sig.subpqc02"'","wb").write(p)'
set +e
"$TMP_DIR/pqc_verify_seal_cli" "$TMP_DIR/tamper_sig.subpqc02" "$INITRAMFS" "$SQSH" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" 0
rc_sig=$?
set -e
[ "$rc_sig" -eq 4 ] || fail "Expected -4 (exit 4) on 1-bit body/signature tamper, got $rc_sig"

cp "$INITRAMFS" "$TMP_DIR/tamper_init.cpio.zst"
python3 -c 'p=bytearray(open("'"$TMP_DIR/tamper_init.cpio.zst"'","rb").read()); p[16]^=1; open("'"$TMP_DIR/tamper_init.cpio.zst"'","wb").write(p)'
set +e
"$TMP_DIR/pqc_verify_seal_cli" "$SUBPQC" "$TMP_DIR/tamper_init.cpio.zst" "$SQSH" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" 0
rc_init=$?
set -e
[ "$rc_init" -eq 5 ] || fail "Expected -5 (exit 5) on 1-bit initramfs tamper, got $rc_init"

set +e
"$TMP_DIR/pqc_verify_seal_cli" "$SUBPQC" "$INITRAMFS" "$SQSH" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" "$((MF_EPOCH + 1))"
rc_epoch=$?
set -e
[ "$rc_epoch" -eq 2 ] || fail "Expected -2 (exit 2) on rollback epoch violation, got $rc_epoch"

cp "$SQSH" "$TMP_DIR/tamper_sqsh.sqsh"
python3 -c 'p=bytearray(open("'"$TMP_DIR/tamper_sqsh.sqsh"'","rb").read()); p[128]^=1; open("'"$TMP_DIR/tamper_sqsh.sqsh"'","wb").write(p)'
if "$TMP_DIR/pqc_verify_seal_cli" "$SUBPQC" "$INITRAMFS" "$TMP_DIR/tamper_sqsh.sqsh" \
    "$TC/keys/mldsa87.pk" "$TC/keys/slhdsa256s.pk" 0; then
    fail "pqc_verify_seal unexpectedly accepted 1-bit tampered SquashFS!"
fi
if veritysetup verify --hash-offset="$DATA_OFF" "$TMP_DIR/tamper_sqsh.sqsh" "$TMP_DIR/tamper_sqsh.sqsh" "$DM_ROOT_HEX" 2>/dev/null; then
    fail "veritysetup verify unexpectedly accepted 1-bit tampered SquashFS!"
fi
log "All 1-bit tamper & rollback rejection checks passed!"

log "=== 6/6 Building APK, Verifying 16KB/TLS64 ELF, zipalign -P 16, v3.2 Signer & QR Onboarding ==="
"$ROOT_DIR/build-apk.sh"
OUT_APK="$ROOT_DIR/build/mobile-debian.apk"
[ -s "$OUT_APK" ] || fail "Missing $OUT_APK"

mkdir -p "$TMP_DIR/apk_extract"
unzip -qo "$OUT_APK" 'lib/arm64-v8a/*.so' -d "$TMP_DIR/apk_extract"
for so in libsubstrate_jni.so libsymbiote_loader.so libuml_kernel.so; do
    [ -f "$TMP_DIR/apk_extract/lib/arm64-v8a/$so" ] || fail "APK missing lib/arm64-v8a/$so"
done
python3 "$ROOT_DIR/tools/verify_elf_tls64.py" "$TMP_DIR/apk_extract/lib/arm64-v8a"/*.so

# Verify all 13 SubstrateApp JNI symbols exported and libsymbiote_loader.so has zero undefined symbols
JNI_SYMS="$(nm -D "$TMP_DIR/apk_extract/lib/arm64-v8a/libsubstrate_jni.so")"
for m in \
    Java_dev_substrate_debian_SubstrateApp_nativeVerifyBootManifest \
    Java_dev_substrate_debian_SubstrateApp_nativeUnsealLuks2MasterKey \
    Java_dev_substrate_debian_SubstrateApp_nativeBlake3Hash \
    Java_dev_substrate_debian_SubstrateApp_nativeSha3_1512 \
    Java_dev_substrate_debian_SubstrateApp_nativeSplashAttachSurface \
    Java_dev_substrate_debian_SubstrateApp_nativeSplashSetStage \
    Java_dev_substrate_debian_SubstrateApp_nativeSplashToggleConsole \
    Java_dev_substrate_debian_SubstrateApp_nativeSplashGetRenderTid \
    Java_dev_substrate_debian_SubstrateApp_nativeSplashDetachSurface \
    Java_dev_substrate_debian_SubstrateApp_nativeAudioStartBridge \
    Java_dev_substrate_debian_SubstrateApp_nativeAudioGetCallbackTid \
    Java_dev_substrate_debian_SubstrateApp_nativeAudioStopBridge \
    Java_dev_substrate_debian_SubstrateApp_nativeRunnerStartDaemon; do
    printf '%s\n' "$JNI_SYMS" | grep -q " $m$" || fail "Missing JNI export $m in libsubstrate_jni.so"
done
if [ -n "$(nm -u "$TMP_DIR/apk_extract/lib/arm64-v8a/libsymbiote_loader.so")" ]; then
    fail "libsymbiote_loader.so has unexpected undefined symbols"
fi

# Verify zipalign -c -P 16 -v 4 and SignApkHybrid --verify
"$TC/bin/zipalign" -c -P 16 -v 4 "$OUT_APK"

JDK_HOME="$(discover_jdk24)" || fail "JDK 24+ not found"
VERIFY_OUT="$("$JDK_HOME/bin/java" -cp "$TC/jars/apksig.jar:$ROOT_DIR/build/apk/signer-classes" SignApkHybrid --verify "$OUT_APK")"
printf '%s\n' "$VERIFY_OUT"
printf '%s\n' "$VERIFY_OUT" | grep -q "v2=true v3=true v3.1=true v3.2(0x70e1c89f)=true" || \
    fail "SignApkHybrid --verify did not confirm v2+v3+v3.1+v3.2(0x70e1c89f)"
printf '%s\n' "$VERIFY_OUT" | grep -q "pad4096=true" || \
    fail "SignApkHybrid --verify did not confirm pad4096=true"

# Verify APK contains all staged assets + classes.dex + resources.arsc + AndroidManifest.xml
python3 - "$OUT_APK" <<'PY'
import sys, zipfile
required = {
    "AndroidManifest.xml",
    "resources.arsc",
    "classes.dex",
    "lib/arm64-v8a/libsubstrate_jni.so",
    "lib/arm64-v8a/libsymbiote_loader.so",
    "lib/arm64-v8a/libuml_kernel.so",
    "assets/initramfs.cpio.zst",
    "assets/base-debian.sqsh",
    "assets/base-debian.subpqc02",
    "assets/mldsa87.pk",
    "assets/slhdsa256s.pk",
}
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    names = set(zf.namelist())
missing = sorted(required - names)
assert not missing, f"APK missing required entries: {missing}"
print(f"[verify_e2e] Verified all {len(required)} required APK entries present")
PY

# Generate & validate QR onboarding JSON + PNG
QR_DIR="$ROOT_DIR/build/qr"
rm -rf "$QR_DIR"
"$ROOT_DIR/tools/gen_qr.sh" --apk "$OUT_APK" --out-dir "$QR_DIR" >/dev/null
python3 - "$OUT_APK" "$QR_DIR/substrate-qr.json" "$QR_DIR/substrate-qr.png" <<'PY'
import base64, hashlib, json, sys

apk_path, json_path, png_path = sys.argv[1:4]
with open(apk_path, "rb") as f:
    digest = hashlib.sha256(f.read()).digest()
expected_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

with open(json_path, "r", encoding="utf-8") as f:
    payload = json.load(f)

assert payload["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"] == "dev.substrate.debian/.engine.DpmAdmin"
assert payload["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM"] == expected_b64
assert payload["android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"] is True
assert payload["android.app.extra.PROVISIONING_ALLOW_OFFLINE"] is True
assert payload["android.app.extra.PROVISIONING_SKIP_ENCRYPTION"] is False
assert len(payload) == 6, f"Expected 6 provisioning keys, got {len(payload)}"

with open(png_path, "rb") as f:
    png = f.read()
assert len(png) > 100 and png[:8] == b"\x89PNG\r\n\x1a\n", "Invalid QR PNG header"
print(f"[verify_e2e] QR JSON + PNG verified (checksum={expected_b64}, png_bytes={len(png)})")
PY

log "=== END-TO-END VERIFICATION PASSED (ALL 6 GATES GREEN) ==="
