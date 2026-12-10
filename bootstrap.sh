#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
TC="$ROOT_DIR/.toolchain"
mkdir -p "$TC/bin" "$TC/lib64" "$TC/jars" "$TC/keys" "$TC/ndk-sysroot"

# Read authoritative configuration from substrate.toml
eval "$(
python3 - "$ROOT_DIR/substrate.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    cfg = tomllib.load(f)
tc = cfg["toolchain"]
pqc = cfg["crypto"]["pqc"]
print(f'ZIG_VER="{tc["zig_version"]}"')
print(f'ZIG_PK="{tc["zig_minisign_pk"]}"')
print(f'NDK_REL="{tc["ndk_release"]}"')
print(f'NDK_API="{tc["ndk_api_level"]}"')
print(f'AAPT2_VER="{tc["aapt2_version"]}"')
print(f'R8_VER="{tc["r8_version"]}"')
print(f'APKSIG_VER="{tc["apksig_version"]}"')
print(f'MIN_JDK="{tc["min_jdk_major"]}"')
print(f'LEGACY_KS="{pqc["legacy_v3_keystore"]}"')
print(f'HYBRID_EC_KS="{pqc["hybrid_ec_keystore"]}"')
print(f'HYBRID_PQC_KS="{pqc["hybrid_pqc_keystore"]}"')
PY
)"

GMAVEN="https://dl.google.com/dl/android/maven2"
NDK_URL="https://dl.google.com/android/repository/android-ndk-${NDK_REL}-linux.zip"
BT37_URL="https://dl.google.com/android/repository/build-tools_r37_linux.zip"

# Auto-discover JDK 24+ (since default java on PATH may be older, e.g. JDK 21)
discover_jdk() {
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
        [ -x "$home/bin/java" ] && [ -x "$home/bin/javac" ] && [ -x "$home/bin/keytool" ] || continue
        ver="$("$home/bin/java" -version 2>&1 | awk -F '[\".]' '/version/ {print ($2 == "1") ? $3 : $2; exit}')"
        if [ "${ver:-0}" -ge "$MIN_JDK" ]; then
            echo "$home"
            return 0
        fi
    done
    return 1
}

if ! JDK_HOME="$(discover_jdk)"; then
    echo "FATAL: JDK ${MIN_JDK}+ is required for ML-DSA-87 APK Signature Scheme v3.2." >&2
    exit 1
fi
export JAVA_HOME="$JDK_HOME"
export PATH="$JAVA_HOME/bin:$PATH"
echo "[bootstrap] Using JDK at $JAVA_HOME ($(java -version 2>&1 | head -n1))"

# Verify subordinate UID/GID mapping for rootless mmdebstrap --mode=unshare
CUR_USER="$(whoami)"
if ! grep -q "^${CUR_USER}:" /etc/subuid 2>/dev/null || ! grep -q "^${CUR_USER}:" /etc/subgid 2>/dev/null; then
    if [ "${SUBSTRATE_STRICT_SUBUID:-0}" = "1" ]; then
        echo "FATAL: /etc/subuid and /etc/subgid must grant >=65536 subordinate IDs for $CUR_USER." >&2
        exit 1
    elif [ "${SUBSTRATE_ALLOW_SINGLE_UID:-1}" = "1" ]; then
        echo "[bootstrap] WARN: /etc/subuid or /etc/subgid has no mapping for $CUR_USER; continuing under SUBSTRATE_ALLOW_SINGLE_UID=1 (container fallback)." >&2
    else
        echo "FATAL: /etc/subuid and /etc/subgid must grant >=65536 subordinate IDs for $CUR_USER." >&2
        exit 1
    fi
fi

fetch_if_missing() {
    local url="$1" dest="$2"
    [ -f "$dest" ] && return 0
    echo "[bootstrap] Fetching $(basename "$dest")..."
    curl -fL --retry 3 -o "${dest}.part" "$url"
    mv "${dest}.part" "$dest"
}

# 1. Fetch Zig 0.17.1 from official community mirror JSON and verify Minisign signature
if [ ! -x "$TC/zig/zig" ]; then
    TMP_ZIG_DIR="$(mktemp -d /tmp/substrate-zig-XXXXXX)"
    trap 'rm -rf "${TMP_ZIG_DIR:-}" "${TMP_NDK_ZIP:-}" "${TMP_BT_ZIP:-}"' EXIT
    curl -fsSL "https://ziglang.org/download/index.json" -o "$TMP_ZIG_DIR/index.json"
    ZIG_TAR_URL="$(jq -r ".\"${ZIG_VER}\".\"x86_64-linux\".tarball" "$TMP_ZIG_DIR/index.json")"
    if [ -z "$ZIG_TAR_URL" ] || [ "$ZIG_TAR_URL" = "null" ]; then
        echo "FATAL: Zig ${ZIG_VER} x86_64-linux tarball not found in ziglang index.json." >&2
        exit 1
    fi
    fetch_if_missing "$ZIG_TAR_URL" "$TMP_ZIG_DIR/zig.tar.xz"
    fetch_if_missing "${ZIG_TAR_URL}.minisig" "$TMP_ZIG_DIR/zig.tar.xz.minisig"
    minisign -Vm "$TMP_ZIG_DIR/zig.tar.xz" -P "$ZIG_PK"
    rm -rf "$TC/zig"
    mkdir -p "$TC/zig"
    tar -xJf "$TMP_ZIG_DIR/zig.tar.xz" --strip-components=1 -C "$TC/zig"
    ln -sf "$TC/zig/zig" "$TC/bin/zig"
    rm -rf "$TMP_ZIG_DIR"
    TMP_ZIG_DIR=""
fi
ln -sf "$TC/zig/zig" "$TC/bin/zig"

# 2. Fetch Google Maven Android micro-tools (aapt2, r8, apksig)
if [ ! -x "$TC/bin/aapt2" ]; then
    TMP_AAPT2_JAR="/tmp/aapt2-${AAPT2_VER}-linux.jar"
    fetch_if_missing "$GMAVEN/com/android/tools/build/aapt2/${AAPT2_VER}/aapt2-${AAPT2_VER}-linux.jar" "$TMP_AAPT2_JAR"
    unzip -qo "$TMP_AAPT2_JAR" aapt2 -d "$TC/bin"
    chmod +x "$TC/bin/aapt2"
    rm -f "$TMP_AAPT2_JAR"
fi
fetch_if_missing "$GMAVEN/com/android/tools/r8/${R8_VER}/r8-${R8_VER}.jar" "$TC/jars/r8.jar"
fetch_if_missing "$GMAVEN/com/android/tools/build/apksig/${APKSIG_VER}/apksig-${APKSIG_VER}.jar" "$TC/jars/apksig.jar"

# Fetch API 37 zipalign supporting -P 16 (Ubuntu 24.04 apt zipalign lacks -P 16)
if [ ! -x "$TC/bin/zipalign" ]; then
    TMP_BT_ZIP="/tmp/substrate-build-tools-r37.zip"
    fetch_if_missing "$BT37_URL" "$TMP_BT_ZIP"
    unzip -j -qo "$TMP_BT_ZIP" "android-37.0/zipalign" -d "$TC/bin"
    unzip -j -qo "$TMP_BT_ZIP" "android-37.0/lib64/libc++.so" "android-37.0/lib64/libc++.so.1" -d "$TC/lib64"
    chmod +x "$TC/bin/zipalign"
    rm -f "$TMP_BT_ZIP"
    TMP_BT_ZIP=""
fi

# 3. Populate micro NDK r29 API 28 arm64 sysroot (~12 MB) via /tmp
if [ ! -f "$TC/ndk-sysroot/usr/lib/aarch64-linux-android/${NDK_API}/libc.so" ] || \
   [ ! -f "$TC/ndk-sysroot/usr/lib/aarch64-linux-android/${NDK_API}/libclang_rt.builtins-aarch64-android.a" ]; then
    TMP_NDK_ZIP="/tmp/substrate-android-ndk-${NDK_REL}-linux.zip"
    fetch_if_missing "$NDK_URL" "$TMP_NDK_ZIP"
    echo "[bootstrap] Extracting minimal NDK ${NDK_REL} API ${NDK_API} aarch64 sysroot..."
    python3 - "$TMP_NDK_ZIP" "$TC/ndk-sysroot" "$NDK_REL" "$NDK_API" <<'PY'
import os, shutil, sys, zipfile

zip_path, dst_root, ndk_rel, api = sys.argv[1:5]
prefix_sys = f"android-ndk-{ndk_rel}/toolchains/llvm/prebuilt/linux-x86_64/sysroot/"
inc_prefix = prefix_sys + "usr/include/"
lib_prefix = prefix_sys + f"usr/lib/aarch64-linux-android/{api}/"
builtins_suffix = "/lib/linux/libclang_rt.builtins-aarch64-android.a"

with zipfile.ZipFile(zip_path, "r") as zf:
    for info in zf.infolist():
        name = info.filename
        if info.is_dir():
            continue
        rel = None
        if name.startswith(inc_prefix):
            sub = name[len(inc_prefix):]
            # Exclude C++ STL headers to keep C11 sysroot footprint ~12 MB
            if sub.startswith("c++/"):
                continue
            rel = os.path.join("usr/include", sub)
        elif name.startswith(lib_prefix):
            sub = name[len(lib_prefix):]
            if sub == "libc++.a":
                continue
            rel = os.path.join(f"usr/lib/aarch64-linux-android/{api}", sub)
        elif name.endswith(builtins_suffix):
            rel = f"usr/lib/aarch64-linux-android/{api}/libclang_rt.builtins-aarch64-android.a"

        if rel:
            out_path = os.path.join(dst_root, rel)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with zf.open(info) as src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst)

builtins_src = os.path.join(dst_root, f"usr/lib/aarch64-linux-android/{api}/libclang_rt.builtins-aarch64-android.a")
builtins_top = os.path.join(dst_root, "libclang_rt.builtins-aarch64-android.a")
if os.path.isfile(builtins_src) and not os.path.exists(builtins_top):
    shutil.copy2(builtins_src, builtins_top)
PY
    rm -f "$TMP_NDK_ZIP"
    TMP_NDK_ZIP=""
fi

# 4. Build .toolchain/jars/android-37-hidden.jar (platform-37.2_r02 + @hide stubs)
python3 "$ROOT_DIR/tools/build_hidden_stubs.py" \
    --out "$TC/jars/android-37-hidden.jar" \
    --java-home "$JAVA_HOME"

# 5. Generate THREE isolated signing keys required by Android 17 APK Signature Scheme v3.2
LEGACY_PATH="$ROOT_DIR/$LEGACY_KS"
HYBRID_EC_PATH="$ROOT_DIR/$HYBRID_EC_KS"
HYBRID_PQC_PATH="$ROOT_DIR/$HYBRID_PQC_KS"
mkdir -p "$(dirname "$LEGACY_PATH")" "$(dirname "$HYBRID_EC_PATH")" "$(dirname "$HYBRID_PQC_PATH")"

if [ ! -f "$LEGACY_PATH" ]; then
    keytool -genkeypair -keystore "$LEGACY_PATH" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias legacy_k0 \
        -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -validity 10000 \
        -dname "CN=SubstrateLegacyV3, O=SubstrateOS, C=BR"
fi
if [ ! -f "$HYBRID_EC_PATH" ]; then
    keytool -genkeypair -keystore "$HYBRID_EC_PATH" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias hybrid_ec_k1 \
        -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -validity 10000 \
        -dname "CN=SubstrateHybridEC, O=SubstrateOS, C=BR"
fi
if [ ! -f "$HYBRID_PQC_PATH" ]; then
    keytool -genkeypair -keystore "$HYBRID_PQC_PATH" -storetype PKCS12 \
        -storepass substrate -keypass substrate -alias hybrid_pqc_k1 \
        -keyalg ML-DSA-87 -validity 10000 \
        -dname "CN=SubstrateHybridMLDSA87, O=SubstrateOS, C=BR"
fi

touch "$TC/READY"
echo "[bootstrap] Micro-toolchain & 3-key hybrid v3.2 keystores ready in $TC"
du -sh "$TC"
