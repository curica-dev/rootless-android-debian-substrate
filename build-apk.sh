#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
TC="$ROOT_DIR/.toolchain"

if [ ! -f "$TC/READY" ]; then
    echo "[build-apk] .toolchain/READY missing; running bootstrap.sh..."
    "$ROOT_DIR/bootstrap.sh"
fi

eval "$(
python3 - "$ROOT_DIR/substrate.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    cfg = tomllib.load(f)
p = cfg["project"]
tc = cfg["toolchain"]
pqc = cfg["crypto"]["pqc"]
print(f'APP_ID="{p["app_id"]}"')
print(f'VERSION_NAME="{p["version_name"]}"')
print(f'VERSION_CODE="{p["version_code"]}"')
print(f'MIN_SDK="{p["min_sdk"]}"')
print(f'TARGET_SDK="{p["target_sdk"]}"')
print(f'NDK_API="{tc["ndk_api_level"]}"')
print(f'MIN_JDK="{tc["min_jdk_major"]}"')
print(f'LEGACY_KS="{pqc["legacy_v3_keystore"]}"')
print(f'HYBRID_EC_KS="{pqc["hybrid_ec_keystore"]}"')
print(f'HYBRID_PQC_KS="{pqc["hybrid_pqc_keystore"]}"')
PY
)"

UNCOMPRESSED_LIBS=0
OUT_APK="$ROOT_DIR/build/mobile-debian.apk"
while [ $# -gt 0 ]; do
    case "$1" in
        --uncompressed-libs)
            UNCOMPRESSED_LIBS=1
            shift
            ;;
        --out)
            OUT_APK="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--uncompressed-libs] [--out <path>]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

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
        [ -x "$home/bin/java" ] && [ -x "$home/bin/javac" ] || continue
        ver="$("$home/bin/java" -version 2>&1 | awk -F '[\".]' '/version/ {print ($2 == "1") ? $3 : $2; exit}')"
        if [ "${ver:-0}" -ge "$MIN_JDK" ]; then
            echo "$home"
            return 0
        fi
    done
    return 1
}

if ! JDK_HOME="$(discover_jdk)"; then
    echo "FATAL: JDK ${MIN_JDK}+ not found." >&2
    exit 1
fi
export JAVA_HOME="$JDK_HOME"
export PATH="$JAVA_HOME/bin:$PATH"

APK_BUILD="$ROOT_DIR/build/apk"
OBJ_DIR="$APK_BUILD/obj"
LIB_DIR="$APK_BUILD/lib"
ARM64_LIB_DIR="$LIB_DIR/arm64-v8a"
ASSETS_DIR="$APK_BUILD/assets"
RES_STAGE="$APK_BUILD/res-stage"
GEN_JAVA="$APK_BUILD/gen-java"
CLASSES_DIR="$APK_BUILD/classes"
DEX_DIR="$APK_BUILD/dex"
SIGNER_CLASSES="$APK_BUILD/signer-classes"

rm -rf "$APK_BUILD"
mkdir -p "$OBJ_DIR" "$ARM64_LIB_DIR" "$ASSETS_DIR" "$RES_STAGE" "$GEN_JAVA" "$CLASSES_DIR" "$DEX_DIR" "$SIGNER_CLASSES"
mkdir -p "$(dirname "$OUT_APK")"

ZIG="$TC/bin/zig"
SYSROOT="$TC/ndk-sysroot"
NDK_LIB_DIR="$SYSROOT/usr/lib/aarch64-linux-android/${NDK_API}"
TARGET_TRIPLE="aarch64-linux-android.${NDK_API}"

echo "[build-apk] 1/7 Compiling native aarch64 JNI & symbiote libraries (API ${NDK_API}, 16 KB ELF)..."
JNI_SRCS=(
    "$ROOT_DIR/host-c/pqc_verify_seal.c"
    "$ROOT_DIR/host-c/splash_wayland_bridge.c"
    "$ROOT_DIR/host-c/aaudio_ring_bridge.c"
    "$ROOT_DIR/host-c/native_runner_hostd.c"
)
while IFS= read -r f; do
    JNI_SRCS+=("$f")
done < <(find "$ROOT_DIR/host-c/crypto" -maxdepth 1 -name '*.c' | sort)
while IFS= read -r f; do
    JNI_SRCS+=("$f")
done < <(find "$ROOT_DIR/host-c/crypto/slhdsa-c" -maxdepth 1 -name '*.c' | sort)

JNI_OBJS=()
for src in "${JNI_SRCS[@]}"; do
    obj_name="$(echo "${src#$ROOT_DIR/host-c/}" | tr '/' '_' | sed 's/\.c$/.o/')"
    obj="$OBJ_DIR/$obj_name"
    "$ZIG" cc -target "$TARGET_TRIPLE" -std=c11 -fPIC -O2 -pthread \
        -I"$ROOT_DIR/host-c" \
        -I"$ROOT_DIR/host-c/crypto" \
        -isystem "$SYSROOT/usr/include" \
        -isystem "$SYSROOT/usr/include/aarch64-linux-android" \
        -c "$src" -o "$obj"
    JNI_OBJS+=("$obj")
done

"$ZIG" ld.lld -shared -z now -z relro -z noexecstack \
    -z max-page-size=16384 -z common-page-size=16384 \
    -soname libsubstrate_jni.so \
    -L"$NDK_LIB_DIR" \
    "$NDK_LIB_DIR/crtbegin_so.o" \
    "${JNI_OBJS[@]}" \
    "$NDK_LIB_DIR/libclang_rt.builtins-aarch64-android.a" \
    -lc -ldl -lm \
    "$NDK_LIB_DIR/crtend_so.o" \
    -o "$ARM64_LIB_DIR/libsubstrate_jni.so"

"$ZIG" cc -target "$TARGET_TRIPLE" -std=c11 -fPIC -O2 -ffreestanding \
    -isystem "$SYSROOT/usr/include" \
    -isystem "$SYSROOT/usr/include/aarch64-linux-android" \
    -c "$ROOT_DIR/host-c/libsymbiote_loader.c" -o "$OBJ_DIR/libsymbiote_loader.o"

"$ZIG" ld.lld -shared -nostdlib -z now -z relro -z noexecstack \
    -z max-page-size=16384 -z common-page-size=16384 \
    -soname libsymbiote_loader.so \
    "$OBJ_DIR/libsymbiote_loader.o" \
    -o "$ARM64_LIB_DIR/libsymbiote_loader.so"

if [ -f "$ROOT_DIR/build/kernel/libuml_kernel.so" ]; then
    cp -f "$ROOT_DIR/build/kernel/libuml_kernel.so" "$ARM64_LIB_DIR/libuml_kernel.so"
else
    echo "[build-apk] WARN: build/kernel/libuml_kernel.so not found; skipping UML kernel staging." >&2
fi

# Stage available rootfs/initramfs/PQC key assets
for asset in \
    "$ROOT_DIR/build/initramfs/initramfs.cpio.zst" \
    "$ROOT_DIR/build/rootfs/base-debian.sqsh" \
    "$ROOT_DIR/build/rootfs/base-debian.subpqc02" \
    "$TC/keys/mldsa87.pk" \
    "$TC/keys/slhdsa256s.pk"; do
    if [ -f "$asset" ]; then
        cp -f "$asset" "$ASSETS_DIR/$(basename "$asset")"
    fi
done

echo "[build-apk] 2/7 Verifying 16 KB PT_LOAD and 64 B PT_TLS/RELRO ELF alignment..."
python3 "$ROOT_DIR/tools/verify_elf_tls64.py" "$ARM64_LIB_DIR"/*.so

echo "[build-apk] 3/7 Compiling Android resources with aapt2..."
for d in "$ROOT_DIR/res"/*; do
    [ -d "$d" ] || continue
    cp -r "$d" "$RES_STAGE/"
done
"$TC/bin/aapt2" compile --dir "$RES_STAGE" -o "$APK_BUILD/res.zip"
"$TC/bin/aapt2" link \
    -I "$TC/jars/android-37-hidden.jar" \
    --manifest "$ROOT_DIR/res/AndroidManifest.xml" \
    --min-sdk-version "$MIN_SDK" \
    --target-sdk-version "$TARGET_SDK" \
    --version-code "$VERSION_CODE" \
    --version-name "$VERSION_NAME" \
    --java "$GEN_JAVA" \
    --proguard "$APK_BUILD/aapt2-keep.pro" \
    -o "$APK_BUILD/base-res.apk" \
    "$APK_BUILD/res.zip"

echo "[build-apk] 4/7 Compiling Java sources and shrinking DEX with R8 (--min-api ${MIN_SDK})..."
JAVA_SRCS=()
while IFS= read -r f; do
    JAVA_SRCS+=("$f")
done < <(find "$ROOT_DIR/host-java" "$GEN_JAVA" -name '*.java' | sort)
javac --release 17 -cp "$TC/jars/android-37-hidden.jar" -d "$CLASSES_DIR" "${JAVA_SRCS[@]}"

cat "$APK_BUILD/aapt2-keep.pro" > "$APK_BUILD/r8-keep.pro"
cat << 'EOF' >> "$APK_BUILD/r8-keep.pro"
-dontobfuscate
-dontwarn android.**
-dontwarn dalvik.**
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class dev.substrate.debian.SubstrateApp { *; }
-keep class dev.substrate.debian.engine.Uid2000Server {
    public static void main(java.lang.String[]);
    *;
}
-keep class dev.substrate.debian.bus.** { *; }
-keep class dev.substrate.debian.engine.** { *; }
-keep class dev.substrate.debian.ui.** { *; }
EOF

CLASS_FILES=()
while IFS= read -r f; do
    CLASS_FILES+=("$f")
done < <(find "$CLASSES_DIR" -name '*.class' | sort)

java -Xmx2g -cp "$TC/jars/r8.jar" com.android.tools.r8.R8 \
    --release \
    --min-api "$MIN_SDK" \
    --lib "$TC/jars/android-37-hidden.jar" \
    --pg-conf "$APK_BUILD/r8-keep.pro" \
    --output "$DEX_DIR" \
    "${CLASS_FILES[@]}"

echo "[build-apk] 5/7 Packing flash-frugal 0xD935 APK..."
PACK_ARGS=(
    --base "$APK_BUILD/base-res.apk"
    --dex "$DEX_DIR/classes.dex"
    --lib-dir "$LIB_DIR"
    --assets "$ASSETS_DIR"
    --out "$APK_BUILD/unsigned.apk"
)
if [ "$UNCOMPRESSED_LIBS" = "1" ]; then
    PACK_ARGS+=(--uncompressed-libs)
fi
python3 "$ROOT_DIR/tools/pack_align16.py" "${PACK_ARGS[@]}"

echo "[build-apk] 6/7 Signing 3-key v2 + v3 + v3.1 + Android 17 v3.2 (0x70e1c89f)..."
javac --release 24 -cp "$TC/jars/apksig.jar" -d "$SIGNER_CLASSES" "$ROOT_DIR/tools/SignApkHybrid.java"
java -Xmx2g -cp "$TC/jars/apksig.jar:$SIGNER_CLASSES" SignApkHybrid \
    --in "$APK_BUILD/unsigned.apk" \
    --out "$OUT_APK" \
    --legacy-ks "$ROOT_DIR/$LEGACY_KS" \
    --hybrid-ec-ks "$ROOT_DIR/$HYBRID_EC_KS" \
    --hybrid-pqc-ks "$ROOT_DIR/$HYBRID_PQC_KS"

echo "[build-apk] 7/7 Verifying signatures and zipalign -c -P 16 -v 4..."
java -Xmx2g -cp "$TC/jars/apksig.jar:$SIGNER_CLASSES" SignApkHybrid --verify "$OUT_APK"
"$TC/bin/zipalign" -c -P 16 -v 4 "$OUT_APK"

echo "[build-apk] SUCCESS: $OUT_APK ($(stat -c '%s' "$OUT_APK") bytes)"
