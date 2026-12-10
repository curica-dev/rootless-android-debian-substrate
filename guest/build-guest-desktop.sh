#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TC="$ROOT_DIR/.toolchain"
ZIG="$TC/bin/zig"

if [ ! -f "$TC/READY" ] || [ ! -x "$ZIG" ]; then
    echo "FATAL: .toolchain/READY and .toolchain/bin/zig are required (run ./bootstrap.sh first)." >&2
    exit 1
fi

OUT_NATIVE="$ROOT_DIR/build/guest-desktop"
OUT_OBJ="$OUT_NATIVE/obj-arm64"
OUT_STUBS="$OUT_NATIVE/arm64-stubs"
OUT_GUEST="$ROOT_DIR/build/guest"
mkdir -p "$OUT_NATIVE" "$OUT_OBJ" "$OUT_STUBS" "$OUT_GUEST"

PKGS="gtk4 libadwaita-1 gtk4-layer-shell-0 vte-2.91-gtk4"
NATIVE_CFLAGS="$(pkg-config --cflags $PKGS)"
NATIVE_LIBS="$(pkg-config --libs $PKGS)"

# Strip x86-specific flags emitted by host pkg-config (e.g. graphene sse flags)
ARM64_CFLAGS="$(printf '%s' "$NATIVE_CFLAGS" | sed -E 's/(^| )-mfpmath=sse//g; s/(^| )-msse2?//g; s/(^| )-I\/usr\/include\/x86_64-linux-gnu//g')"

TARGETS=(
    "debian-greeter:guest/greeter/debian_greeter.c"
    "workstation-shell:guest/desktop/workstation_shell.c"
    "android-window-host:guest/desktop/android_window_host.c"
    "workstation-calls:guest/desktop/workstation_calls.c"
    "workstation-settings:guest/desktop/workstation_settings.c"
    "workstation-store:guest/desktop/workstation_store.c"
)

echo "[guest-desktop] Step 1/4: Building 6 native GTK4/Libadwaita binaries (-Wall -Wextra)..."
for entry in "${TARGETS[@]}"; do
    name="${entry%%:*}"
    src="$ROOT_DIR/${entry#*:}"
    echo "  [native] $name"
    ${CC:-gcc} -std=c11 -O2 -Wall -Wextra -Werror \
        $NATIVE_CFLAGS "$src" -o "$OUT_NATIVE/$name" $NATIVE_LIBS
done

echo "[guest-desktop] Step 2/4: Compiling 6 aarch64-linux-gnu object files via Zig..."
for entry in "${TARGETS[@]}"; do
    name="${entry%%:*}"
    src="$ROOT_DIR/${entry#*:}"
    echo "  [arm64-cc] $name.o"
    "$ZIG" cc -target aarch64-linux-gnu -std=c11 -O2 -Wall -Wextra \
        $ARM64_CFLAGS -c "$src" -o "$OUT_OBJ/$name.o"
done

echo "[guest-desktop] Step 3/4: Generating minimal aarch64 SONAME .so link stubs..."
python3 - "$OUT_OBJ" "$OUT_STUBS" "$ZIG" << 'PY'
import os
import subprocess
import sys

obj_dir, stubs_dir, zig_bin = sys.argv[1], sys.argv[2], sys.argv[3]

# Ordered SONAMEs matching Debian 13.8 arm64 & Ubuntu Noble host libraries
LIBS = [
    ("adwaita-1",        "libadwaita-1.so.0"),
    ("gtk4-layer-shell", "libgtk4-layer-shell.so.0"),
    ("vte-2.91-gtk4",    "libvte-2.91-gtk4.so.0"),
    ("gtk-4",            "libgtk-4.so.1"),
    ("gio-2.0",          "libgio-2.0.so.0"),
    ("gobject-2.0",      "libgobject-2.0.so.0"),
    ("glib-2.0",         "libglib-2.0.so.0"),
    ("cairo",            "libcairo.so.2"),
    ("pango-1.0",        "libpango-1.0.so.0"),
    ("gdk_pixbuf-2.0",   "libgdk_pixbuf-2.0.so.0"),
    ("graphene-1.0",     "libgraphene-1.0.so.0"),
]

# Locate host .so files for accurate symbol -> SONAME + FUNC/DATA mapping
ld_out = subprocess.check_output(["ldconfig", "-p"], text=True)
soname_to_path = {}
for line in ld_out.splitlines():
    if " => " not in line:
        continue
    left, right = line.split(" => ", 1)
    soname = left.strip().split()[0]
    path = right.strip()
    if "x86-64" in left or "x86_64" in path:
        soname_to_path.setdefault(soname, path)

sym_owner = {}  # sym -> (lib_key, is_data)
for lib_key, soname in LIBS:
    path = soname_to_path.get(soname) or f"/usr/lib/x86_64-linux-gnu/{soname}"
    if not os.path.exists(path):
        continue
    nm_out = subprocess.check_output(["nm", "-D", "--defined-only", path], text=True)
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        stype, sname = parts[1], parts[2].split("@")[0]
        is_data = stype in ("B", "D", "G", "R", "S", "V", "b", "d", "g", "r", "s")
        sym_owner.setdefault(sname, (lib_key, is_data))

# Collect all undefined external symbols across our 6 aarch64 .o files
needed = set()
for fn in sorted(os.listdir(obj_dir)):
    if not fn.endswith(".o"):
        continue
    nm_u = subprocess.check_output(["nm", "-u", "--format=just-symbols",
                                    os.path.join(obj_dir, fn)], text=True)
    for line in nm_u.splitlines():
        s = line.strip().split("@")[0]
        if s:
            needed.add(s)

by_lib = {lib_key: [] for lib_key, _ in LIBS}
for sym in sorted(needed):
    if sym in sym_owner:
        lib_key, is_data = sym_owner[sym]
        by_lib[lib_key].append((sym, is_data))

for lib_key, soname in LIBS:
    stub_c = os.path.join(stubs_dir, f"stub_{lib_key}.c")
    stub_so = os.path.join(stubs_dir, soname)
    link_so = os.path.join(stubs_dir, f"lib{lib_key}.so")
    with open(stub_c, "w", encoding="utf-8") as f:
        f.write("/* Auto-generated minimal aarch64 link stub */\n")
        for sym, is_data in by_lib[lib_key]:
            if is_data:
                f.write(f"void *{sym} = 0;\n")
            else:
                f.write(f"void {sym}(void) {{}}\n")
        if not by_lib[lib_key]:
            f.write("void __substrate_stub_anchor_" + lib_key.replace("-", "_").replace(".", "_") + "(void) {}\n")

    subprocess.check_call([
        zig_bin, "cc", "-target", "aarch64-linux-gnu",
        "-shared", "-fPIC", "-O2",
        f"-Wl,-soname,{soname}",
        stub_c, "-o", stub_so
    ])
    if os.path.lexists(link_so):
        os.unlink(link_so)
    os.symlink(soname, link_so)
    print(f"  [stub] {soname} ({len(by_lib[lib_key])} symbols)")
PY

echo "[guest-desktop] Step 4/4: Linking 6 aarch64-linux-gnu ELFs into build/guest/..."
STUB_LIBS="-Wl,--as-needed -ladwaita-1 -lgtk4-layer-shell -lvte-2.91-gtk4 -lgtk-4 -lgio-2.0 -lgobject-2.0 -lglib-2.0 -lcairo -lpango-1.0 -lgdk_pixbuf-2.0 -lgraphene-1.0"
for entry in "${TARGETS[@]}"; do
    name="${entry%%:*}"
    echo "  [arm64-ld] $name"
    "$ZIG" cc -target aarch64-linux-gnu -O2 \
        "$OUT_OBJ/$name.o" -L"$OUT_STUBS" $STUB_LIBS \
        -o "$OUT_GUEST/$name"
done

echo "[guest-desktop] Verifying all 6 native and 6 aarch64 binaries..."
for entry in "${TARGETS[@]}"; do
    name="${entry%%:*}"
    [ -x "$OUT_NATIVE/$name" ] || { echo "Missing native: $OUT_NATIVE/$name" >&2; exit 1; }
    [ -x "$OUT_GUEST/$name" ]  || { echo "Missing aarch64: $OUT_GUEST/$name" >&2; exit 1; }
    readelf -h "$OUT_GUEST/$name" | grep -q "AArch64" || {
        echo "Not AArch64 ELF: $OUT_GUEST/$name" >&2
        exit 1
    }
done

echo "[guest-desktop] SUCCESS: 6 native + 6 aarch64 ELFs verified."
