#!/usr/bin/env python3
"""Flash-frugal & 16 KB-ready APK packer (tools/pack_align16.py)."""
import argparse
import os
import struct
import zipfile
import zlib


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


def pack_apk(
    base_apk: str,
    dex_path: str,
    lib_dir: str,
    assets_dir: str,
    uncompressed_libs: bool,
    out_apk: str,
) -> None:
    entries: list[tuple[str, bytes, bool, int]] = []
    with zipfile.ZipFile(base_apk, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.filename == "classes.dex" or info.filename.startswith("META-INF/"):
                continue
            raw = zf.read(info.filename)
            is_arsc = info.filename == "resources.arsc"
            entries.append((info.filename, raw, not is_arsc, 4 if is_arsc else 1))

    if os.path.isdir(dex_path):
        dex_files = sorted(fn for fn in os.listdir(dex_path) if fn.endswith(".dex"))
        if not dex_files:
            raise FileNotFoundError(f"No .dex files found in directory: {dex_path}")
        for fn in dex_files:
            with open(os.path.join(dex_path, fn), "rb") as f:
                entries.append((fn, f.read(), False, 4))
    else:
        with open(dex_path, "rb") as f:
            entries.append(("classes.dex", f.read(), False, 4))

    if lib_dir and os.path.isdir(lib_dir):
        for root, dirs, files in os.walk(lib_dir):
            dirs.sort()
            for fn in sorted(files):
                full = os.path.join(root, fn)
                rel = "lib/" + os.path.relpath(full, lib_dir).replace("\\", "/")
                with open(full, "rb") as f:
                    entries.append(
                        (
                            rel,
                            f.read(),
                            not uncompressed_libs,
                            16384 if uncompressed_libs else 1,
                        )
                    )

    if assets_dir and os.path.isdir(assets_dir):
        for root, dirs, files in os.walk(assets_dir):
            dirs.sort()
            for fn in sorted(files):
                full = os.path.join(root, fn)
                rel = "assets/" + os.path.relpath(full, assets_dir).replace("\\", "/")
                precomp = fn.endswith((".sqsh", ".zst", ".subpqc02"))
                with open(full, "rb") as f:
                    entries.append((rel, f.read(), not precomp, 4096 if precomp else 1))

    os.makedirs(os.path.dirname(os.path.abspath(out_apk)), exist_ok=True)
    cd_records: list[bytes] = []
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
            lfh = struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                20,
                0,
                method,
                0,
                0x21,
                crc,
                len(payload),
                len(raw),
                len(name_b),
                len(extra),
            )
            out.write(lfh + name_b + extra + payload)
            cd_hdr = struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                20,
                20,
                0,
                method,
                0,
                0x21,
                crc,
                len(payload),
                len(raw),
                len(name_b),
                0,
                0,
                0,
                0,
                0,
                lfh_off,
            )
            cd_records.append(cd_hdr + name_b)

        cd_off = out.tell()
        for rec in cd_records:
            out.write(rec)
        cd_size = out.tell() - cd_off
        out.write(
            struct.pack(
                "<4sHHHHIIH",
                b"PK\x05\x06",
                0,
                0,
                len(cd_records),
                len(cd_records),
                cd_size,
                cd_off,
                0,
            )
        )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--dex", required=True)
    ap.add_argument("--lib-dir", required=True)
    ap.add_argument("--assets", default="")
    ap.add_argument("--uncompressed-libs", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    pack_apk(a.base, a.dex, a.lib_dir, a.assets, a.uncompressed_libs, a.out)
