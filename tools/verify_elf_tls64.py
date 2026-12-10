#!/usr/bin/env python3
"""Strict ELF64 aarch64 alignment verifier for Android 14-17 (16 KB PT_LOAD & 64 B PT_TLS/RELRO)."""
import argparse
import struct
import sys

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_AARCH64 = 183

PT_LOAD = 1
PT_TLS = 7
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

PAGE_SIZE_16K = 16384
TLS_ALIGN_64 = 64


def verify_elf(path: str) -> list[str]:
    errors: list[str] = []
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 64:
        return [f"{path}: file too small ({len(data)} bytes) to be ELF64"]

    if data[0:4] != ELF_MAGIC:
        return [f"{path}: invalid ELF magic {data[0:4]!r}"]
    if data[4] != ELFCLASS64:
        errors.append(f"{path}: EI_CLASS={data[4]} (expected ELFCLASS64=2)")
    if data[5] != ELFDATA2LSB:
        errors.append(f"{path}: EI_DATA={data[5]} (expected ELFDATA2LSB=1)")

    e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum = (
        struct.unpack_from("<HHIQQQIHHH", data, 16)
    )
    if e_machine != EM_AARCH64:
        errors.append(f"{path}: e_machine={e_machine} (expected EM_AARCH64=183)")
    if e_phentsize != 56 or e_phnum == 0:
        errors.append(f"{path}: invalid program header table (e_phentsize={e_phentsize}, e_phnum={e_phnum})")
        return errors
    if e_phoff + e_phentsize * e_phnum > len(data):
        errors.append(f"{path}: truncated program header table")
        return errors

    pt_load_count = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )

        if p_type == PT_LOAD:
            pt_load_count += 1
            if p_align != PAGE_SIZE_16K:
                errors.append(
                    f"{path}: PT_LOAD[{idx}] p_align={p_align} != {PAGE_SIZE_16K}"
                )
            if (p_vaddr % PAGE_SIZE_16K) != (p_offset % PAGE_SIZE_16K):
                errors.append(
                    f"{path}: PT_LOAD[{idx}] p_vaddr (0x{p_vaddr:x}) % 16384 != p_offset (0x{p_offset:x}) % 16384"
                )
            if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X):
                errors.append(f"{path}: PT_LOAD[{idx}] violates W^X (PF_W | PF_X)")

        elif p_type == PT_TLS:
            if p_align < TLS_ALIGN_64 or (p_align & (p_align - 1)) != 0:
                errors.append(
                    f"{path}: PT_TLS[{idx}] p_align={p_align} < {TLS_ALIGN_64} (or not power of 2)"
                )
            if p_memsz > 0 and (p_vaddr % TLS_ALIGN_64) != 0:
                errors.append(
                    f"{path}: PT_TLS[{idx}] p_vaddr=0x{p_vaddr:x} not {TLS_ALIGN_64}-byte aligned"
                )

        elif p_type == PT_GNU_RELRO:
            if p_memsz > 0:
                if (p_vaddr % PAGE_SIZE_16K) != (p_offset % PAGE_SIZE_16K):
                    errors.append(
                        f"{path}: PT_GNU_RELRO[{idx}] p_vaddr (0x{p_vaddr:x}) % 16384 != p_offset (0x{p_offset:x}) % 16384"
                    )
                relro_end = p_vaddr + p_memsz
                if (relro_end % TLS_ALIGN_64) != 0 or (relro_end % PAGE_SIZE_16K) != 0:
                    errors.append(
                        f"{path}: PT_GNU_RELRO[{idx}] end 0x{relro_end:x} is not 16KB/64B aligned"
                    )

        elif p_type == PT_GNU_STACK:
            if (p_flags & PF_X) != 0:
                errors.append(f"{path}: PT_GNU_STACK[{idx}] is executable (PF_X set)")

    if pt_load_count == 0:
        errors.append(f"{path}: contains zero PT_LOAD segments")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("elf_files", nargs="+", help="One or more ELF64 aarch64 binaries/DSOs to verify")
    args = ap.parse_args()

    all_errors: list[str] = []
    for path in args.elf_files:
        errs = verify_elf(path)
        if errs:
            all_errors.extend(errs)
        else:
            print(f"[verify_elf_tls64] OK: {path} (aarch64, PT_LOAD=16KB, PT_TLS/RELRO>=64B)")

    if all_errors:
        for e in all_errors:
            print(f"[verify_elf_tls64] FAIL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
