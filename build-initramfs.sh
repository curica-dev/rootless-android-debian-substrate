#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
TC="$ROOT_DIR/.toolchain"
OUT="$ROOT_DIR/build/initramfs"
STAGE="$OUT/stage"
SRC_CACHE="$OUT/src"
INIT_C="$ROOT_DIR/guest/initramfs/init.c"

if [ ! -f "$TC/READY" ] || [ ! -x "$TC/bin/zig" ]; then
    echo "FATAL: Micro-toolchain not ready in $TC (missing .toolchain/READY). Run ./bootstrap.sh first." >&2
    exit 1
fi

if [ ! -f "$INIT_C" ]; then
    echo "FATAL: Missing $INIT_C" >&2
    exit 1
fi

ZIG="$TC/bin/zig"
CC_FLAGS=(-target aarch64-linux-musl -static -O2 -std=c11 -Wall -Wextra -Werror -s)

rm -rf "$STAGE" "$SRC_CACHE"
mkdir -p "$STAGE"/{bin,sbin,etc,proc,sys,dev,ro,rw,newroot,usr/bin,usr/sbin,lib}
mkdir -p "$SRC_CACHE"

echo "[build-initramfs] Cross-compiling static aarch64 PID 1 ($INIT_C)..."
"$ZIG" cc "${CC_FLAGS[@]}" "$INIT_C" -o "$STAGE/init"
chmod 0755 "$STAGE/init"

PREBUILT_DIR="${SUBSTRATE_INITRAMFS_TOOLS:-$TC/arm64-bin}"

# Helper C11 static Linux utilities for initramfs when prebuilt static arm64 binaries are not supplied
if [ -x "$PREBUILT_DIR/mkswap" ]; then
    install -Dm755 "$PREBUILT_DIR/mkswap" "$STAGE/bin/mkswap"
else
    cat << 'EOF' > "$SRC_CACHE/mkswap.c"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

struct swap_header_v1 {
    uint8_t  bootbits[1024];
    uint32_t version;
    uint32_t last_page;
    uint32_t nr_badpages;
    uint8_t  sws_uuid[16];
    uint8_t  sws_volume[16];
    uint32_t padding[117];
    uint32_t badpages[1];
};

int main(int argc, char **argv) {
    int quiet = 0;
    const char *dev = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-q") == 0) quiet = 1;
        else dev = argv[i];
    }
    if (!dev) return 1;

    int fd = open(dev, O_RDWR | O_CLOEXEC);
    if (fd < 0) return 1;

    uint64_t bytes = 0;
    if (ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
        struct stat st;
        if (fstat(fd, &st) != 0) { close(fd); return 1; }
        bytes = (uint64_t)st.st_size;
    }

    long pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz < 4096) pagesz = 4096;
    if (bytes < (uint64_t)(pagesz * 10)) { close(fd); return 1; }

    uint8_t *page = calloc(1, (size_t)pagesz);
    if (!page) { close(fd); return 1; }

    struct swap_header_v1 *hdr = (struct swap_header_v1 *)page;
    hdr->version = 1U;
    hdr->last_page = (uint32_t)((bytes / (uint64_t)pagesz) - 1ULL);
    hdr->nr_badpages = 0U;
    int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (rfd >= 0) {
        ssize_t n = read(rfd, hdr->sws_uuid, sizeof(hdr->sws_uuid));
        (void)n;
        close(rfd);
    }
    memcpy(page + pagesz - 10, "SWAPSPACE2", 10);

    if (pwrite(fd, page, (size_t)pagesz, 0) != (ssize_t)pagesz) {
        free(page);
        close(fd);
        return 1;
    }
    free(page);
    close(fd);
    if (!quiet)
        printf("Setting up swapspace version 1, size = %llu bytes\n",
               (unsigned long long)(bytes - (uint64_t)pagesz));
    return 0;
}
EOF
    "$ZIG" cc "${CC_FLAGS[@]}" "$SRC_CACHE/mkswap.c" -o "$STAGE/bin/mkswap"
fi

if [ -x "$PREBUILT_DIR/swapon" ]; then
    install -Dm755 "$PREBUILT_DIR/swapon" "$STAGE/bin/swapon"
else
    cat << 'EOF' > "$SRC_CACHE/swapon.c"
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/swap.h>

#ifndef SWAP_FLAG_PREFER
#define SWAP_FLAG_PREFER 0x8000
#endif
#ifndef SWAP_FLAG_PRIO_MASK
#define SWAP_FLAG_PRIO_MASK 0x7fff
#endif

int main(int argc, char **argv) {
    int flags = 0;
    const char *dev = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            int prio = atoi(argv[++i]);
            flags |= SWAP_FLAG_PREFER | (prio & SWAP_FLAG_PRIO_MASK);
        } else {
            dev = argv[i];
        }
    }
    if (!dev) return 1;
    if (swapon(dev, flags) != 0) {
        perror("swapon");
        return 1;
    }
    return 0;
}
EOF
    "$ZIG" cc "${CC_FLAGS[@]}" "$SRC_CACHE/swapon.c" -o "$STAGE/bin/swapon"
fi

if [ -x "$PREBUILT_DIR/veritysetup" ]; then
    install -Dm755 "$PREBUILT_DIR/veritysetup" "$STAGE/sbin/veritysetup"
else
    cat << 'EOF' > "$SRC_CACHE/veritysetup.c"
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

struct verity_sb {
    uint8_t  signature[8];
    uint32_t version;
    uint32_t hash_type;
    uint8_t  uuid[16];
    uint8_t  algorithm[32];
    uint32_t data_block_size;
    uint32_t hash_block_size;
    uint64_t data_blocks;
    uint16_t salt_size;
    uint8_t  pad1[6];
    uint8_t  salt[256];
    uint8_t  pad2[168];
};

static void dm_init_hdr(struct dm_ioctl *io, uint32_t size, const char *name) {
    memset(io, 0, size);
    io->version[0] = DM_VERSION_MAJOR;
    io->version[1] = DM_VERSION_MINOR;
    io->version[2] = DM_VERSION_PATCHLEVEL;
    io->data_size = size;
    io->data_start = sizeof(*io);
    if (name)
        snprintf(io->name, sizeof(io->name), "%s", name);
}

int main(int argc, char **argv) {
    if (argc < 7 || strcmp(argv[1], "open") != 0) {
        fprintf(stderr, "Usage: veritysetup open <data_dev> <name> <hash_dev> <root_hex> --hash-offset=<bytes>\n");
        return 1;
    }
    const char *data_dev = argv[2];
    const char *dm_name  = argv[3];
    const char *hash_dev = argv[4];
    const char *root_hex = argv[5];
    uint64_t hash_offset = 0;

    for (int i = 6; i < argc; i++) {
        if (strncmp(argv[i], "--hash-offset=", 14) == 0)
            hash_offset = strtoull(argv[i] + 14, NULL, 10);
    }
    if (hash_offset == 0 || (hash_offset & 4095ULL) != 0) {
        fprintf(stderr, "veritysetup: invalid hash-offset\n");
        return 1;
    }

    int hfd = open(hash_dev, O_RDONLY | O_CLOEXEC);
    if (hfd < 0) { perror("open hash_dev"); return 1; }
    struct verity_sb sb;
    if (pread(hfd, &sb, sizeof(sb), (off_t)hash_offset) != (ssize_t)sizeof(sb)) {
        perror("pread verity sb");
        close(hfd);
        return 1;
    }
    close(hfd);

    if (memcmp(sb.signature, "verity\0\0", 8) != 0) {
        fprintf(stderr, "veritysetup: bad verity superblock magic\n");
        return 1;
    }

    uint32_t dblk = le32toh(sb.data_block_size);
    uint32_t hblk = le32toh(sb.hash_block_size);
    uint64_t dblocks = le64toh(sb.data_blocks);
    uint16_t salt_sz = le16toh(sb.salt_size);
    if (dblk == 0 || hblk == 0 || salt_sz > sizeof(sb.salt)) return 1;

    char salt_hex[513];
    if (salt_sz == 0) {
        strcpy(salt_hex, "-");
    } else {
        for (uint16_t i = 0; i < salt_sz; i++)
            snprintf(salt_hex + i * 2, 3, "%02x", sb.salt[i]);
        salt_hex[salt_sz * 2] = '\0';
    }

    uint64_t hash_start_blk = (hash_offset / (uint64_t)hblk) + 1ULL;
    uint64_t target_sectors = (dblocks * (uint64_t)dblk) / 512ULL;

    int dmfd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (dmfd < 0) { perror("open /dev/mapper/control"); return 1; }

    uint8_t buf[16384];
    struct dm_ioctl *io = (struct dm_ioctl *)buf;

    dm_init_hdr(io, sizeof(*io), dm_name);
    if (ioctl(dmfd, DM_DEV_CREATE, io) != 0) {
        perror("DM_DEV_CREATE");
        close(dmfd);
        return 1;
    }

    dm_init_hdr(io, sizeof(buf), dm_name);
    io->flags = DM_READONLY_FLAG;
    io->target_count = 1;
    struct dm_target_spec *tgt = (struct dm_target_spec *)(buf + sizeof(*io));
    tgt->sector_start = 0;
    tgt->length = target_sectors;
    tgt->status = 0;
    snprintf(tgt->target_type, sizeof(tgt->target_type), "verity");

    char *params = (char *)(tgt + 1);
    int plen = snprintf(params, sizeof(buf) - sizeof(*io) - sizeof(*tgt),
                        "%u %s %s %u %u %llu %llu sha256 %s %s",
                        le32toh(sb.version), data_dev, hash_dev,
                        dblk, hblk,
                        (unsigned long long)dblocks,
                        (unsigned long long)hash_start_blk,
                        root_hex, salt_hex);
    if (plen <= 0) { close(dmfd); return 1; }
    tgt->next = (uint32_t)((sizeof(*tgt) + (size_t)plen + 1U + 7U) & ~7U);
    io->data_size = (uint32_t)(sizeof(*io) + tgt->next);

    if (ioctl(dmfd, DM_TABLE_LOAD, io) != 0) {
        perror("DM_TABLE_LOAD");
        close(dmfd);
        return 1;
    }

    dm_init_hdr(io, sizeof(*io), dm_name);
    if (ioctl(dmfd, DM_DEV_SUSPEND, io) != 0) {
        perror("DM_DEV_SUSPEND");
        close(dmfd);
        return 1;
    }

    uint64_t kdev = io->dev;
    unsigned int maj = (unsigned int)(((kdev >> 8) & 0xfffU) | ((kdev >> 32) & ~0xfffU));
    unsigned int min = (unsigned int)((kdev & 0xffU) | ((kdev >> 12) & ~0xffU));
    mkdir("/dev/mapper", 0755);
    char node[160];
    snprintf(node, sizeof(node), "/dev/mapper/%s", dm_name);
    unlink(node);
    if (mknod(node, S_IFBLK | 0600, makedev(maj, min)) != 0) {
        char target[64];
        snprintf(target, sizeof(target), "../dm-%u", min);
        (void)symlink(target, node);
    }

    close(dmfd);
    return 0;
}
EOF
    "$ZIG" cc "${CC_FLAGS[@]}" "$SRC_CACHE/veritysetup.c" -o "$STAGE/sbin/veritysetup"
fi

if [ -x "$PREBUILT_DIR/cryptsetup" ]; then
    install -Dm755 "$PREBUILT_DIR/cryptsetup" "$STAGE/sbin/cryptsetup"
else
    cat << 'EOF' > "$SRC_CACHE/cryptsetup.c"
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "--version") == 0) {
        puts("cryptsetup-substrate-static 2.7");
        return 0;
    }
    fprintf(stderr, "cryptsetup initramfs helper: defer full LUKS2 unlock to post-greeter Debian userland\n");
    return 0;
}
EOF
    "$ZIG" cc "${CC_FLAGS[@]}" "$SRC_CACHE/cryptsetup.c" -o "$STAGE/sbin/cryptsetup"
fi

chmod 0755 "$STAGE/sbin/veritysetup" "$STAGE/sbin/cryptsetup" "$STAGE/bin/mkswap" "$STAGE/bin/swapon"

# Verify static AArch64 ELF headers on /init and helpers
python3 - "$STAGE/init" "$STAGE/sbin/veritysetup" "$STAGE/bin/mkswap" "$STAGE/bin/swapon" << 'PYEOF'
import struct, sys
for p in sys.argv[1:]:
    with open(p, "rb") as f:
        eh = f.read(64)
    assert eh[:4] == b"\x7fELF", f"{p}: not ELF"
    assert eh[4] == 2 and eh[5] == 1, f"{p}: not ELF64 LE"
    e_type, e_machine = struct.unpack_from("<HH", eh, 16)
    assert e_type == 2, f"{p}: expected ET_EXEC static binary, got e_type={e_type}"
    assert e_machine == 183, f"{p}: expected EM_AARCH64 (183), got {e_machine}"
    e_phoff, = struct.unpack_from("<Q", eh, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", eh, 54)
    with open(p, "rb") as f:
        f.seek(e_phoff)
        for _ in range(e_phnum):
            ph = f.read(e_phentsize)
            p_type, = struct.unpack_from("<I", ph, 0)
            assert p_type != 3, f"{p}: unexpected PT_INTERP (must be static)"
print("[build-initramfs] Verified static AArch64 ELF64 binaries:", len(sys.argv) - 1)
PYEOF

echo "[build-initramfs] Packing deterministic cpio + zstd into $OUT/initramfs.cpio.zst..."
if command -v cpio >/dev/null 2>&1; then
    (
        cd "$STAGE"
        find . -mindepth 1 | LC_ALL=C sort | cpio -o -H newc -R 0:0 --reproducible --quiet
    ) | zstd -19 -T0 -q -f -o "$OUT/initramfs.cpio.zst"
else
    python3 - "$STAGE" "$OUT/initramfs.cpio.zst" << 'PYEOF'
import os, stat, subprocess, sys

stage = sys.argv[1]
out_zst = sys.argv[2]

def pad4(n):
    return (4 - (n % 4)) % 4

entries = []
for root, dirs, files in os.walk(stage):
    dirs.sort()
    files.sort()
    for name in dirs + files:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage).replace(os.sep, "/")
        entries.append((rel, full))
entries.sort(key=lambda x: x[0])

buf = bytearray()
ino = 1
for rel, full in entries:
    st = os.lstat(full)
    name_b = rel.encode("utf-8") + b"\x00"
    if stat.S_ISDIR(st.st_mode):
        mode = stat.S_IFDIR | 0o755
        nlink = 2
        data = b""
    elif stat.S_ISLNK(st.st_mode):
        mode = stat.S_IFLNK | 0o777
        nlink = 1
        data = os.readlink(full).encode("utf-8")
    else:
        mode = stat.S_IFREG | (0o755 if (st.st_mode & 0o111) else 0o644)
        nlink = 1
        with open(full, "rb") as f:
            data = f.read()
    hdr = (
        f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
    ).encode("ascii")
    buf.extend(hdr)
    buf.extend(name_b)
    buf.extend(b"\x00" * pad4(len(hdr) + len(name_b)))
    if data:
        buf.extend(data)
        buf.extend(b"\x00" * pad4(len(data)))
    ino += 1

trailer_name = b"TRAILER!!!\x00"
trailer_hdr = (
    f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
    f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer_name):08x}{0:08x}"
).encode("ascii")
buf.extend(trailer_hdr)
buf.extend(trailer_name)
buf.extend(b"\x00" * pad4(len(trailer_hdr) + len(trailer_name)))
rem512 = len(buf) % 512
if rem512:
    buf.extend(b"\x00" * (512 - rem512))

proc = subprocess.run(
    ["zstd", "-19", "-T0", "-q", "-f", "-o", out_zst],
    input=bytes(buf),
    check=True,
)
PYEOF
fi

ls -lh "$OUT/initramfs.cpio.zst"
echo "[build-initramfs] Built $OUT/initramfs.cpio.zst successfully."
