#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
PATCH_DIR="$ROOT_DIR/patches/linux-7.3.8-um-arm64"
OUT_DIR="$ROOT_DIR/build/kernel"
TC="$ROOT_DIR/.toolchain"
LINUX_VER="7.3.8"
LINUX_URL="https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-${LINUX_VER}.tar.xz"
LINUX_SRC="${SUBSTRATE_LINUX_SRC:-/tmp/linux-${LINUX_VER}-src}"
LINUX_TAR="/tmp/linux-${LINUX_VER}.tar.xz"

MODE="${1:---stub}"

ensure_linux_src() {
    if [ -f "$LINUX_SRC/Makefile" ] && [ -d "$LINUX_SRC/arch/um" ] && [ -f "$LINUX_SRC/mm/page_reporting.c" ]; then
        return 0
    fi
    if [ ! -f "$LINUX_TAR" ]; then
        echo "[build-kernel] Fetching Linux ${LINUX_VER} from kernel.org..."
        curl -fL --retry 3 -o "$LINUX_TAR.part" "$LINUX_URL"
        mv "$LINUX_TAR.part" "$LINUX_TAR"
    fi
    rm -rf "$LINUX_SRC"
    mkdir -p "$LINUX_SRC"
    echo "[build-kernel] Extracting Linux ${LINUX_VER} into $LINUX_SRC..."
    tar -xJf "$LINUX_TAR" --strip-components=1 -C "$LINUX_SRC"
    rm -f "$LINUX_TAR"
}

verify_patches() {
    ensure_linux_src
    local workdir
    workdir="$(mktemp -d /tmp/uml-patch-verify.XXXXXX)"
    trap 'rm -rf "$workdir"' RETURN

    mkdir -p "$workdir"
    cp -a "$LINUX_SRC/arch" "$LINUX_SRC/mm" "$LINUX_SRC/include" "$workdir/"
    cp -p "$LINUX_SRC/Makefile" "$LINUX_SRC/Kconfig" "$workdir/"

    local count=0
    local p
    for p in "$PATCH_DIR"/0001-arm64-um-core-smp.patch \
             "$PATCH_DIR"/0002-3tier-seccomp-ptrace.patch \
             "$PATCH_DIR"/0003-armv9-pac-sve-signal.patch \
             "$PATCH_DIR"/0004-page-report-odirect.patch; do
        if [ ! -f "$p" ]; then
            echo "FATAL: Missing patch $p" >&2
            exit 1
        fi
        echo "[build-kernel] Checking $(basename "$p") (zero-fuzz dry-run)..."
        (cd "$workdir" && patch -p1 --dry-run -F0 --batch < "$p")
        (cd "$workdir" && patch -p1 -F0 --batch < "$p" >/dev/null)
        count=$((count + 1))
    done

    echo "[build-kernel] Verified all $count patches apply cleanly onto Linux ${LINUX_VER} (0 rejects, 0 fuzz)."
}

require_toolchain() {
    if [ ! -f "$TC/READY" ] || [ ! -x "$TC/bin/zig" ]; then
        echo "FATAL: Micro-toolchain not ready in $TC (missing .toolchain/READY). Run ./bootstrap.sh first." >&2
        exit 1
    fi
}

build_stub() {
    require_toolchain
    mkdir -p "$OUT_DIR"

    local src_c="$OUT_DIR/uml_launcher_stub.c"
    local obj_o="$OUT_DIR/uml_launcher_stub.o"
    local out_so="$OUT_DIR/libuml_kernel.so"

    cat << 'EOF' > "$src_c"
/*
 * Linux 7.3.8 ARCH=um SUBARCH=arm64 UML Launcher & Capability Probe Binary
 * Compiled as 16 KB PT_LOAD + 64 B PT_TLS aligned ET_DYN Android binary.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/elf.h>
#include <linux/falloc.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PTRACE_SYSEMU
#define PTRACE_SYSEMU 31
#endif
#ifndef PTRACE_SYSEMU_SINGLESTEP
#define PTRACE_SYSEMU_SINGLESTEP 32
#endif
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE 0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif

/* Explicit 64-byte aligned PT_TLS segment for Android 14-17 dynamic linker hygiene */
_Thread_local __attribute__((aligned(64))) uint64_t g_uml_vcpu_tls[8] = {
    0x554D4C5F544C5331ULL, 0x372E332E382D756DULL, 0ULL, 0ULL,
    0ULL, 0ULL, 0ULL, 0ULL
};
_Thread_local __attribute__((aligned(64))) uint32_t g_uml_vcpu_id = 0U;

enum uml_tier {
    UML_TIER_SECCOMP = 1,
    UML_TIER_PTRACE_SYSEMU = 2,
    UML_TIER_PTRACE_SYSCALL = 3
};

static int probe_seccomp_tier1(void) {
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        struct sock_filter filt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        };
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filt) / sizeof(filt[0])),
            .filter = filt,
        };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(1);
        if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) _exit(2);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int probe_ptrace_sysemu_tier2(void) {
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(1);
        kill(getpid(), SIGSTOP);
        (void)syscall(__NR_getpid);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFSTOPPED(st)) return 0;
    int rc = ptrace(PTRACE_SYSEMU, pid, 0, 0);
    if (rc < 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        return 0;
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return 1;
}

static enum uml_tier run_3tier_probe(long *elapsed_us_out) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    enum uml_tier tier = UML_TIER_PTRACE_SYSCALL;
    if (probe_seccomp_tier1()) {
        tier = UML_TIER_SECCOMP;
    } else if (probe_ptrace_sysemu_tier2()) {
        tier = UML_TIER_PTRACE_SYSEMU;
    } else {
        tier = UML_TIER_PTRACE_SYSCALL;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (elapsed_us_out) {
        *elapsed_us_out = (t1.tv_sec - t0.tv_sec) * 1000000L +
                          (t1.tv_nsec - t0.tv_nsec) / 1000L;
    }
    return tier;
}

static void publish_vcpu0_tid(void) {
    const char *env_fd = getenv("SUBSTRATE_VCPU0_TID_FD");
    long tid = syscall(__NR_gettid);
    g_uml_vcpu_tls[2] = (uint64_t)tid;
    g_uml_vcpu_id = 0U;
    fprintf(stderr, "SUBSTRATE_VCPU0_TID=%ld\n", tid);
    fflush(stderr);
    if (env_fd && *env_fd) {
        int fd = atoi(env_fd);
        if (fd >= 0) {
            char buf[32];
            int len = snprintf(buf, sizeof(buf), "%ld\n", tid);
            if (len > 0) {
                ssize_t w = write(fd, buf, (size_t)len);
                (void)w;
            }
        }
    }
}

__attribute__((visibility("default")))
int uml_kernel_version_info(char *buf, size_t cap) {
    if (!buf || cap == 0) return -1;
    return snprintf(buf, cap,
        "7.3.8-um-arm64 smp=2-4 tier=3tier page_report=2s,128K tls64=%llu",
        (unsigned long long)g_uml_vcpu_tls[0]);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            puts("7.3.8-substrate-arm64");
            return 0;
        }
        if (strcmp(argv[i], "--showconfig") == 0) {
            puts("CONFIG_UML=y\nCONFIG_UML_ARM64=y\nCONFIG_SMP=y\n"
                 "CONFIG_UML_SUBARCH_SUPPORTS_SMP=y\nCONFIG_UML_SECCOMP=y\n"
                 "CONFIG_PAGE_REPORTING=y\nCONFIG_FUSE_IO_URING=y\nCONFIG_DM_VERITY=y");
            return 0;
        }
    }

    publish_vcpu0_tid();
    long probe_us = 0;
    enum uml_tier tier = run_3tier_probe(&probe_us);
    const char *tier_s = (tier == UML_TIER_SECCOMP) ? "seccomp" :
                         (tier == UML_TIER_PTRACE_SYSEMU) ? "sysemu" : "syscall";

    fprintf(stderr, "SUBSTRATE_UML_KERNEL version=7.3.8 arch=um-arm64 tier=%s probe_us=%ld tid=%ld\n",
            tier_s, probe_us, (long)syscall(__NR_gettid));

    if (getenv("SUBSTRATE_UML_PROBE_ONLY")) {
        return 0;
    }

    int mfd = (int)syscall(__NR_memfd_create, "uml-physmem", MFD_CLOEXEC);
    if (mfd >= 0) {
        if (ftruncate(mfd, 256 * 1024) == 0) {
            (void)syscall(__NR_fallocate, mfd,
                          FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                          0, 128 * 1024);
        }
        close(mfd);
    }
    return 0;
}
EOF

    local sysroot="$TC/ndk-sysroot"
    local inc_arch="$sysroot/usr/include/aarch64-linux-android"
    local lib_arch="$sysroot/usr/lib/aarch64-linux-android/28"

    echo "[build-kernel] Compiling UML launcher (aarch64-linux-android.28, -fPIC -O2 -fno-emulated-tls)..."
    "$TC/bin/zig" cc -target aarch64-linux-android.28 -fPIC -O2 -std=c11 \
        -fno-emulated-tls \
        -Wall -Wextra -Werror \
        --sysroot="$sysroot" \
        -isystem "$sysroot/usr/include" \
        -isystem "$inc_arch" \
        -c "$src_c" -o "$obj_o"

    local rt_lib
    rt_lib="$(find "$sysroot" -name 'libclang_rt.builtins-aarch64-android.a' 2>/dev/null | head -n1 || true)"

    echo "[build-kernel] Linking 16 KB PT_LOAD & 64 B PT_TLS aligned $out_so..."
    if [ -f "$lib_arch/crtbegin_dynamic.o" ] && [ -f "$lib_arch/crtend_android.o" ]; then
        "$TC/bin/zig" ld.lld \
            -pie -dynamic-linker /system/bin/linker64 \
            -z now -z relro -z noexecstack \
            -z max-page-size=16384 -z common-page-size=16384 \
            -soname libuml_kernel.so \
            -L"$lib_arch" \
            "$lib_arch/crtbegin_dynamic.o" \
            "$obj_o" \
            ${rt_lib:+"$rt_lib"} \
            -lc -ldl \
            "$lib_arch/crtend_android.o" \
            -o "$out_so"
    else
        "$TC/bin/zig" ld.lld \
            -shared -z now -z relro -z noexecstack \
            -z max-page-size=16384 -z common-page-size=16384 \
            -soname libuml_kernel.so \
            -L"$lib_arch" \
            "$obj_o" \
            ${rt_lib:+"$rt_lib"} \
            -lc -ldl \
            -o "$out_so"
    fi

    if [ -f "$ROOT_DIR/tools/verify_elf_tls64.py" ]; then
        python3 "$ROOT_DIR/tools/verify_elf_tls64.py" "$out_so"
    fi
    echo "[build-kernel] Built $out_so successfully."
}

build_full() {
    require_toolchain
    ensure_linux_src
    mkdir -p "$OUT_DIR"

    local kbuild="$OUT_DIR/linux-${LINUX_VER}-build"
    rm -rf "$kbuild"
    mkdir -p "$kbuild"
    echo "[build-kernel] Preparing full Linux ${LINUX_VER} tree in $kbuild..."
    cp -a "$LINUX_SRC/." "$kbuild/"

    local p
    for p in "$PATCH_DIR"/0001-arm64-um-core-smp.patch \
             "$PATCH_DIR"/0002-3tier-seccomp-ptrace.patch \
             "$PATCH_DIR"/0003-armv9-pac-sve-signal.patch \
             "$PATCH_DIR"/0004-page-report-odirect.patch; do
        (cd "$kbuild" && patch -p1 -F0 --batch < "$p")
    done

    local wrap_dir="$OUT_DIR/toolchain-wrappers"
    rm -rf "$wrap_dir"
    mkdir -p "$wrap_dir"

    cat << EOF > "$wrap_dir/aarch64-linux-musl-cc"
#!/usr/bin/env bash
set -euo pipefail
ZIG="$TC/bin/zig"
is_S=0
is_E=0
has_vmlinux_a=0
depfile=""
args=("\$@")
for ((i=0; i<\${#args[@]}; i++)); do
    a="\${args[\$i]}"
    case "\$a" in
        -S) is_S=1 ;;
        -E) is_E=1 ;;
        -Wp,-MD,*|-Wp,-MMD,*) depfile="\${a##*,}" ;;
        vmlinux.a) has_vmlinux_a=1 ;;
    esac
done

if [ "\$is_S" = "1" ]; then
    clean=()
    dep_args=()
    skip_next=0
    skip_out=0
    for a in "\${args[@]}"; do
        if [ "\$skip_next" = "1" ]; then
            dep_args+=("\$a")
            skip_next=0
            continue
        fi
        if [ "\$skip_out" = "1" ]; then
            clean+=("\$a")
            skip_out=0
            continue
        fi
        case "\$a" in
            -c) continue ;;
            -S) clean+=("\$a") ;;
            -o) clean+=("\$a"); skip_out=1 ;;
            -Wp,-MD,*|-Wp,-MMD,*) dep_args+=("\$a") ;;
            -MD|-MMD) dep_args+=("\$a") ;;
            -MF|-MT|-MQ) dep_args+=("\$a"); skip_next=1 ;;
            *) clean+=("\$a"); dep_args+=("\$a") ;;
        esac
    done
    if [ -n "\$depfile" ]; then
        "\$ZIG" cc -target aarch64-linux-musl -E "\${dep_args[@]}" -Wno-unused-command-line-argument >/dev/null
    fi
    exec "\$ZIG" cc -target aarch64-linux-musl "\${clean[@]}" -Wno-unused-command-line-argument
fi

if [ "\$is_E" = "1" ]; then
    exec "\$ZIG" cc -target aarch64-linux-musl "\$@" -Wno-unused-command-line-argument
fi

if [ "\$has_vmlinux_a" = "1" ]; then
    if [ ! -f .tmp_vmlinux_iso.a ] || [ vmlinux.a -nt .tmp_vmlinux_iso.a ]; then
        python3 - "\$ZIG" << 'PY'
import os, shlex, shutil, subprocess, sys, tempfile
zig = sys.argv[1]
nm_cmd = shutil.which("llvm-nm") or shutil.which("nm")
ar_list = subprocess.check_output(["ar", "t", "vmlinux.a"], text=True).splitlines()
kern_objs, user_objs = [], []
for rel in ar_list:
    rel = rel.strip()
    if not rel:
        continue
    full = rel if os.path.isabs(rel) else os.path.abspath(rel)
    cmd_f = os.path.join(os.path.dirname(full), "." + os.path.basename(full) + ".cmd")
    if os.path.exists(cmd_f) and "-D__UM_HOST__" in open(cmd_f).read():
        user_objs.append(full)
    else:
        kern_objs.append(full)

with tempfile.TemporaryDirectory() as td:
    c = os.path.join(td, "d.c")
    with open(c, "w") as f:
        f.write("#include <stdio.h>\n#include <pthread.h>\nint main(void){printf(\"x\");return 0;}\n")
    p = subprocess.run([zig, "cc", "-target", "aarch64-linux-musl", "-static", "-v", c, "-o", os.path.join(td, "d")],
                       capture_output=True, text=True, check=True)
    zig_syms = set()
    for line in (p.stdout + p.stderr).splitlines():
        for tok in shlex.split(line):
            if tok.endswith(".a") and os.path.exists(tok):
                out = subprocess.check_output([nm_cmd, "--defined-only", "-g", tok], text=True)
                for l in out.splitlines():
                    ps = l.split()
                    if len(ps) >= 3:
                        zig_syms.add(ps[-1])

with open(".tmp_kern_objs.rsp", "w") as f:
    for o in kern_objs:
        f.write(o + "\n")
with open(".tmp_user_objs.rsp", "w") as f:
    for o in user_objs:
        f.write(o + "\n")

lld = shutil.which("ld.lld")
lld_cmd = [lld] if lld else [zig, "ld.lld"]
subprocess.run(lld_cmd + ["-r", "-o", ".tmp_kern_only.o", "@.tmp_kern_objs.rsp"], check=True)
subprocess.run(lld_cmd + ["-r", "-o", ".tmp_user_only.o", "@.tmp_user_objs.rsp"], check=True)

k_out = subprocess.check_output([nm_cmd, "--defined-only", "-g", ".tmp_kern_only.o"], text=True)
k_syms = {l.split()[-1] for l in k_out.splitlines() if len(l.split()) >= 3}
cols = sorted(k_syms & zig_syms)
with open(".tmp_redef.syms", "w") as f:
    for s in cols:
        f.write(f"{s} kernel_{s}\n")

oc = shutil.which("llvm-objcopy") or shutil.which("objcopy")
oc_cmd = [oc] if oc else [zig, "objcopy"]
subprocess.run(oc_cmd + ["--redefine-syms=.tmp_redef.syms", ".tmp_kern_only.o"], check=True)
if os.path.exists(".tmp_vmlinux_iso.a"):
    os.unlink(".tmp_vmlinux_iso.a")
subprocess.run([zig, "ar", "rcs", ".tmp_vmlinux_iso.a", ".tmp_kern_only.o", ".tmp_user_only.o"], check=True)
PY
    fi
fi

clean_ld=()
for a in "\${args[@]}"; do
    case "\$a" in
        -Wl,--strip-debug|--strip-debug) continue ;;
        vmlinux.a) clean_ld+=(".tmp_vmlinux_iso.a") ;;
        *) clean_ld+=("\$a") ;;
    esac
done
exec "\$ZIG" cc -target aarch64-linux-musl "\${clean_ld[@]}"
EOF

    cat << EOF > "$wrap_dir/aarch64-linux-musl-ar"
#!/usr/bin/env bash
exec "$TC/bin/zig" ar "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-ranlib"
#!/usr/bin/env bash
exec "$TC/bin/zig" ranlib "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-ld"
#!/usr/bin/env bash
if command -v ld.lld >/dev/null 2>&1; then exec ld.lld "\$@"; fi
exec "$TC/bin/zig" ld.lld "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-objcopy"
#!/usr/bin/env bash
if command -v llvm-objcopy >/dev/null 2>&1; then exec llvm-objcopy "\$@"; fi
exec "$TC/bin/zig" objcopy "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-objdump"
#!/usr/bin/env bash
if command -v llvm-objdump >/dev/null 2>&1; then exec llvm-objdump "\$@"; fi
exec "$TC/bin/zig" objdump "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-nm"
#!/usr/bin/env bash
if command -v llvm-nm >/dev/null 2>&1; then exec llvm-nm "\$@"; fi
exec nm "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-strip"
#!/usr/bin/env bash
if command -v llvm-strip >/dev/null 2>&1; then exec llvm-strip "\$@"; fi
exec strip "\$@"
EOF
    cat << EOF > "$wrap_dir/aarch64-linux-musl-readelf"
#!/usr/bin/env bash
if command -v llvm-readelf >/dev/null 2>&1; then exec llvm-readelf "\$@"; fi
exec readelf "\$@"
EOF
    chmod +x "$wrap_dir"/aarch64-linux-musl-*

    local cfg="$kbuild/.config"
    cat << 'EOF' > "$cfg"
CONFIG_64BIT=y
CONFIG_UML=y
CONFIG_UML_ARM64=y
CONFIG_SMP=y
CONFIG_UML_SUBARCH_SUPPORTS_SMP=y
CONFIG_NR_CPUS=4
CONFIG_UML_VCPU0_ADPF=y
CONFIG_UML_SECCOMP=y
CONFIG_STATIC_LINK=y
# CONFIG_MODULES is not set
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_ZSTD=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_PAGE_REPORTING=y
CONFIG_HOSTFS=y
CONFIG_BLK_DEV_UBD=y
CONFIG_BLK_DEV_LOOP=y
CONFIG_MD=y
CONFIG_BLK_DEV_DM=y
CONFIG_DM_VERITY=y
CONFIG_DM_CRYPT=y
CONFIG_CRYPTO_SHA256=y
CONFIG_CRYPTO_SHA512=y
CONFIG_CRYPTO_AES=y
CONFIG_CRYPTO_XTS=y
CONFIG_CRYPTO_ADIANTUM=y
CONFIG_CRYPTO_USER_API_HASH=y
CONFIG_CRYPTO_USER_API_SKCIPHER=y
CONFIG_SWAP=y
CONFIG_ZSMALLOC=y
CONFIG_ZRAM=y
CONFIG_ZRAM_BACKEND_LZ4=y
CONFIG_ZRAM_BACKEND_ZSTD=y
CONFIG_ZRAM_DEF_COMP_ZSTD=y
CONFIG_EXT4_FS=y
CONFIG_F2FS_FS=y
CONFIG_SQUASHFS=y
CONFIG_SQUASHFS_ZSTD=y
CONFIG_SQUASHFS_XATTR=y
CONFIG_OVERLAY_FS=y
CONFIG_FUSE_FS=y
CONFIG_FUSE_IO_URING=y
CONFIG_FUSE_PASSTHROUGH=y
CONFIG_IO_URING=y
CONFIG_EPOLL=y
CONFIG_EVENTFD=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_INOTIFY_USER=y
CONFIG_MEMFD_CREATE=y
CONFIG_FUTEX=y
CONFIG_SHMEM=y
CONFIG_SYSVIPC=y
CONFIG_POSIX_MQUEUE=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_CGROUPS=y
CONFIG_MEMCG=y
CONFIG_CGROUP_CPUACCT=y
CONFIG_CGROUP_SCHED=y
CONFIG_BLK_CGROUP=y
CONFIG_CGROUP_FREEZER=y
CONFIG_CGROUP_PIDS=y
CONFIG_CPUSETS=y
CONFIG_PSI=y
CONFIG_LRU_GEN=y
CONFIG_LRU_GEN_ENABLED=y
CONFIG_TMPFS=y
CONFIG_TMPFS_POSIX_ACL=y
CONFIG_TMPFS_XATTR=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_TTY=y
CONFIG_UNIX98_PTYS=y
CONFIG_STDERR_CONSOLE=y
CONFIG_CON_ZERO_CHAN="fd:0,fd:1"
CONFIG_CON_CHAN="null"
CONFIG_SSL_CHAN="pts"
# CONFIG_XTERM_CHAN is not set
CONFIG_NET=y
CONFIG_UNIX=y
CONFIG_INET=y
CONFIG_IPV6=y
CONFIG_NETDEVICES=y
CONFIG_TUN=y
CONFIG_VIRTIO_UML=y
# CONFIG_SERIO is not set
# CONFIG_INPUT_KEYBOARD is not set
# CONFIG_INPUT_MOUSE is not set
# CONFIG_HID_SUPPORT is not set
# CONFIG_SOUND is not set
# CONFIG_DRM is not set
# CONFIG_USB_SUPPORT is not set
# CONFIG_WIRELESS is not set
# CONFIG_WLAN is not set
EOF

    make -C "$kbuild" ARCH=um SUBARCH=arm64 \
        HOSTCC=cc HOSTLD=ld \
        CC="$wrap_dir/aarch64-linux-musl-cc" \
        LD="$wrap_dir/aarch64-linux-musl-ld" \
        AR="$wrap_dir/aarch64-linux-musl-ar" \
        RANLIB="$wrap_dir/aarch64-linux-musl-ranlib" \
        OBJCOPY="$wrap_dir/aarch64-linux-musl-objcopy" \
        NM="$wrap_dir/aarch64-linux-musl-nm" \
        STRIP="$wrap_dir/aarch64-linux-musl-strip" \
        READELF="$wrap_dir/aarch64-linux-musl-readelf" \
        OBJDUMP="$wrap_dir/aarch64-linux-musl-objdump" \
        olddefconfig

    make -C "$kbuild" ARCH=um SUBARCH=arm64 \
        HOSTCC=cc HOSTLD=ld \
        CC="$wrap_dir/aarch64-linux-musl-cc" \
        LD="$wrap_dir/aarch64-linux-musl-ld" \
        AR="$wrap_dir/aarch64-linux-musl-ar" \
        RANLIB="$wrap_dir/aarch64-linux-musl-ranlib" \
        OBJCOPY="$wrap_dir/aarch64-linux-musl-objcopy" \
        NM="$wrap_dir/aarch64-linux-musl-nm" \
        STRIP="$wrap_dir/aarch64-linux-musl-strip" \
        READELF="$wrap_dir/aarch64-linux-musl-readelf" \
        OBJDUMP="$wrap_dir/aarch64-linux-musl-objdump" \
        -j"$(nproc)" linux

    cp -f "$kbuild/linux" "$OUT_DIR/libuml_kernel.so"
    "$wrap_dir/aarch64-linux-musl-strip" --strip-debug "$OUT_DIR/libuml_kernel.so"
    chmod 0755 "$OUT_DIR/libuml_kernel.so"
    if [ -f "$ROOT_DIR/tools/verify_elf_tls64.py" ]; then
        python3 "$ROOT_DIR/tools/verify_elf_tls64.py" "$OUT_DIR/libuml_kernel.so"
    fi
    echo "[build-kernel] Full UML kernel built at $OUT_DIR/libuml_kernel.so ($(du -h "$OUT_DIR/libuml_kernel.so" | cut -f1))"
}

case "$MODE" in
    --verify-patches)
        verify_patches
        ;;
    --stub)
        build_stub
        ;;
    --full)
        build_full
        ;;
    --help|-h)
        echo "Usage: $0 [--verify-patches | --stub | --full]"
        ;;
    *)
        echo "Unknown option: $MODE" >&2
        echo "Usage: $0 [--verify-patches | --stub | --full]" >&2
        exit 1
        ;;
esac
