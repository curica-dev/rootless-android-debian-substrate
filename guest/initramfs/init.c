/* guest/initramfs/init.c — Static C11 PID 1: dm-verity, zram0 swap, xino tmpfs & ramfs reclaim */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6U
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994U
#endif

static void sysfs_put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t len = strlen(v);
        ssize_t n = write(fd, v, len);
        (void)n;
        close(fd);
    }
}

static int run_sync(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    if (pid < 0) return -1;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static unsigned long read_memtotal_mb(void) {
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return 768UL;
    char line[128];
    unsigned long kb = 786432UL;
    while (fgets(line, sizeof(line), f) != NULL) {
        unsigned long val = 0;
        if (sscanf(line, "MemTotal: %lu kB", &val) == 1) {
            kb = val;
            break;
        }
    }
    fclose(f);
    return (kb / 1024UL > 256UL) ? (kb / 1024UL) : 768UL;
}

static void parse_cmdline_param(const char *cmd, const char *key, char *out, size_t cap) {
    size_t klen = strlen(key);
    const char *p = cmd;
    while ((p = strstr(p, key)) != NULL) {
        if (p == cmd || p[-1] == ' ' || p[-1] == '\t' || p[-1] == '\n') {
            p += klen;
            size_t i = 0;
            while (p[i] && p[i] != ' ' && p[i] != '\n' && p[i] != '\t' && i + 1 < cap) {
                out[i] = p[i];
                i++;
            }
            out[i] = '\0';
            return;
        }
        p += klen;
    }
}

static void reclaim_initramfs_dir(int dir_fd, dev_t root_dev) {
    DIR *d = fdopendir(dir_fd);
    if (!d) {
        close(dir_fd);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (st.st_dev != root_dev)
            continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dir_fd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (sub >= 0)
                reclaim_initramfs_dir(sub, root_dev);
            unlinkat(dir_fd, de->d_name, AT_REMOVEDIR);
        } else {
            unlinkat(dir_fd, de->d_name, 0);
        }
    }
    closedir(d);
}

int main(void) {
    mkdir("/proc", 0555);
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/sys", 0555);
    mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mkdir("/dev", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=2\n");

    char cmdline[1024] = {0};
    char verity_root[128] = {0};
    char verity_off[32] = {0};
    int cfd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) {
        ssize_t n = read(cfd, cmdline, sizeof(cmdline) - 1);
        (void)n;
        close(cfd);
    }
    parse_cmdline_param(cmdline, "substrate.verity_root=", verity_root, sizeof(verity_root));
    parse_cmdline_param(cmdline, "substrate.verity_hash_off=", verity_off, sizeof(verity_off));

    /* 1. Enforce kernel dm-verity on base-debian.sqsh */
    char off_arg[48];
    snprintf(off_arg, sizeof(off_arg), "--hash-offset=%s", verity_off);
    if (verity_root[0] == '\0' || verity_off[0] == '\0' ||
        run_sync((char *[]){ "/sbin/veritysetup", "open", "/dev/ubda",
                             "debian_ro", "/dev/ubda", verity_root, off_arg, NULL }) != 0) {
        sysfs_put("/dev/console", "FATAL: dm-verity verification failed!\n");
        for (;;)
            pause();
    }

    mkdir("/ro", 0555);
    if (mount("/dev/mapper/debian_ro", "/ro", "squashfs", MS_RDONLY | MS_NOATIME, NULL) != 0) {
        sysfs_put("/dev/console", "FATAL: squashfs mount on /ro failed!\n");
        for (;;)
            pause();
    }

    /* 2. Configure /dev/zram0 as mem_limit-bounded compressed SWAP */
    unsigned long mem_mb       = read_memtotal_mb();
    unsigned long zram_disk_mb = (mem_mb * 75UL) / 100UL;
    unsigned long zram_cap_mb  = (mem_mb * 30UL) / 100UL;
    unsigned long ovl_mb       = (mem_mb / 4UL < 192UL) ? 192UL :
                                 ((mem_mb / 4UL > 2048UL) ? 2048UL : (mem_mb / 4UL));
    unsigned long tmp_mb       = (mem_mb / 6UL < 96UL) ? 96UL :
                                 ((mem_mb / 6UL > 512UL) ? 512UL : (mem_mb / 6UL));
    unsigned long run_mb       = (mem_mb <= 1024UL) ? 32UL : 64UL;

    char buf[64];
    sysfs_put("/sys/block/zram0/comp_algorithm", (mem_mb <= 1600UL) ? "lz4" : "zstd");
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_disk_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/disksize", buf);
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)zram_cap_mb * 1048576ULL);
    sysfs_put("/sys/block/zram0/mem_limit", buf);

    run_sync((char *[]){ "/bin/mkswap", "-q", "/dev/zram0", NULL });
    run_sync((char *[]){ "/bin/swapon", "-p", "100", "/dev/zram0", NULL });
    sysfs_put("/proc/sys/vm/page-cluster", "0");
    sysfs_put("/proc/sys/vm/swappiness", "180");

    /* 3. Mount swappable tmpfs backing pre-auth & post-auth OverlayFS upperdirs */
    char opts[128];
    snprintf(opts, sizeof(opts), "mode=0755,size=%luM,nr_inodes=250k", ovl_mb);
    mkdir("/rw", 0755);
    mount("tmpfs", "/rw", "tmpfs", MS_NOATIME, opts);
    mkdir("/rw/greeter_upper", 0755);
    mkdir("/rw/greeter_work", 0755);
    mkdir("/rw/session_upper", 0755);
    mkdir("/rw/session_work", 0755);

    mkdir("/newroot", 0755);
    if (mount("overlay", "/newroot", "overlay", MS_NOATIME,
              "lowerdir=/ro,upperdir=/rw/greeter_upper,workdir=/rw/greeter_work,xino=on") != 0) {
        sysfs_put("/dev/console", "FATAL: pre-auth overlay mount failed!\n");
        for (;;)
            pause();
    }

    mkdir("/newroot/.substrate", 0700);
    mkdir("/newroot/.substrate/ro", 0555);
    mkdir("/newroot/.substrate/rw", 0700);
    mount("/ro", "/newroot/.substrate/ro", NULL, MS_MOVE, NULL);
    mount("/rw", "/newroot/.substrate/rw", NULL, MS_MOVE, NULL);

    /* 4. Move virtual kernel trees & cgroup v2 hierarchy into /newroot */
    mkdir("/newroot/proc", 0555);
    mount("/proc", "/newroot/proc", NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys", 0555);
    mount("/sys", "/newroot/sys", NULL, MS_MOVE, NULL);
    mkdir("/newroot/dev", 0755);
    mount("/dev", "/newroot/dev", NULL, MS_MOVE, NULL);
    mkdir("/newroot/sys/fs", 0755);
    mkdir("/newroot/sys/fs/cgroup", 0555);
    mount("cgroup2", "/newroot/sys/fs/cgroup", "cgroup2",
          MS_NOSUID | MS_NODEV | MS_NOEXEC, "nsdelegate,memory_recursiveprot");
    mkdir("/newroot/dev/pts", 0755);
    mount("devpts", "/newroot/dev/pts", "devpts", 0, "gid=5,mode=620,ptmxmode=666");

    snprintf(opts, sizeof(opts), "mode=0755,size=%luM", run_mb);
    mkdir("/newroot/run", 0755);
    mount("tmpfs", "/newroot/run", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    snprintf(opts, sizeof(opts), "mode=1777,size=%luM", tmp_mb);
    mkdir("/newroot/tmp", 01777);
    mount("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV, opts);
    mkdir("/newroot/var", 0755);
    mkdir("/newroot/var/log", 0755);
    mount("tmpfs", "/newroot/var/log", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16M");
    mkdir("/newroot/android", 0755);
    mkdir("/newroot/persist", 0700);

    /* 5. Reclaim 100% of uncompressed initramfs rootfs pages prior to MS_MOVE */
    struct stat st_root;
    struct statfs sfs_root;
    if (stat("/", &st_root) == 0 && statfs("/", &sfs_root) == 0 &&
        ((unsigned)sfs_root.f_type == RAMFS_MAGIC || (unsigned)sfs_root.f_type == TMPFS_MAGIC)) {
        int rfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (rfd >= 0)
            reclaim_initramfs_dir(rfd, st_root.st_dev);
    }

    if (chdir("/newroot") != 0 ||
        mount(".", "/", NULL, MS_MOVE, NULL) != 0 ||
        chroot(".") != 0 ||
        chdir("/") != 0) {
        sysfs_put("/dev/console", "FATAL: root pivot failed!\n");
        for (;;)
            pause();
    }

    sysfs_put("/proc/sys/vm/dirty_writeback_centisecs", "6000");
    sysfs_put("/proc/sys/vm/laptop_mode", "5");
    sysfs_put("/dev/console", "SUBSTRATE_STAGE=3\n");

    char *const next[] = { "/sbin/substrate-initd", NULL };
    execv(next[0], next);
    sysfs_put("/dev/console", "FATAL: execv(/sbin/substrate-initd) failed!\n");
    return 1;
}
