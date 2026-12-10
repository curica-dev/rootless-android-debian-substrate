/*
 * guest/cli/app_kill.c — /usr/bin/app-kill Zero-Fault AF_UNIX Leaf Cgroup Killer
 *
 * Static musl C11 CLI communicating via AF_UNIX SOCK_DGRAM with /run/substrate-initd.sock:
 *  - app-kill focused
 *  - app-kill heaviest
 *  - app-kill list
 *  - app-kill <scope|name|pid>
 *  - app-kill --notify-apt-sync
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define APP_KILL_DEFAULT_SOCK    "/run/substrate-initd.sock"
#define APP_KILL_DEFAULT_CG_APPS "/sys/fs/cgroup/apps.slice"

static int ak_is_digits(const char *s) {
    if (!s || !s[0]) return 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return 0;
    }
    return 1;
}

static int ak_find_scope_by_pid(const char *cg_apps, const char *pid_str,
                                char *out_scope, size_t cap) {
    DIR *d = opendir(cg_apps);
    if (!d) return -ENOENT;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char ppath[PATH_MAX], buf[2048];
        snprintf(ppath, sizeof(ppath), "%s/%s/cgroup.procs", cg_apps, de->d_name);
        int fd = open(ppath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        char *save = NULL;
        for (char *tok = strtok_r(buf, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save)) {
            if (strcmp(tok, pid_str) == 0) {
                snprintf(out_scope, cap, "%s", de->d_name);
                closedir(d);
                return 0;
            }
        }
    }
    closedir(d);
    return -ENOENT;
}

static int ak_find_scope_by_name(const char *cg_apps, const char *name,
                                 char *out_scope, size_t cap) {
    DIR *d = opendir(cg_apps);
    if (!d) return -ENOENT;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, name) == 0 || strstr(de->d_name, name) != NULL) {
            snprintf(out_scope, cap, "%s", de->d_name);
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return -ENOENT;
}

static int ak_build_command(const char *arg, const char *cg_apps, char *out_cmd, size_t cap) {
    if (!arg || !arg[0]) return -EINVAL;
    if (strcmp(arg, "focused") == 0) {
        snprintf(out_cmd, cap, "KILL_FOCUSED");
        return 0;
    }
    if (strcmp(arg, "heaviest") == 0) {
        snprintf(out_cmd, cap, "KILL_HEAVIEST");
        return 0;
    }
    if (strcmp(arg, "list") == 0) {
        snprintf(out_cmd, cap, "LIST_SCOPES");
        return 0;
    }
    if (strcmp(arg, "--notify-apt-sync") == 0) {
        snprintf(out_cmd, cap, "APT_SYNC");
        return 0;
    }
    size_t len = strlen(arg);
    if (len > 6 && strcmp(arg + len - 6, ".scope") == 0) {
        snprintf(out_cmd, cap, "KILL_SCOPE %s", arg);
        return 0;
    }
    if (ak_is_digits(arg)) {
        char sc[128] = {0};
        if (ak_find_scope_by_pid(cg_apps, arg, sc, sizeof(sc)) == 0) {
            snprintf(out_cmd, cap, "KILL_SCOPE %s", sc);
            return 0;
        }
    }
    char sc[128] = {0};
    if (ak_find_scope_by_name(cg_apps, arg, sc, sizeof(sc)) == 0) {
        snprintf(out_cmd, cap, "KILL_SCOPE %s", sc);
        return 0;
    }
    snprintf(out_cmd, cap, "KILL_SCOPE %s", arg);
    return 0;
}

static int ak_send_dgram(const char *sock_path, const char *cmd, char *reply, size_t reply_cap) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char cli_path[108];
    snprintf(cli_path, sizeof(cli_path), "/tmp/.appkill-%d.sock", (int)getpid());
    unlink(cli_path);
    struct sockaddr_un cli = { .sun_family = AF_UNIX };
    snprintf(cli.sun_path, sizeof(cli.sun_path), "%s", cli_path);
    if (bind(fd, (struct sockaddr *)&cli, sizeof(cli)) != 0) {
        /* Fallback to abstract socket if /tmp is unavailable */
        memset(&cli, 0, sizeof(cli));
        cli.sun_family = AF_UNIX;
        int alen = snprintf(cli.sun_path + 1, sizeof(cli.sun_path) - 1, "appkill-%d", (int)getpid());
        (void)bind(fd, (struct sockaddr *)&cli,
                   (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)alen));
        cli_path[0] = '\0';
    }

    struct sockaddr_un srv = { .sun_family = AF_UNIX };
    snprintf(srv.sun_path, sizeof(srv.sun_path), "%s", sock_path);
    ssize_t s = sendto(fd, cmd, strlen(cmd), 0, (struct sockaddr *)&srv, sizeof(srv));
    if (s < 0) {
        int e = -errno;
        close(fd);
        if (cli_path[0]) unlink(cli_path);
        return e;
    }

    ssize_t r = recvfrom(fd, reply, reply_cap - 1, 0, NULL, NULL);
    int err = 0;
    if (r >= 0) {
        reply[r] = '\0';
    } else {
        err = -errno;
        reply[0] = '\0';
    }
    close(fd);
    if (cli_path[0]) unlink(cli_path);
    return err;
}

#ifndef SUBSTRATE_UNIT_TEST
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: app-kill focused|heaviest|list|<name|pid>|--notify-apt-sync\n");
        return 2;
    }

    const char *sock_path = getenv("SUBSTRATE_INITD_SOCK");
    if (!sock_path || !sock_path[0]) sock_path = APP_KILL_DEFAULT_SOCK;
    const char *cg_apps = getenv("SUBSTRATE_CG_APPS");
    if (!cg_apps || !cg_apps[0]) cg_apps = APP_KILL_DEFAULT_CG_APPS;

    char cmd[256];
    if (ak_build_command(argv[1], cg_apps, cmd, sizeof(cmd)) != 0) return 2;

    char reply[4096];
    int rc = ak_send_dgram(sock_path, cmd, reply, sizeof(reply));
    if (rc < 0) {
        /* If pid corresponds to a native job, try direct /android/native/jobs/<pid>/kill */
        if (ak_is_digits(argv[1])) {
            char nk[PATH_MAX];
            snprintf(nk, sizeof(nk), "/android/native/jobs/%s/kill", argv[1]);
            int nfd = open(nk, O_WRONLY | O_CLOEXEC);
            if (nfd >= 0) {
                (void)write(nfd, "1", 1);
                close(nfd);
                printf("KILLED native:%s\n", argv[1]);
                return 0;
            }
        }
        fprintf(stderr, "app-kill: %s\n", strerror(-rc));
        return 1;
    }

    printf("%s", reply);
    return (strncmp(reply, "ERR ", 4) == 0) ? 1 : 0;
}
#endif /* SUBSTRATE_UNIT_TEST */
