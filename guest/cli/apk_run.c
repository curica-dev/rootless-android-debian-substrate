/*
 * guest/cli/apk_run.c — /usr/bin/apk-run Windowed Android App & Bridged STDIO CLI
 *
 * Implements references/08 & 09:
 *  - Usage: apk-run [--stdin=pipe|input|raw] [--mime=<type>] [--geometry=WxH@DPI]
 *                   [--no-window] <package_name>
 *  - Starts VirtualDisplay (or LockTask fallback) via /android/apk/packages/<pkg>/start
 *  - Spawns android-window-host when windowed
 *  - Bridges 3-mode stdin -> io/stdin and polls FUSE_POLL io/stdout & io/stderr
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    char stdin_mode[16];
    char mime_type[128];
    char geometry[64];
    char package[192];
    int  no_window;
} apk_run_opts_t;

static volatile sig_atomic_t g_apk_stop = 0;
static void apk_on_sig(int sig) { (void)sig; g_apk_stop = 1; }

static int valid_pkg_name(const char *pkg) {
    if (!pkg || !pkg[0] || strlen(pkg) >= 190) return 0;
    if (strchr(pkg, '/') != NULL || strstr(pkg, "..") != NULL) return 0;
    int has_dot = 0;
    for (const char *p = pkg; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '.') has_dot = 1;
        else if (!isalnum(c) && c != '_') return 0;
    }
    return has_dot;
}

static int apk_parse_args(int argc, char **argv, apk_run_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    snprintf(opts->stdin_mode, sizeof(opts->stdin_mode), "none");
    snprintf(opts->geometry, sizeof(opts->geometry), "1080x1920@420");

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--stdin=", 8) == 0) {
            const char *m = argv[i] + 8;
            if (strcmp(m, "pipe") != 0 && strcmp(m, "input") != 0 && strcmp(m, "raw") != 0)
                return -EINVAL;
            snprintf(opts->stdin_mode, sizeof(opts->stdin_mode), "%s", m);
        } else if (strncmp(argv[i], "--mime=", 7) == 0) {
            snprintf(opts->mime_type, sizeof(opts->mime_type), "%s", argv[i] + 7);
        } else if (strncmp(argv[i], "--geometry=", 11) == 0) {
            snprintf(opts->geometry, sizeof(opts->geometry), "%s", argv[i] + 11);
        } else if (strcmp(argv[i], "--no-window") == 0) {
            opts->no_window = 1;
        } else if (argv[i][0] == '-') {
            return -EINVAL;
        } else {
            if (!valid_pkg_name(argv[i])) return -EINVAL;
            snprintf(opts->package, sizeof(opts->package), "%s", argv[i]);
            break;
        }
    }
    return (opts->package[0] != '\0') ? 0 : -EINVAL;
}

static int apk_read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -errno;
    buf[n] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    return (int)n;
}

static int apk_write_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int e = (n < 0) ? -errno : 0;
    close(fd);
    return e;
}

#ifndef SUBSTRATE_UNIT_TEST
int main(int argc, char **argv) {
    apk_run_opts_t opts;
    if (apk_parse_args(argc, argv, &opts) != 0) {
        fprintf(stderr, "Usage: apk-run [--stdin=pipe|input|raw] [--mime=<type>] [--geometry=WxH@DPI] [--no-window] <package>\n");
        return 2;
    }

    const char *android_root = getenv("SUBSTRATE_ANDROID_ROOT");
    if (!android_root || !android_root[0]) android_root = "/android";

    char pkg_dir[PATH_MAX], p_start[PATH_MAX], p_state[PATH_MAX], p_stop[PATH_MAX];
    char p_in[PATH_MAX], p_out[PATH_MAX], p_err[PATH_MAX];
    snprintf(pkg_dir, sizeof(pkg_dir), "%s/apk/packages/%s", android_root, opts.package);
    snprintf(p_start, sizeof(p_start), "%s/start", pkg_dir);
    snprintf(p_state, sizeof(p_state), "%s/state", pkg_dir);
    snprintf(p_stop, sizeof(p_stop), "%s/stop", pkg_dir);
    snprintf(p_in, sizeof(p_in), "%s/io/stdin", pkg_dir);
    snprintf(p_out, sizeof(p_out), "%s/io/stdout", pkg_dir);
    snprintf(p_err, sizeof(p_err), "%s/io/stderr", pkg_dir);

    int sfd = open(p_start, O_RDWR | O_CLOEXEC);
    if (sfd < 0) {
        perror("apk-run: open start");
        return 1;
    }

    char start_cmd[256];
    if (opts.mime_type[0])
        snprintf(start_cmd, sizeof(start_cmd), "%s %s %s",
                 opts.geometry, opts.stdin_mode, opts.mime_type);
    else if (strcmp(opts.stdin_mode, "none") != 0)
        snprintf(start_cmd, sizeof(start_cmd), "%s %s", opts.geometry, opts.stdin_mode);
    else
        snprintf(start_cmd, sizeof(start_cmd), "%s", opts.geometry);

    if (write(sfd, start_cmd, strlen(start_cmd)) < 0) {
        perror("apk-run: start write");
        close(sfd);
        return 1;
    }

    char start_resp[1024] = {0};
    ssize_t sn = read(sfd, start_resp, sizeof(start_resp) - 1);
    close(sfd);
    if (sn > 0) start_resp[sn] = '\0';

    /* Parse optional JSON fields from /start response */
    char shm_path[512] = {0};
    const char *sp = strstr(start_resp, "\"shm_path\"");
    if (sp) {
        sp = strchr(sp + 10, ':');
        if (sp) {
            sp = strchr(sp, '"');
            if (sp) {
                sp++;
                size_t k = 0;
                while (*sp && *sp != '"' && k + 1 < sizeof(shm_path)) {
                    if (*sp == '\\' && sp[1]) sp++;
                    shm_path[k++] = *sp++;
                }
                shm_path[k] = '\0';
            }
        }
    }

    int req_w = 1080, req_h = 1920, req_dpi = 420;
    (void)sscanf(opts.geometry, "%dx%d@%d", &req_w, &req_h, &req_dpi);

    /* If windowed, spawn android-window-host to present VirtualDisplay inside Phoc */
    pid_t win_pid = -1;
    char st_buf[64] = {0};
    (void)apk_read_str(p_state, st_buf, sizeof(st_buf));
    if (!opts.no_window && strcmp(st_buf, "running_locktask") != 0 &&
        strstr(start_resp, "VDM_FALLBACK") == NULL &&
        access("/usr/bin/android-window-host", X_OK) == 0) {
        win_pid = fork();
        if (win_pid == 0) {
            char pkg_arg[256], w_arg[32], h_arg[32], d_arg[32], sm_arg[32], sp_arg[576];
            snprintf(pkg_arg, sizeof(pkg_arg), "--pkg=%s", opts.package);
            snprintf(w_arg, sizeof(w_arg), "--width=%d", req_w);
            snprintf(h_arg, sizeof(h_arg), "--height=%d", req_h);
            snprintf(d_arg, sizeof(d_arg), "--dpi=%d", req_dpi);
            snprintf(sm_arg, sizeof(sm_arg), "--stdin-mode=%s", opts.stdin_mode);
            snprintf(sp_arg, sizeof(sp_arg), "--shm-path=%s", shm_path);
            char *wargv[8];
            int wi = 0;
            wargv[wi++] = "/usr/bin/android-window-host";
            wargv[wi++] = pkg_arg;
            wargv[wi++] = w_arg;
            wargv[wi++] = h_arg;
            wargv[wi++] = d_arg;
            wargv[wi++] = sm_arg;
            if (shm_path[0]) wargv[wi++] = sp_arg;
            wargv[wi] = NULL;
            execv(wargv[0], wargv);
            _exit(127);
        }
    }

    struct sigaction sa = { .sa_handler = apk_on_sig };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int fd_in = (strcmp(opts.stdin_mode, "none") != 0)
                ? open(p_in, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
                : -1;
    int fd_out = open(p_out, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int fd_err = open(p_err, O_RDONLY | O_NONBLOCK | O_CLOEXEC);

    while (!g_apk_stop && (fd_out >= 0 || fd_err >= 0 || fd_in >= 0)) {
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int ii = -1, io = -1, ie = -1;
        if (fd_in >= 0)  { ii = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN }; }
        if (fd_out >= 0) { io = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = fd_out, .events = POLLIN }; }
        if (fd_err >= 0) { ie = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = fd_err, .events = POLLIN }; }
        if (nfds == 0) break;
        int pr = poll(pfds, nfds, 200);
        if (pr < 0 && errno == EINTR) continue;

        uint8_t buf[8192];
        if (ii >= 0 && (pfds[ii].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(STDIN_FILENO, buf, sizeof(buf));
            if (r > 0) {
                size_t off = 0;
                while (off < (size_t)r) {
                    ssize_t w = write(fd_in, buf + off, (size_t)r - off);
                    if (w < 0) { if (errno == EINTR) continue; break; }
                    off += (size_t)w;
                }
            } else if (r == 0) {
                close(fd_in);
                fd_in = -1;
            }
        }
        if (io >= 0 && (pfds[io].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(fd_out, buf, sizeof(buf));
            if (r > 0) (void)write(STDOUT_FILENO, buf, (size_t)r);
            else if (r == 0) { close(fd_out); fd_out = -1; }
        }
        if (ie >= 0 && (pfds[ie].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(fd_err, buf, sizeof(buf));
            if (r > 0) (void)write(STDERR_FILENO, buf, (size_t)r);
            else if (r == 0) { close(fd_err); fd_err = -1; }
        }

        if (apk_read_str(p_state, st_buf, sizeof(st_buf)) > 0 &&
            (strcmp(st_buf, "stopped") == 0 || strcmp(st_buf, "hidden") == 0)) {
            break;
        }
        if (win_pid > 0 && waitpid(win_pid, NULL, WNOHANG) == win_pid) {
            win_pid = -1;
            break;
        }
    }

    if (g_apk_stop) (void)apk_write_str(p_stop, "1");
    if (fd_in >= 0) close(fd_in);
    if (fd_out >= 0) close(fd_out);
    if (fd_err >= 0) close(fd_err);
    if (win_pid > 0) {
        kill(win_pid, SIGTERM);
        waitpid(win_pid, NULL, 0);
    }
    return 0;
}
#endif /* SUBSTRATE_UNIT_TEST */
