/*
 * guest/cli/native_run.c — /usr/bin/native-run Bare-Metal aarch64 Execution CLI
 *
 * Bridges Linux guest invocations onto bare-metal host execution via /android/native:
 *  - Supports --cores=big|little|<hex_mask>, --policy=..., --cwd=..., --detached
 *  - Parses /android/native/topology.json for heterogeneous big.LITTLE cluster masks
 *  - Honors /android/native/policy (auto, tagged, manual, off) & user.exec_mode xattr
 *  - Bridges true fd 0/1/2 streams + SIGWINCH + SIGTERM/SIGINT
 *  - Transparently falls back to 4 KB UML execution on W^X collision or policy=off
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <termios.h>
#include <unistd.h>

typedef struct {
    char cores_spec[64];
    char policy_override[32];
    char cwd[PATH_MAX];
    int  detached;
    int  arg_start;
} nr_opts_t;

static volatile sig_atomic_t g_nr_stop_sig = 0;
static volatile sig_atomic_t g_nr_winch = 0;

static void nr_on_term(int sig) { g_nr_stop_sig = sig; }
static void nr_on_winch(int sig) { (void)sig; g_nr_winch = 1; }

static int nr_read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -errno;
    buf[n] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    return (int)n;
}

static int nr_write_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, val, strlen(val));
    int e = (n < 0) ? -errno : 0;
    close(fd);
    return e;
}

static int nr_resolve_core_mask(const char *topology_json, const char *spec,
                                char *out_mask, size_t cap) {
    if (!spec || !spec[0]) {
        snprintf(out_mask, cap, "0xff");
        return 0;
    }
    if (strcmp(spec, "big") != 0 && strcmp(spec, "little") != 0) {
        char *end = NULL;
        unsigned long long v = strtoull(spec, &end, 16);
        if (*spec == '\0' || !end || *end != '\0' || v == 0ULL) return -EINVAL;
        snprintf(out_mask, cap, "0x%llx", v);
        return 0;
    }

    int want_big = (strcmp(spec, "big") == 0);
    long best_mhz = want_big ? -1L : LONG_MAX;
    char best_mask[64] = {0};

    if (topology_json && topology_json[0]) {
        const char *p = topology_json;
        while ((p = strstr(p, "\"mask\"")) != NULL) {
            const char *colon = strchr(p, ':');
            if (!colon) break;
            const char *q1 = strchr(colon, '"');
            if (!q1) break;
            const char *q2 = strchr(q1 + 1, '"');
            if (!q2) break;
            char cur_mask[64] = {0};
            size_t mlen = (size_t)(q2 - (q1 + 1));
            if (mlen >= sizeof(cur_mask)) mlen = sizeof(cur_mask) - 1;
            memcpy(cur_mask, q1 + 1, mlen);

            const char *mhz_key = strstr(q2, "\"max_mhz\"");
            const char *next_obj = strchr(q2, '}');
            if (mhz_key && (!next_obj || mhz_key < next_obj)) {
                const char *mc = strchr(mhz_key, ':');
                if (mc) {
                    long mhz = strtol(mc + 1, NULL, 10);
                    if ((want_big && mhz > best_mhz) || (!want_big && mhz < best_mhz)) {
                        best_mhz = mhz;
                        snprintf(best_mask, sizeof(best_mask), "%s", cur_mask);
                    }
                }
            }
            p = q2 + 1;
        }
    }

    if (best_mask[0]) {
        snprintf(out_mask, cap, "%s", best_mask);
    } else {
        snprintf(out_mask, cap, "%s", want_big ? "0xf0" : "0x0f");
    }
    return 0;
}

static int nr_parse_args(int argc, char **argv, nr_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    if (!getcwd(opts->cwd, sizeof(opts->cwd))) snprintf(opts->cwd, sizeof(opts->cwd), "/");
    opts->arg_start = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            if (i + 1 < argc) opts->arg_start = i + 1;
            break;
        } else if (strncmp(argv[i], "--cores=", 8) == 0) {
            snprintf(opts->cores_spec, sizeof(opts->cores_spec), "%s", argv[i] + 8);
        } else if (strcmp(argv[i], "--cores") == 0 && i + 1 < argc) {
            snprintf(opts->cores_spec, sizeof(opts->cores_spec), "%s", argv[++i]);
        } else if (strncmp(argv[i], "--policy=", 9) == 0) {
            snprintf(opts->policy_override, sizeof(opts->policy_override), "%s", argv[i] + 9);
        } else if (strncmp(argv[i], "--cwd=", 6) == 0) {
            snprintf(opts->cwd, sizeof(opts->cwd), "%s", argv[i] + 6);
        } else if (strcmp(argv[i], "--detached") == 0) {
            opts->detached = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "native-run: unknown option: %s\n", argv[i]);
            return -EINVAL;
        } else {
            opts->arg_start = i;
            break;
        }
    }
    if (opts->arg_start < 0 || opts->arg_start >= argc) return -EINVAL;
    return 0;
}

static int nr_resolve_exe(const char *cmd, char *out, size_t cap) {
    if (strchr(cmd, '/') != NULL) {
        if (realpath(cmd, out) != NULL) return 0;
        snprintf(out, cap, "%s", cmd);
        return (access(out, X_OK) == 0) ? 0 : -errno;
    }
    const char *path_env = getenv("PATH");
    if (!path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
    char *dup = strdup(path_env);
    if (!dup) return -ENOMEM;
    char *save = NULL;
    for (char *dir = strtok_r(dup, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        char cand[PATH_MAX];
        snprintf(cand, sizeof(cand), "%s/%s", dir, cmd);
        if (access(cand, X_OK) == 0) {
            if (realpath(cand, out) == NULL) snprintf(out, cap, "%s", cand);
            free(dup);
            return 0;
        }
    }
    free(dup);
    return -ENOENT;
}

static size_t nr_json_esc(const char *s, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; s[i] && o + 4 < cap; i++) {
        if (s[i] == '"' || s[i] == '\\') { out[o++] = '\\'; out[o++] = s[i]; }
        else if (s[i] == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else out[o++] = s[i];
    }
    out[o] = '\0';
    return o;
}

static int nr_exec_uml_fallback(const char *exe, char **argv_exec, const char *cwd, const char *mask_hex) {
    if (mask_hex && mask_hex[0]) {
        unsigned long long mask = strtoull(mask_hex, NULL, 16);
        if (mask != 0ULL) {
            cpu_set_t set;
            CPU_ZERO(&set);
            for (int c = 0; c < 64; c++) {
                if (mask & (1ULL << c)) CPU_SET(c, &set);
            }
            (void)sched_setaffinity(0, sizeof(set), &set);
        }
    }
    if (cwd && cwd[0]) (void)chdir(cwd);
    execv(exe, argv_exec);
    perror("native-run: execv fallback");
    return 127;
}

#ifndef SUBSTRATE_UNIT_TEST

extern char **environ;

int main(int argc, char **argv) {
    nr_opts_t opts;
    if (nr_parse_args(argc, argv, &opts) != 0) {
        fprintf(stderr, "Usage: native-run [--cores=big|little|<mask>] [--policy=...] [--cwd=dir] [--detached] <elf> [args...]\n");
        return 2;
    }

    const char *android_root = getenv("SUBSTRATE_ANDROID_ROOT");
    if (!android_root || !android_root[0]) android_root = "/android";

    char exe[PATH_MAX];
    if (nr_resolve_exe(argv[opts.arg_start], exe, sizeof(exe)) != 0) {
        fprintf(stderr, "native-run: executable not found: %s\n", argv[opts.arg_start]);
        return 127;
    }

    char topo_path[PATH_MAX], topo_json[2048] = {0}, core_mask[64];
    snprintf(topo_path, sizeof(topo_path), "%s/native/topology.json", android_root);
    (void)nr_read_str(topo_path, topo_json, sizeof(topo_json));
    if (nr_resolve_core_mask(topo_json, opts.cores_spec, core_mask, sizeof(core_mask)) != 0) {
        fprintf(stderr, "native-run: invalid --cores mask: %s\n", opts.cores_spec);
        return 2;
    }

    char policy[32] = "auto";
    if (opts.policy_override[0]) {
        snprintf(policy, sizeof(policy), "%s", opts.policy_override);
    } else {
        char pol_path[PATH_MAX];
        snprintf(pol_path, sizeof(pol_path), "%s/native/policy", android_root);
        (void)nr_read_str(pol_path, policy, sizeof(policy));
    }

    if (strcmp(policy, "off") == 0) {
        return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
    }
    if (strcmp(policy, "tagged") == 0) {
        char xval[64] = {0};
        ssize_t xn = getxattr(exe, "user.exec_mode", xval, sizeof(xval) - 1);
        if (xn <= 0 || strncmp(xval, "baremetal", 9) != 0) {
            return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
        }
    }

    /* Build JSON job specification for /android/native/start */
    char start_path[PATH_MAX];
    snprintf(start_path, sizeof(start_path), "%s/native/start", android_root);
    int sfd = open(start_path, O_RDWR | O_CLOEXEC);
    if (sfd < 0) {
        return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
    }

    size_t jcap = 32768;
    char *spec = malloc(jcap);
    if (!spec) { close(sfd); return 1; }
    char esc_exe[PATH_MAX * 2], esc_cwd[PATH_MAX * 2];
    nr_json_esc(exe, esc_exe, sizeof(esc_exe));
    nr_json_esc(opts.cwd, esc_cwd, sizeof(esc_cwd));
    size_t pos = (size_t)snprintf(spec, jcap,
                                  "{\"exe\":\"%s\",\"cwd\":\"%s\",\"cores\":\"%s\",\"argv\":[",
                                  esc_exe, esc_cwd, core_mask);
    for (int i = opts.arg_start; i < argc && pos + 512 < jcap; i++) {
        char ea[2048];
        nr_json_esc(argv[i], ea, sizeof(ea));
        pos += (size_t)snprintf(spec + pos, jcap - pos, "%s\"%s\"",
                                (i == opts.arg_start) ? "" : ",", ea);
    }
    pos += (size_t)snprintf(spec + pos, jcap - pos, "],\"env\":[");
    for (int i = 0; environ && environ[i] && pos + 1024 < jcap; i++) {
        char ee[2048];
        nr_json_esc(environ[i], ee, sizeof(ee));
        pos += (size_t)snprintf(spec + pos, jcap - pos, "%s\"%s\"", (i == 0) ? "" : ",", ee);
    }
    struct winsize ws = {0};
    if (isatty(STDIN_FILENO)) (void)ioctl(STDIN_FILENO, TIOCGWINSZ, &ws);
    pos += (size_t)snprintf(spec + pos, jcap - pos,
                            "],\"tty\":%s,\"rows\":%u,\"cols\":%u}\n",
                            isatty(STDIN_FILENO) ? "true" : "false",
                            (unsigned)ws.ws_row, (unsigned)ws.ws_col);

    ssize_t wr = write(sfd, spec, pos);
    free(spec);
    if (wr < 0) {
        close(sfd);
        return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
    }

    char pid_buf[64] = {0};
    ssize_t pn = read(sfd, pid_buf, sizeof(pid_buf) - 1);
    close(sfd);
    if (pn <= 0) {
        return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
    }
    pid_buf[strcspn(pid_buf, "\r\n \t")] = '\0';
    if (strcmp(pid_buf, "fallback_4k_uml") == 0 || atoi(pid_buf) <= 0) {
        return nr_exec_uml_fallback(exe, &argv[opts.arg_start], opts.cwd, core_mask);
    }

    if (opts.detached) {
        printf("%s\n", pid_buf);
        return 0;
    }

    struct sigaction sa_t = { .sa_handler = nr_on_term };
    sigaction(SIGTERM, &sa_t, NULL);
    sigaction(SIGINT, &sa_t, NULL);
    struct sigaction sa_w = { .sa_handler = nr_on_winch };
    sigaction(SIGWINCH, &sa_w, NULL);

    char p_in[PATH_MAX], p_out[PATH_MAX], p_err[PATH_MAX], p_state[PATH_MAX], p_stop[PATH_MAX];
    snprintf(p_in, sizeof(p_in), "%s/native/jobs/%s/io/stdin", android_root, pid_buf);
    snprintf(p_out, sizeof(p_out), "%s/native/jobs/%s/io/stdout", android_root, pid_buf);
    snprintf(p_err, sizeof(p_err), "%s/native/jobs/%s/io/stderr", android_root, pid_buf);
    snprintf(p_state, sizeof(p_state), "%s/native/jobs/%s/state", android_root, pid_buf);
    snprintf(p_stop, sizeof(p_stop), "%s/native/jobs/%s/stop", android_root, pid_buf);

    int fd_in  = open(p_in, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    int fd_out = open(p_out, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int fd_err = open(p_err, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int stdin_open = (fd_in >= 0);

    for (;;) {
        if (g_nr_stop_sig != 0) {
            (void)nr_write_str(p_stop, "1");
            g_nr_stop_sig = 0;
        }
        if (g_nr_winch) {
            g_nr_winch = 0;
            if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
                char wpath[PATH_MAX], wbuf[64];
                snprintf(wpath, sizeof(wpath), "%s/native/jobs/%s/winch", android_root, pid_buf);
                snprintf(wbuf, sizeof(wbuf), "%u %u", (unsigned)ws.ws_col, (unsigned)ws.ws_row);
                (void)nr_write_str(wpath, wbuf);
            }
        }

        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (stdin_open) {
            idx_in = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN };
        }
        if (fd_out >= 0) {
            idx_out = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = fd_out, .events = POLLIN };
        }
        if (fd_err >= 0) {
            idx_err = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = fd_err, .events = POLLIN };
        }
        if (nfds == 0) break;

        int pr = poll(pfds, nfds, 100);
        if (pr < 0 && errno == EINTR) continue;

        uint8_t buf[8192];
        if (idx_in >= 0 && (pfds[idx_in].revents & (POLLIN | POLLHUP))) {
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
                stdin_open = 0;
            }
        }
        if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(fd_out, buf, sizeof(buf));
            if (r > 0) (void)write(STDOUT_FILENO, buf, (size_t)r);
            else if (r == 0) { close(fd_out); fd_out = -1; }
        }
        if (idx_err >= 0 && (pfds[idx_err].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(fd_err, buf, sizeof(buf));
            if (r > 0) (void)write(STDERR_FILENO, buf, (size_t)r);
            else if (r == 0) { close(fd_err); fd_err = -1; }
        }

        char st_buf[16] = {0};
        if (nr_read_str(p_state, st_buf, sizeof(st_buf)) > 0 && st_buf[0] == 'Z') {
            if (fd_out < 0 && fd_err < 0) break;
        }
    }

    int exit_rc = 0;
    {
        char p_stats[PATH_MAX], sbuf[512] = {0};
        snprintf(p_stats, sizeof(p_stats), "%s/native/jobs/%s/stats.json", android_root, pid_buf);
        if (nr_read_str(p_stats, sbuf, sizeof(sbuf)) > 0) {
            const char *ec = strstr(sbuf, "\"exit_code\"");
            if (ec) {
                ec = strchr(ec + 11, ':');
                if (ec) exit_rc = (int)strtol(ec + 1, NULL, 10);
            }
        }
    }

    if (fd_in >= 0) close(fd_in);
    if (fd_out >= 0) close(fd_out);
    if (fd_err >= 0) close(fd_err);
    return exit_rc;
}
#endif /* SUBSTRATE_UNIT_TEST */
