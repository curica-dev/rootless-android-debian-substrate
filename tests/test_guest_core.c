/*
 * tests/test_guest_core.c — Host Unit Test Suite for guest-core Slice
 *
 * Tests the real implementations of:
 *  1. android_bridge_fs.c (11-domain VFS registry, write validation, 64KB FUSE_POLL
 *     ringbuffer, FUSE wire protocol FUSE_INIT/LOOKUP/OPEN/READ/POLL, 250ms RPC deadline)
 *  2. libspa_substrate_aaudio.c (PipeWire 0.2 SPA sink factory, 64KB SPSC ringbuffer,
 *     eventfd wakeup, F32->S16 conversion, 256 <-> 1024 quantum stepping)
 *  3. substrate_initd.c (cgroups v2 + 65% leaf scopes + MGLRU, 3-stage PSI logic,
 *     all datagram commands, 5s FUSE heartbeat abort/respawn, BLAKE3-256 vectors,
 *     dpkg flock(LOCK_SH|LOCK_NB) deferral, and A/B sysdelta slot swap)
 *  4. CLI helpers (native_run.c, apk_run.c, app_kill.c + live AF_UNIX DGRAM roundtrip)
 *  5. libguest_vfs.c (sysroot/persist/upper path rewriting, rseq/faccessat2/openat2/
 *     futex_waitv/close_range/io_uring_setup translation, ColorOS/OxygenOS setresuid guard)
 */
#define _GNU_SOURCE
#define SUBSTRATE_UNIT_TEST 1

#include "../guest/sbin/substrate_initd.c"
#include "../guest/fuse/android_bridge_fs.c"
#include "../guest/audio/libspa_substrate_aaudio.c"
#include "../guest/cli/native_run.c"
#include "../guest/cli/apk_run.c"
#include "../guest/cli/app_kill.c"
#include "../guest/runner/libguest_vfs.c"

#include <assert.h>

static int g_tests_run = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a), _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s == %lld, expected %lld\n", \
                __FILE__, __LINE__, #a, _va, _vb); \
        exit(1); \
    } \
} while (0)

#define ASSERT_EQ_STR(a, b) do { \
    const char *_sa = (a), *_sb = (b); \
    if (!_sa || !_sb || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: %s == \"%s\", expected \"%s\"\n", \
                __FILE__, __LINE__, #a, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        exit(1); \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    printf("  [RUN ] %s\n", #fn); \
    fn(); \
    g_tests_run++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static void rm_rf_tmp(const char *path) {
    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    (void)system(cmd);
}

/* =========================================================================
 * 1. Test 11-Domain VFS Registry & Write Validation
 * ========================================================================= */

static void test_vfs_11_domains_and_validation(void) {
    char tmp_hostfs[] = "/tmp/test_gc_hostfs_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmp_hostfs) != NULL);
    char shared_dir[PATH_MAX], shared_file[PATH_MAX];
    snprintf(shared_dir, sizeof(shared_dir), "%s/shared", tmp_hostfs);
    mkdir(shared_dir, 0755);
    snprintf(shared_file, sizeof(shared_file), "%s/report.pdf", shared_dir);
    initd_write_str(shared_file, "PDFDATA");

    static const struct {
        const char *path;
        abfs_node_kind_t kind;
        uint32_t mode;
    } must_exist[] = {
        /* 1. system */
        { "/system/info.json", ABFS_KIND_FILE_RO, 0444 },
        { "/system/events", ABFS_KIND_STREAM_POLL, 0444 },
        { "/system/power_ctl", ABFS_KIND_FILE_WO, 0200 },
        { "/system/uid2000/state", ABFS_KIND_FILE_RO, 0444 },
        { "/system/uid2000/pair_code", ABFS_KIND_FILE_WO, 0200 },
        { "/system/oem/journal.json", ABFS_KIND_FILE_RO, 0400 },
        { "/system/oem/restore", ABFS_KIND_FILE_WO, 0200 },
        /* 2. settings */
        { "/settings/locale.json", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/hostname", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/datetime/timezone", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/network/proxy.json", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/security/ca_certs/corp.crt", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/cellular/apns.json", ABFS_KIND_FILE_RW, 0600 },
        { "/settings/display/cutout_mode", ABFS_KIND_FILE_RW, 0644 },
        { "/settings/storage/sync_policy.json", ABFS_KIND_FILE_RW, 0644 },
        /* 3. native */
        { "/native/exec", ABFS_KIND_RDWR_RPC, 0755 },
        { "/native/start", ABFS_KIND_RDWR_RPC, 0644 },
        { "/native/policy", ABFS_KIND_FILE_RW, 0644 },
        { "/native/topology.json", ABFS_KIND_FILE_RO, 0444 },
        { "/native/cache/stats.json", ABFS_KIND_FILE_RO, 0444 },
        { "/native/jobs/42/state", ABFS_KIND_FILE_RO, 0444 },
        { "/native/jobs/42/cores", ABFS_KIND_FILE_RW, 0644 },
        { "/native/jobs/42/io/stdout", ABFS_KIND_STREAM_POLL, 0444 },
        /* 4. apk */
        { "/apk/list.json", ABFS_KIND_FILE_RO, 0444 },
        { "/apk/events", ABFS_KIND_STREAM_POLL, 0444 },
        { "/apk/install", ABFS_KIND_FILE_WO, 0200 },
        { "/apk/governor/processes.json", ABFS_KIND_FILE_RO, 0444 },
        { "/apk/packages/org.videolan.vlc/icon.png", ABFS_KIND_FILE_RO, 0444 },
        { "/apk/packages/org.videolan.vlc/start", ABFS_KIND_RDWR_RPC, 0644 },
        { "/apk/packages/org.videolan.vlc/resize", ABFS_KIND_FILE_WO, 0200 },
        { "/apk/packages/org.videolan.vlc/io/stderr", ABFS_KIND_STREAM_POLL, 0444 },
        /* 5. telephony */
        { "/telephony/info.json", ABFS_KIND_FILE_RO, 0444 },
        { "/telephony/events", ABFS_KIND_STREAM_POLL, 0444 },
        { "/telephony/calls/audio_rx.pcm", ABFS_KIND_STREAM_POLL, 0444 },
        { "/telephony/sims/1/sms_inbox.jsonl", ABFS_KIND_STREAM_POLL, 0444 },
        { "/telephony/sims/2/ussd", ABFS_KIND_RDWR_RPC, 0644 },
        /* 6. net */
        { "/net/dns.json", ABFS_KIND_FILE_RW, 0644 },
        { "/net/ports/forward.json", ABFS_KIND_FILE_RW, 0644 },
        { "/net/wifi/static_ip.json", ABFS_KIND_FILE_RW, 0644 },
        { "/net/hotspot/clients.json", ABFS_KIND_FILE_RO, 0444 },
        { "/net/captive_portal/proxy.sock", ABFS_KIND_SYMLINK, 0777 },
        /* 7. bluetooth */
        { "/bluetooth/pairing/pending.json", ABFS_KIND_FILE_RO, 0444 },
        { "/bluetooth/devices/AA:BB:CC:DD:EE:FF/connect", ABFS_KIND_FILE_WO, 0200 },
        /* 8. ui */
        { "/ui/display/info.json", ABFS_KIND_FILE_RO, 0444 },
        { "/ui/audio/state.json", ABFS_KIND_FILE_RO, 0444 },
        { "/ui/clipboard/text", ABFS_KIND_FILE_RW, 0644 },
        { "/ui/notifications/items/n1/reply", ABFS_KIND_FILE_WO, 0200 },
        /* 9. hw */
        { "/hw/battery/info.json", ABFS_KIND_FILE_RO, 0444 },
        { "/hw/thermal/duty_guard_c", ABFS_KIND_FILE_RW, 0644 },
        { "/hw/sensors/shm_ring", ABFS_KIND_FILE_RO, 0444 },
        { "/hw/gnss/nmea", ABFS_KIND_STREAM_POLL, 0444 },
        { "/hw/cameras/rear", ABFS_KIND_FILE_RO, 0444 },
        { "/hw/usb/devices/001_002/claim", ABFS_KIND_FILE_WO, 0200 },
        /* 10. security */
        { "/security/attestation.json", ABFS_KIND_FILE_RO, 0444 },
        { "/security/luks_seal", ABFS_KIND_RDWR_RPC, 0600 },
        { "/security/ssh-agent.sock", ABFS_KIND_SYMLINK, 0777 },
        { "/security/biometric/events", ABFS_KIND_STREAM_POLL, 0444 },
        /* 11. storage */
        { "/storage/shared", ABFS_KIND_PASSTHROUGH_DIR, 0755 },
        { "/storage/external_sd", ABFS_KIND_PASSTHROUGH_DIR, 0755 },
        { "/storage/appdata", ABFS_KIND_PASSTHROUGH_DIR, 0755 },
        { "/storage/obb", ABFS_KIND_PASSTHROUGH_DIR, 0755 },
        { "/storage/shared/report.pdf", ABFS_KIND_PASSTHROUGH_FILE, 0644 },
    };

    for (size_t i = 0; i < sizeof(must_exist) / sizeof(must_exist[0]); i++) {
        abfs_vnode_meta_t m;
        int rc = abfs_resolve_vpath(must_exist[i].path, tmp_hostfs, &m);
        ASSERT_EQ_INT(rc, 0);
        ASSERT_EQ_INT(m.kind, must_exist[i].kind);
        if (must_exist[i].kind != ABFS_KIND_PASSTHROUGH_FILE)
            ASSERT_EQ_INT(m.mode, must_exist[i].mode);
    }

    abfs_vnode_meta_t bad;
    ASSERT_EQ_INT(abfs_resolve_vpath("/nonexistent/node", tmp_hostfs, &bad), -ENOENT);
    ASSERT_EQ_INT(abfs_resolve_vpath("/storage/shared/../etc/passwd", tmp_hostfs, &bad), -EACCES);

    /* Write validation checks */
    ASSERT_EQ_INT(abfs_validate_write("/system/power_ctl", "unlock", 6), 0);
    ASSERT_EQ_INT(abfs_validate_write("/system/power_ctl", "balloon_punch_now\n", 18), 0);
    ASSERT_EQ_INT(abfs_validate_write("/system/power_ctl", "rm_rf", 5), -EINVAL);
    ASSERT_EQ_INT(abfs_validate_write("/system/oem/restore", "confirm", 7), 0);
    ASSERT_EQ_INT(abfs_validate_write("/system/oem/restore", "yes", 3), -EINVAL);
    ASSERT_EQ_INT(abfs_validate_write("/apk/install", "/tmp/app.apk", 12), 0);
    ASSERT_EQ_INT(abfs_validate_write("/apk/install", "/tmp/../bad.sh", 14), -EINVAL);
    ASSERT_EQ_INT(abfs_validate_write("/ui/display/refresh_rate", "120", 3), 0);
    ASSERT_EQ_INT(abfs_validate_write("/ui/display/refresh_rate", "75", 2), -EINVAL);

    rm_rf_tmp(tmp_hostfs);
}

/* =========================================================================
 * 2. Test 64 KB FUSE_POLL Ringbuffer & FUSE Wire Protocol Framing
 * ========================================================================= */

static void test_fuse_ringbuffer_and_wire_protocol(void) {
    abfs_ring64_t rb;
    abfs_ring64_init(&rb);

    uint8_t tmp[1024];
    ASSERT_EQ_INT(abfs_ring64_read(&rb, tmp, sizeof(tmp)), -EAGAIN);
    ASSERT_EQ_INT(abfs_ring64_poll(&rb, 0xCAFEBABEULL, 1), 0);

    const char *msg1 = "{\"type\":\"THERMAL_STATE\"}\n";
    uint64_t wk = 0;
    abfs_ring64_write(&rb, (const uint8_t *)msg1, strlen(msg1), &wk);
    ASSERT_TRUE(wk == 0xCAFEBABEULL);
    ASSERT_TRUE((abfs_ring64_poll(&rb, 0, 0) & POLLIN) != 0);

    ssize_t rn = abfs_ring64_read(&rb, tmp, sizeof(tmp) - 1);
    ASSERT_EQ_INT(rn, (ssize_t)strlen(msg1));
    tmp[rn] = '\0';
    ASSERT_EQ_STR((char *)tmp, msg1);
    ASSERT_EQ_INT(abfs_ring64_avail(&rb), 0);

    /* Wrap-around & overflow drop test (write 70000 bytes into 65536 ring) */
    uint8_t *big = malloc(70000);
    ASSERT_TRUE(big != NULL);
    for (size_t i = 0; i < 70000; i++) big[i] = (uint8_t)(i & 0xFF);
    abfs_ring64_write(&rb, big, 70000, NULL);
    ASSERT_EQ_INT(abfs_ring64_avail(&rb), ABFS_RING_CAP);
    uint8_t *rd = malloc(ABFS_RING_CAP);
    ASSERT_EQ_INT(abfs_ring64_read(&rb, rd, ABFS_RING_CAP), ABFS_RING_CAP);
    ASSERT_EQ_INT(memcmp(rd, big + (70000 - ABFS_RING_CAP), ABFS_RING_CAP), 0);
    free(big);
    free(rd);
    abfs_ring64_destroy(&rb);

    /* Wire protocol test over socketpair (FUSE_INIT + FUSE_LOOKUP + FUSE_GETATTR) */
    int sv[2];
    ASSERT_EQ_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

    abfs_ctx_t ctx;
    abfs_ctx_init(&ctx, "/android");
    ctx.fuse_fd = sv[0];

    struct {
        struct fuse_in_header hdr;
        struct fuse_init_in in;
    } init_req;
    memset(&init_req, 0, sizeof(init_req));
    init_req.hdr.len = sizeof(init_req);
    init_req.hdr.opcode = FUSE_INIT;
    init_req.hdr.unique = 101;
    init_req.in.major = FUSE_KERNEL_VERSION;
    init_req.in.minor = 42;
    init_req.in.max_readahead = 131072;
    init_req.in.flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_INIT_EXT;
    init_req.in.flags2 = (uint32_t)((FUSE_PASSTHROUGH | FUSE_OVER_IO_URING) >> 32);

    abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&init_req, sizeof(init_req));

    struct {
        struct fuse_out_header hdr;
        struct abfs_fuse_init_out out;
    } init_resp;
    ASSERT_EQ_INT(read(sv[1], &init_resp, sizeof(init_resp)), sizeof(init_resp));
    ASSERT_EQ_INT(init_resp.hdr.unique, 101);
    ASSERT_EQ_INT(init_resp.hdr.error, 0);
    ASSERT_EQ_INT(init_resp.out.max_stack_depth, 1);
    ASSERT_EQ_INT(init_resp.out.max_background, 128);
    ASSERT_EQ_INT(ctx.passthrough_supported, 1);
    ASSERT_EQ_INT(ctx.io_uring_supported, 1);

    /* FUSE_LOOKUP "system" under root nodeid=1 */
    struct {
        struct fuse_in_header hdr;
        char name[16];
    } lk_req;
    memset(&lk_req, 0, sizeof(lk_req));
    lk_req.hdr.len = sizeof(struct fuse_in_header) + 7;
    lk_req.hdr.opcode = FUSE_LOOKUP;
    lk_req.hdr.unique = 102;
    lk_req.hdr.nodeid = FUSE_ROOT_ID;
    strcpy(lk_req.name, "system");
    abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&lk_req, lk_req.hdr.len);

    struct {
        struct fuse_out_header hdr;
        struct fuse_entry_out entry;
    } lk_resp;
    ASSERT_EQ_INT(read(sv[1], &lk_resp, sizeof(lk_resp)), sizeof(lk_resp));
    ASSERT_EQ_INT(lk_resp.hdr.error, 0);
    ASSERT_TRUE(lk_resp.entry.nodeid > 1);
    ASSERT_TRUE(S_ISDIR(lk_resp.entry.attr.mode));

    close(sv[0]);
    close(sv[1]);
    free(ctx.inodes);
    free(ctx.fhs);
}

/* =========================================================================
 * 3. Test 250 ms ControlBus RPC Framing & Timeout Circuit Breaker
 * ========================================================================= */

typedef struct {
    int lfd;
    int stall_ms;
    char last_req[1024];
} mock_cb_cfg_t;

static void *mock_cb_server_thread(void *arg) {
    mock_cb_cfg_t *cfg = (mock_cb_cfg_t *)arg;
    for (;;) {
        int cfd = accept(cfg->lfd, NULL, NULL);
        if (cfd < 0) break;
        char buf[1024] = {0};
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        if (n > 0) {
            snprintf(cfg->last_req, sizeof(cfg->last_req), "%s", buf);
            if (cfg->stall_ms > 0) {
                usleep((useconds_t)cfg->stall_ms * 1000U);
            }
            if (strstr(buf, "\"/android/apk/packages/org.videolan.vlc/icon.png\"") != NULL) {
                const char *resp = "{\"id\":1,\"rc\":0,\"data\":\"iVBORw0=\",\"b64\":true}\n";
                (void)write(cfd, resp, strlen(resp));
            } else if (strstr(buf, "\"/android/settings/security/ca_certs\"") != NULL) {
                const char *resp = "{\"id\":1,\"rc\":0,\"data\":\"[\\\"corp.crt\\\",\\\"dev.pem\\\"]\",\"b64\":false}\n";
                (void)write(cfd, resp, strlen(resp));
            } else if (strstr(buf, "\"/android/apk/list.json\"") != NULL) {
                const char *resp = "{\"id\":1,\"rc\":0,\"data\":\"[{\\\"pkg\\\":\\\"org.videolan.vlc\\\"}]\",\"b64\":false}\n";
                (void)write(cfd, resp, strlen(resp));
            } else if (strstr(buf, "\"/android/ui/clipboard/text\"") != NULL) {
                const char *resp = "{\"id\":1,\"data\":\"\\u003cOK\\u003e \\\"rc\\\":-99,\\\"b64\\\":true\",\"b64\":false,\"rc\":0}\n";
                (void)write(cfd, resp, strlen(resp));
            } else {
                const char *resp = "{\"id\":1,\"rc\":0,\"data\":\"{\\\"api_level\\\":37}\",\"b64\":false}\n";
                (void)write(cfd, resp, strlen(resp));
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_controlbus_250ms_rpc_and_deadline(void) {
    char sock_path[108];
    snprintf(sock_path, sizeof(sock_path), "/tmp/test_cb_%d.sock", (int)getpid());
    unlink(sock_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    ASSERT_EQ_INT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)), 0);
    ASSERT_EQ_INT(listen(lfd, 8), 0);

    mock_cb_cfg_t cfg = { .lfd = lfd, .stall_ms = 0 };
    pthread_t th;
    ASSERT_EQ_INT(pthread_create(&th, NULL, mock_cb_server_thread, &cfg), 0);

    abfs_ctx_t ctx;
    abfs_ctx_init(&ctx, "/android");
    snprintf(ctx.control_sock, sizeof(ctx.control_sock), "%s", sock_path);

    /* 0. Per-path deadlines & /fb node resolution */
    ASSERT_EQ_INT(abfs_deadline_for_vpath(&ctx, "/system/info.json"), 250);
    ASSERT_EQ_INT(abfs_deadline_for_vpath(&ctx, "/security/luks_seal"), 5000);
    ASSERT_EQ_INT(abfs_deadline_for_vpath(&ctx, "/native/start"), 5000);
    ASSERT_EQ_INT(abfs_deadline_for_vpath(&ctx, "/telephony/sims/1/ussd"), 5000);
    ASSERT_EQ_INT(abfs_deadline_for_vpath(&ctx, "/apk/packages/org.videolan.vlc/start"), 5000);
    abfs_vnode_meta_t fb_meta;
    ASSERT_EQ_INT(abfs_resolve_vpath("/apk/packages/org.videolan.vlc/fb", ctx.hostfs_root, &fb_meta), 0);
    ASSERT_EQ_INT(fb_meta.kind, ABFS_KIND_FILE_RO);
    ASSERT_EQ_INT(fb_meta.is_binary, 1);

    /* 1. JSON READ RPC */
    uint8_t *out = NULL;
    size_t olen = 0;
    int rc = abfs_rpc_call(&ctx, "READ", "/system/info.json", NULL, 0, 0, &out, &olen);
    ASSERT_EQ_INT(rc, 0);
    ASSERT_EQ_STR((char *)out, "{\"api_level\":37}");
    ASSERT_TRUE(strstr(cfg.last_req, "\"op\":\"READ\"") != NULL);
    ASSERT_TRUE(strstr(cfg.last_req, "\"path\":\"/android/system/info.json\"") != NULL);
    free(out);

    /* 1b. Nested "rc"/"b64" immunity + \uXXXX decoding */
    rc = abfs_rpc_call(&ctx, "READ", "/ui/clipboard/text", NULL, 0, 0, &out, &olen);
    ASSERT_EQ_INT(rc, 0);
    ASSERT_EQ_STR((char *)out, "<OK> \"rc\":-99,\"b64\":true");
    free(out);

    /* 1c. Dynamic readdir for ABFS_KIND_DYN_DIR */
    {
        char *dnames[16] = {0};
        int dcnt = 0;
        abfs_readdir_collect_json(&ctx, "/settings/security/ca_certs", NULL, dnames, &dcnt, 16);
        ASSERT_EQ_INT(dcnt, 2);
        ASSERT_EQ_STR(dnames[0], "corp.crt");
        ASSERT_EQ_STR(dnames[1], "dev.pem");
        free(dnames[0]); free(dnames[1]);

        dcnt = 0;
        abfs_readdir_collect_json(&ctx, "/apk/list.json", "pkg", dnames, &dcnt, 16);
        ASSERT_EQ_INT(dcnt, 1);
        ASSERT_EQ_STR(dnames[0], "org.videolan.vlc");
        free(dnames[0]);
    }

    /* 2. Binary b64 READ RPC */
    rc = abfs_rpc_call(&ctx, "READ", "/apk/packages/org.videolan.vlc/icon.png", NULL, 0, 1, &out, &olen);
    ASSERT_EQ_INT(rc, 0);
    ASSERT_EQ_INT(olen, 5);
    ASSERT_EQ_INT(memcmp(out, "\x89PNG\r", 5), 0);
    free(out);

    /* 2b. RDWR_RPC wire test: FUSE_OPEN(O_RDWR) -> FUSE_WRITE(64 B) -> FUSE_READ(offset=64) */
    {
        int sv[2];
        ASSERT_EQ_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        ctx.fuse_fd = sv[0];
        abfs_vnode_meta_t lmeta;
        ASSERT_EQ_INT(abfs_resolve_vpath("/security/luks_seal", ctx.hostfs_root, &lmeta), 0);
        uint64_t lnid = abfs_intern_inode(&ctx, "/security/luks_seal", &lmeta);

        struct { struct fuse_in_header h; struct fuse_open_in o; } op_req;
        memset(&op_req, 0, sizeof(op_req));
        op_req.h.len = sizeof(op_req); op_req.h.opcode = FUSE_OPEN;
        op_req.h.unique = 201; op_req.h.nodeid = lnid;
        op_req.o.flags = O_RDWR;
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&op_req, sizeof(op_req));

        struct { struct fuse_out_header h; struct abfs_fuse_open_out o; } op_resp;
        ASSERT_EQ_INT(read(sv[1], &op_resp, sizeof(op_resp)), sizeof(op_resp));
        ASSERT_EQ_INT(op_resp.h.error, 0);
        ASSERT_TRUE((op_resp.o.open_flags & FOPEN_NONSEEKABLE) != 0);
        ASSERT_TRUE((op_resp.o.open_flags & FOPEN_STREAM) != 0);

        char payload[64];
        memset(payload, 'A', sizeof(payload));
        struct { struct fuse_in_header h; struct fuse_write_in w; char data[64]; } wr_req;
        memset(&wr_req, 0, sizeof(wr_req));
        wr_req.h.len = sizeof(wr_req); wr_req.h.opcode = FUSE_WRITE;
        wr_req.h.unique = 202; wr_req.h.nodeid = lnid;
        wr_req.w.fh = op_resp.o.fh; wr_req.w.size = sizeof(payload);
        memcpy(wr_req.data, payload, sizeof(payload));
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&wr_req, sizeof(wr_req));

        struct { struct fuse_out_header h; struct fuse_write_out w; } wr_resp;
        ASSERT_EQ_INT(read(sv[1], &wr_resp, sizeof(wr_resp)), sizeof(wr_resp));
        ASSERT_EQ_INT(wr_resp.h.error, 0);
        ASSERT_EQ_INT(wr_resp.w.size, sizeof(payload));

        /* Kernel passes ri.offset == 64 (request_len) when caller calls read() after write() */
        struct { struct fuse_in_header h; struct fuse_read_in r; } rd_req;
        memset(&rd_req, 0, sizeof(rd_req));
        rd_req.h.len = sizeof(rd_req); rd_req.h.opcode = FUSE_READ;
        rd_req.h.unique = 203; rd_req.h.nodeid = lnid;
        rd_req.r.fh = op_resp.o.fh; rd_req.r.offset = 64; rd_req.r.size = 128;
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&rd_req, sizeof(rd_req));

        struct { struct fuse_out_header h; char data[128]; } rd_resp;
        ssize_t got = read(sv[1], &rd_resp, sizeof(rd_resp));
        ASSERT_TRUE(got > (ssize_t)sizeof(struct fuse_out_header));
        ASSERT_EQ_INT(rd_resp.h.error, 0);
        size_t dlen = (size_t)got - sizeof(struct fuse_out_header);
        rd_resp.data[dlen] = '\0';
        ASSERT_EQ_STR(rd_resp.data, "{\"api_level\":37}");

        /* Second FUSE_READ must return 0 bytes (EOF) */
        rd_req.h.unique = 204;
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&rd_req, sizeof(rd_req));
        struct fuse_out_header eof_hdr;
        ASSERT_EQ_INT(read(sv[1], &eof_hdr, sizeof(eof_hdr)), sizeof(eof_hdr));
        ASSERT_EQ_INT(eof_hdr.len, sizeof(eof_hdr));

        /* 2c. FUSE_RELEASE on /native/jobs/1234/io/stdin (O_WRONLY) sends CLOSE RPC */
        abfs_vnode_meta_t nmeta;
        ASSERT_EQ_INT(abfs_resolve_vpath("/native/jobs/1234/io/stdin", ctx.hostfs_root, &nmeta), 0);
        uint64_t nnid = abfs_intern_inode(&ctx, "/native/jobs/1234/io/stdin", &nmeta);
        op_req.h.unique = 205; op_req.h.nodeid = nnid; op_req.o.flags = O_WRONLY;
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&op_req, sizeof(op_req));
        ASSERT_EQ_INT(read(sv[1], &op_resp, sizeof(op_resp)), sizeof(op_resp));
        ASSERT_EQ_INT(op_resp.h.error, 0);

        struct { struct fuse_in_header h; struct fuse_release_in r; } rel_req;
        memset(&rel_req, 0, sizeof(rel_req));
        rel_req.h.len = sizeof(rel_req); rel_req.h.opcode = FUSE_RELEASE;
        rel_req.h.unique = 206; rel_req.h.nodeid = nnid; rel_req.r.fh = op_resp.o.fh;
        abfs_dispatch_request(&ctx, sv[0], (const uint8_t *)&rel_req, sizeof(rel_req));
        struct fuse_out_header rel_hdr;
        ASSERT_EQ_INT(read(sv[1], &rel_hdr, sizeof(rel_hdr)), sizeof(rel_hdr));
        ASSERT_EQ_INT(rel_hdr.error, 0);
        ASSERT_TRUE(strstr(cfg.last_req, "\"op\":\"CLOSE\"") != NULL);
        ASSERT_TRUE(strstr(cfg.last_req, "/android/native/jobs/1234/io/stdin") != NULL);

        close(sv[0]);
        close(sv[1]);
        ctx.fuse_fd = -1;
    }

    /* 3. 250 ms hard deadline verification when ControlBus stalls 450 ms */
    cfg.stall_ms = 450;
    uint64_t t0 = abfs_now_ms();
    rc = abfs_rpc_call(&ctx, "READ", "/system/info.json", NULL, 0, 0, &out, &olen);
    uint64_t elapsed = abfs_now_ms() - t0;
    ASSERT_EQ_INT(rc, -ETIMEDOUT);
    ASSERT_TRUE(elapsed >= 230 && elapsed < 390);

    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(th, NULL);
    unlink(sock_path);
    free(ctx.inodes);
    free(ctx.fhs);
}

/* =========================================================================
 * 4. Test PipeWire 0.2 SPA Audio Sink & 64 KB SPSC Ringbuffer
 * ========================================================================= */

static void test_spa_audio_sink_and_spsc(void) {
    const struct spa_handle_factory *fac = NULL;
    uint32_t idx = 0;
    ASSERT_EQ_INT(spa_handle_factory_enum(&fac, &idx), 1);
    ASSERT_TRUE(fac != NULL);
    ASSERT_EQ_STR(fac->name, "api.substrate.aaudio.sink");
    ASSERT_EQ_INT(spa_handle_factory_enum(&fac, &idx), 0);

    const struct spa_interface_info *iface_info = NULL;
    uint32_t iidx = 0;
    ASSERT_EQ_INT(spa_handle_factory_enum_interface_info(fac, &iface_info, &iidx), 1);
    ASSERT_EQ_STR(iface_info->type, SPA_TYPE_INTERFACE_Node);

    size_t sz = spa_handle_factory_get_size(fac, NULL);
    struct spa_handle *hdl = calloc(1, sz);
    ASSERT_TRUE(hdl != NULL);
    ASSERT_EQ_INT(spa_handle_factory_init(fac, hdl, NULL, NULL, 0), 0);

    void *node_ptr = NULL;
    ASSERT_EQ_INT(spa_handle_get_interface(hdl, SPA_TYPE_INTERFACE_Node, &node_ptr), 0);
    struct spa_node *node = (struct spa_node *)node_ptr;
    substrate_sink_t *impl = (substrate_sink_t *)hdl;

    ASSERT_TRUE(impl->shm != NULL);
    ASSERT_EQ_INT(impl->shm->magic, SUBSTRATE_AUDIO_MAGIC);
    ASSERT_EQ_INT(impl->shm->sample_rate_hz, 48000);
    ASSERT_EQ_INT(impl->shm->channels, 2);
    ASSERT_EQ_INT(__atomic_load_n(&impl->shm->quantum_frames, __ATOMIC_ACQUIRE), 256);

    /* Configure format (48000 Hz, 2ch S16_LE) via spa_node_port_set_param */
    uint8_t pod_buf[512];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(pod_buf, sizeof(pod_buf));
    struct spa_audio_info_raw raw = SPA_AUDIO_INFO_RAW_INIT(
        .format = SPA_AUDIO_FORMAT_S16_LE,
        .rate = 48000,
        .channels = 2,
        .position = { SPA_AUDIO_CHANNEL_FL, SPA_AUDIO_CHANNEL_FR });
    struct spa_pod *fmt_pod = spa_format_audio_raw_build(&b, SPA_PARAM_Format, &raw);
    ASSERT_EQ_INT(spa_node_port_set_param(node, SPA_DIRECTION_INPUT, 0, SPA_PARAM_Format, 0, fmt_pod), 0);

    /* Process a 256-frame audio buffer through SPA node & verify SPSC + eventfd */
    int16_t in_pcm[256 * 2];
    for (int i = 0; i < 256 * 2; i++) in_pcm[i] = (int16_t)(i - 256);
    struct spa_chunk chunk = { .offset = 0, .size = sizeof(in_pcm), .stride = 4 };
    struct spa_data sdata = { .type = SPA_DATA_MemPtr, .data = in_pcm, .maxsize = sizeof(in_pcm), .chunk = &chunk };
    struct spa_buffer sbuf = { .n_datas = 1, .datas = &sdata };
    struct spa_buffer *sbufs[1] = { &sbuf };
    struct spa_io_buffers io = { .status = SPA_STATUS_HAVE_DATA, .buffer_id = 0 };

    ASSERT_EQ_INT(spa_node_port_use_buffers(node, SPA_DIRECTION_INPUT, 0, 0, sbufs, 1), 0);
    ASSERT_EQ_INT(spa_node_port_set_io(node, SPA_DIRECTION_INPUT, 0, SPA_IO_Buffers, &io, sizeof(io)), 0);
    ASSERT_EQ_INT(spa_node_process(node), SPA_STATUS_NEED_DATA);
    ASSERT_EQ_INT(io.status, SPA_STATUS_NEED_DATA);
    ASSERT_EQ_INT(substrate_aaudio_ring_avail_read(impl->shm), 256);

    uint64_t ev_cnt = 0;
    ASSERT_EQ_INT(read(impl->event_fd, &ev_cnt, sizeof(ev_cnt)), sizeof(ev_cnt));
    ASSERT_TRUE(ev_cnt >= 1);

    int16_t out_pcm[256 * 2];
    ASSERT_EQ_INT(substrate_aaudio_ring_read_s16(impl->shm, out_pcm, 256), 256);
    ASSERT_EQ_INT(memcmp(in_pcm, out_pcm, sizeof(in_pcm)), 0);

    /* Quantum stepping 256 <-> 1024 */
    ASSERT_EQ_INT(substrate_aaudio_step_quantum(impl, 1024), 1024);
    ASSERT_EQ_INT(__atomic_load_n(&impl->shm->quantum_frames, __ATOMIC_ACQUIRE), 1024);
    ASSERT_EQ_INT(substrate_aaudio_step_quantum(impl, 256), 256);
    ASSERT_EQ_INT(__atomic_load_n(&impl->shm->quantum_frames, __ATOMIC_ACQUIRE), 256);

    /* Wrap-around test near end of 16352-frame ring */
    for (int iter = 0; iter < 65; iter++) {
        ASSERT_EQ_INT(substrate_aaudio_ring_write_s16(impl->shm, -1, in_pcm, 256), 256);
        ASSERT_EQ_INT(substrate_aaudio_ring_read_s16(impl->shm, out_pcm, 256), 256);
        ASSERT_EQ_INT(memcmp(in_pcm, out_pcm, sizeof(in_pcm)), 0);
    }

    /* F32_LE -> S16_LE test */
    float f32[4] = { 0.5f, -0.5f, 1.5f, -1.5f };
    ASSERT_EQ_INT(substrate_aaudio_ring_write_f32(impl->shm, impl->event_fd, f32, 2), 2);
    int16_t f_out[4];
    ASSERT_EQ_INT(substrate_aaudio_ring_read_s16(impl->shm, f_out, 2), 2);
    ASSERT_TRUE(f_out[0] > 16300 && f_out[1] < -16300);
    ASSERT_EQ_INT(f_out[2], 32767);
    ASSERT_EQ_INT(f_out[3], -32767);

    /* S16_LE volume=0.5 & mute checks through impl_node_process */
    impl->volume = 0.5f;
    impl->mute = false;
    int16_t gain_in[256 * 2];
    for (int i = 0; i < 256 * 2; i++) gain_in[i] = 2000;
    sdata.data = gain_in;
    io.status = SPA_STATUS_HAVE_DATA;
    ASSERT_EQ_INT(spa_node_process(node), SPA_STATUS_NEED_DATA);
    ASSERT_EQ_INT(substrate_aaudio_ring_read_s16(impl->shm, out_pcm, 256), 256);
    ASSERT_EQ_INT(out_pcm[0], 1000);
    ASSERT_EQ_INT(out_pcm[511], 1000);

    impl->mute = true;
    io.status = SPA_STATUS_HAVE_DATA;
    ASSERT_EQ_INT(spa_node_process(node), SPA_STATUS_NEED_DATA);
    ASSERT_EQ_INT(substrate_aaudio_ring_read_s16(impl->shm, out_pcm, 256), 256);
    ASSERT_EQ_INT(out_pcm[0], 0);
    ASSERT_EQ_INT(out_pcm[511], 0);

    spa_handle_clear(hdl);
    free(hdl);
}

/* =========================================================================
 * 5. Test substrate-initd: BLAKE3, Cgroups, PSI, Control Protocol, HB & sysdelta
 * ========================================================================= */

static void test_blake3_vectors_and_initd(void) {
    /* Official BLAKE3-256 test vectors: len 0, 1, 251, 1024, and 3000 (multi-chunk) */
    uint8_t out[32];
    char hex[65];
    uint8_t seq[3000];
    for (int i = 0; i < 3000; i++) seq[i] = (uint8_t)(i % 251);

    blake3_hash_bytes(seq, 0, out);
    hex_encode_32(out, hex);
    ASSERT_EQ_STR(hex, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

    blake3_hash_bytes(seq, 1, out);
    hex_encode_32(out, hex);
    ASSERT_EQ_STR(hex, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");

    blake3_hash_bytes(seq, 251, out);
    hex_encode_32(out, hex);
    ASSERT_EQ_STR(hex, "2a43e6bf5d7dfe202bf9653c94aacb221a20cd5e449602684d9ffbd38d9a8920");

    blake3_hash_bytes(seq, 1024, out);
    hex_encode_32(out, hex);
    ASSERT_EQ_STR(hex, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");

    blake3_hash_bytes(seq, 3000, out);
    hex_encode_32(out, hex);
    ASSERT_EQ_STR(hex, "5fade288bf27444bee55ba2babb98c3c922c1e84c2e445e7d1f6da24756f5060");

    /* Test substrate_initd state machine in temp sandbox */
    char base[] = "/tmp/test_gc_initd_XXXXXX";
    ASSERT_TRUE(mkdtemp(base) != NULL);

    substrate_initd_t st;
    substrate_initd_state_init(&st, 1555UL); /* 4 GB standalone profile */
    substrate_initd_set_base_prefix(&st, base);

    char run_dir[PATH_MAX], fuse_conn0[PATH_MAX], android_sys[PATH_MAX];
    snprintf(run_dir, sizeof(run_dir), "%s/run", base);
    snprintf(fuse_conn0, sizeof(fuse_conn0), "%s/sys/fs/fuse/connections/42", base);
    snprintf(android_sys, sizeof(android_sys), "%s/android/system", base);
    initd_mkdir_p(run_dir, 0755);
    initd_mkdir_p(fuse_conn0, 0755);
    initd_mkdir_p(android_sys, 0755);
    initd_mkdir_p(st.dpkg_dir, 0755);
    initd_mkdir_p(st.etc_dir, 0755);
    initd_mkdir_p(st.proc_root, 0755);

    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/sys/vm", st.proc_root);
    initd_mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/pressure", st.proc_root);
    initd_mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/pressure/io", st.proc_root);
    initd_write_str(p, "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");

    substrate_init_cgroups_and_mglru(&st);
    ASSERT_EQ_INT(st.crit_min_mb, 256);
    ASSERT_EQ_INT(st.apps_max_mb, 1219);
    ASSERT_EQ_INT(st.leaf_max_bytes, ((unsigned long long)(1219ULL * 65ULL / 100ULL)) * 1048576ULL);
    ASSERT_EQ_INT(st.mglru_min_ttl_ms, 1000);

    char val[128];
    snprintf(p, sizeof(p), "%s/enabled", st.lru_root);
    ASSERT_TRUE(initd_read_file(p, val, sizeof(val)) > 0);
    ASSERT_EQ_STR(val, "0x0007");

    /* Create two app scopes and set focus */
    char reply[4096];
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "ENSURE_SCOPE app-editor-1.scope", reply, sizeof(reply)), 0);
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "ENSURE_SCOPE app-heavy-2.scope", reply, sizeof(reply)), 0);
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "ENSURE_SCOPE app-audio-3.scope", reply, sizeof(reply)), 0);

    snprintf(p, sizeof(p), "%s/app-editor-1.scope/memory.current", st.cg_apps);
    initd_write_str(p, "100000000\n");
    snprintf(p, sizeof(p), "%s/app-heavy-2.scope/memory.current", st.cg_apps);
    initd_write_str(p, "450000000\n");
    snprintf(p, sizeof(p), "%s/app-audio-3.scope/memory.current", st.cg_apps);
    initd_write_str(p, "50000000\n");

    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "FOCUS app-editor-1.scope", reply, sizeof(reply)), 0);
    snprintf(p, sizeof(p), "%s/app-editor-1.scope/memory.low", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 134217728LL);

    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "LIST_SCOPES", reply, sizeof(reply)), 0);
    ASSERT_TRUE(strstr(reply, "app-heavy-2.scope") != NULL);
    ASSERT_TRUE(strstr(reply, "\"focused\":true") != NULL);

    /* PSI Stage 1 */
    ASSERT_EQ_INT(substrate_handle_psi_stage(&st, 1, 1000ULL), 0);
    snprintf(p, sizeof(p), "%s/cpu.max", st.cg_batch);
    ASSERT_TRUE(initd_read_file(p, val, sizeof(val)) > 0);
    ASSERT_EQ_STR(val, "20000 100000");
    ASSERT_EQ_INT(st.audio_quantum, 1024);

    /* PSI Stage 2: freezes heavy-2, spares focused editor-1 & audio-3 */
    ASSERT_EQ_INT(substrate_handle_psi_stage(&st, 2, 1100ULL), 0);
    snprintf(p, sizeof(p), "%s/app-heavy-2.scope/cgroup.freeze", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 1);
    snprintf(p, sizeof(p), "%s/app-editor-1.scope/cgroup.freeze", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 0);
    snprintf(p, sizeof(p), "%s/app-audio-3.scope/cgroup.freeze", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 0);

    /* PSI Stage 3: kills heaviest unfocused (app-heavy-2), respects 1000ms cooldown */
    ASSERT_EQ_INT(substrate_handle_psi_stage(&st, 3, 2000ULL), 0);
    snprintf(p, sizeof(p), "%s/app-heavy-2.scope/cgroup.kill", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 1);
    ASSERT_EQ_INT(substrate_handle_psi_stage(&st, 3, 2500ULL), -EAGAIN);

    /* FUSE 5 s heartbeat watchdog abort + respawn */
    initd_write_str(st.fuse_hb_file, "77\n");
    snprintf(p, sizeof(p), "%s/waiting", fuse_conn0);
    initd_write_str(p, "3\n");
    ASSERT_EQ_INT(substrate_check_fuse_heartbeat(&st), 0); /* initializes prev_hb = 77 */
    for (int t = 0; t < 4; t++) ASSERT_EQ_INT(substrate_check_fuse_heartbeat(&st), 0);
    ASSERT_EQ_INT(substrate_check_fuse_heartbeat(&st), 1); /* 5th stalled tick triggers abort */
    snprintf(p, sizeof(p), "%s/abort", fuse_conn0);
    ASSERT_EQ_INT(initd_read_ll(p), 1);
    ASSERT_EQ_INT(st.fuse_respawn_count, 1);

    /* dpkg lock-safe A/B sysdelta checkpoint */
    snprintf(p, sizeof(p), "%s/session_upper/etc", st.rw_root);
    initd_mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/session_upper/etc/test.conf", st.rw_root);
    initd_write_str(p, "substrate=ok\n");

    char lock_fe[PATH_MAX];
    snprintf(lock_fe, sizeof(lock_fe), "%s/lock-frontend", st.dpkg_dir);
    int lfd = open(lock_fe, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    ASSERT_TRUE(lfd >= 0);
    ASSERT_EQ_INT(flock(lfd, LOCK_EX | LOCK_NB), 0);

    ASSERT_EQ_INT(substrate_run_sysdelta_sync(&st), -EWOULDBLOCK);
    ASSERT_EQ_INT(st.sync_deferred_dpkg_count, 1);

    /* SCREEN_OFF should NOT freeze batch.slice while dpkg is locked */
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "SCREEN_OFF", reply, sizeof(reply)), 0);
    snprintf(p, sizeof(p), "%s/cgroup.freeze", st.cg_batch);
    ASSERT_TRUE(initd_read_ll(p) != 1);

    flock(lfd, LOCK_UN);
    close(lfd);

    /* Unlocked SCREEN_OFF freezes batch.slice & unfocused scopes, SCREEN_ON unfreezes, FOCUS unfreezes frozen scope */
    ASSERT_EQ_INT(substrate_ensure_app_scope(&st, "app-bg-4.scope", 0, 0), 0);
    snprintf(p, sizeof(p), "%s/app-bg-4.scope/cgroup.freeze", st.cg_apps);
    initd_write_str(p, "1");
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "SCREEN_OFF", reply, sizeof(reply)), 0);
    snprintf(p, sizeof(p), "%s/cgroup.freeze", st.cg_batch);
    ASSERT_EQ_INT(initd_read_ll(p), 1);
    snprintf(p, sizeof(p), "%s/app-bg-4.scope/cgroup.freeze", st.cg_apps);
    ASSERT_EQ_INT(initd_read_ll(p), 1);
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "FOCUS app-bg-4.scope", reply, sizeof(reply)), 0);
    ASSERT_EQ_INT(initd_read_ll(p), 0);
    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "SCREEN_ON", reply, sizeof(reply)), 0);
    snprintf(p, sizeof(p), "%s/cgroup.freeze", st.cg_batch);
    ASSERT_EQ_INT(initd_read_ll(p), 0);

    /* Now unlocked -> A/B sysdelta succeeds, preserves prior slot files across A/B swaps, and honors whiteouts */
    ASSERT_EQ_INT(substrate_run_sysdelta_sync(&st), 0);
    ASSERT_EQ_STR(st.last_sync_slot, "a");
    char check_a[PATH_MAX];
    snprintf(check_a, sizeof(check_a), "%s/sysdelta.a/etc/test.conf", st.persist_root);
    ASSERT_EQ_INT(access(check_a, F_OK), 0);

    /* Remove session_upper/etc/test.conf and add a second file in session_upper -> slot b MUST keep test.conf! */
    snprintf(p, sizeof(p), "%s/session_upper/etc/test.conf", st.rw_root);
    unlink(p);
    snprintf(p, sizeof(p), "%s/session_upper/etc/second.conf", st.rw_root);
    initd_write_str(p, "second=1\n");
    ASSERT_EQ_INT(substrate_run_sysdelta_sync(&st), 0);
    ASSERT_EQ_STR(st.last_sync_slot, "b");
    char check_b1[PATH_MAX], check_b2[PATH_MAX];
    snprintf(check_b1, sizeof(check_b1), "%s/sysdelta.b/etc/test.conf", st.persist_root);
    snprintf(check_b2, sizeof(check_b2), "%s/sysdelta.b/etc/second.conf", st.persist_root);
    ASSERT_EQ_INT(access(check_b1, F_OK), 0);
    ASSERT_EQ_INT(access(check_b2, F_OK), 0);

    /* Settings sync creates /etc/hosts and /etc/environment when hostname/proxy exist */
    {
        char sand[PATH_MAX], shost[PATH_MAX], spx[PATH_MAX];
        snprintf(sand, sizeof(sand), "%s/settings/network", st.android_root);
        initd_mkdir_p(sand, 0755);
        snprintf(shost, sizeof(shost), "%s/settings/hostname", st.android_root);
        initd_write_str(shost, "debian-pixel\n");
        snprintf(spx, sizeof(spx), "%s/settings/network/proxy.json", st.android_root);
        initd_write_str(spx, "{\"mode\":\"manual\",\"host\":\"127.0.0.1\",\"port\":8080}");
        substrate_sync_settings_once(&st);
        char eh[PATH_MAX], ee[PATH_MAX], fbuf[512];
        snprintf(eh, sizeof(eh), "%s/hosts", st.etc_dir);
        ASSERT_TRUE(initd_read_file(eh, fbuf, sizeof(fbuf)) > 0);
        ASSERT_TRUE(strstr(fbuf, "debian-pixel") != NULL);
        snprintf(ee, sizeof(ee), "%s/environment", st.etc_dir);
        ASSERT_TRUE(initd_read_file(ee, fbuf, sizeof(fbuf)) > 0);
        ASSERT_TRUE(strstr(fbuf, "http_proxy=http://127.0.0.1:8080") != NULL);
    }

    ASSERT_EQ_INT(substrate_process_control_cmd(&st, "PIVOT_SESSION", reply, sizeof(reply)), 0);
    ASSERT_EQ_STR(reply, "OK\n");

    rm_rf_tmp(base);
}

/* =========================================================================
 * 6. Test CLI Tools (native_run, apk_run, app_kill + live DGRAM roundtrip)
 * ========================================================================= */

static void test_cli_tools_and_dgram_roundtrip(void) {
    /* native-run arg & topology cluster mask parsing */
    char *nr_argv[] = { "native-run", "--cores=big", "--detached", "/usr/bin/clang", "-O2", "-c", "a.c" };
    nr_opts_t nro;
    ASSERT_EQ_INT(nr_parse_args(7, nr_argv, &nro), 0);
    ASSERT_EQ_STR(nro.cores_spec, "big");
    ASSERT_EQ_INT(nro.detached, 1);
    ASSERT_EQ_INT(nro.arg_start, 3);

    const char *topo = "{\"clusters\":[{\"mask\":\"0x0f\",\"max_mhz\":1800},{\"mask\":\"0xf0\",\"max_mhz\":3200}]}";
    char mask[64];
    ASSERT_EQ_INT(nr_resolve_core_mask(topo, "big", mask, sizeof(mask)), 0);
    ASSERT_EQ_STR(mask, "0xf0");
    ASSERT_EQ_INT(nr_resolve_core_mask(topo, "little", mask, sizeof(mask)), 0);
    ASSERT_EQ_STR(mask, "0x0f");
    ASSERT_EQ_INT(nr_resolve_core_mask(topo, "0x3c", mask, sizeof(mask)), 0);
    ASSERT_EQ_STR(mask, "0x3c");

    /* apk-run arg parsing */
    char *ar_argv[] = { "apk-run", "--stdin=pipe", "--mime=application/pdf", "org.koreader.launcher" };
    apk_run_opts_t aro;
    ASSERT_EQ_INT(apk_parse_args(4, ar_argv, &aro), 0);
    ASSERT_EQ_STR(aro.stdin_mode, "pipe");
    ASSERT_EQ_STR(aro.mime_type, "application/pdf");
    ASSERT_EQ_STR(aro.package, "org.koreader.launcher");

    /* app-kill command formatting + live DGRAM roundtrip */
    char base[] = "/tmp/test_gc_ak_XXXXXX";
    ASSERT_TRUE(mkdtemp(base) != NULL);
    char cg_apps[PATH_MAX], sc_dir[PATH_MAX], procs[PATH_MAX], sock[108];
    snprintf(cg_apps, sizeof(cg_apps), "%s/apps.slice", base);
    snprintf(sc_dir, sizeof(sc_dir), "%s/app-vlc-9.scope", cg_apps);
    initd_mkdir_p(sc_dir, 0755);
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", sc_dir);
    initd_write_str(procs, "4321\n");

    char ak_cmd[256];
    ASSERT_EQ_INT(ak_build_command("focused", cg_apps, ak_cmd, sizeof(ak_cmd)), 0);
    ASSERT_EQ_STR(ak_cmd, "KILL_FOCUSED");
    ASSERT_EQ_INT(ak_build_command("4321", cg_apps, ak_cmd, sizeof(ak_cmd)), 0);
    ASSERT_EQ_STR(ak_cmd, "KILL_SCOPE app-vlc-9.scope");
    ASSERT_EQ_INT(ak_build_command("--notify-apt-sync", cg_apps, ak_cmd, sizeof(ak_cmd)), 0);
    ASSERT_EQ_STR(ak_cmd, "APT_SYNC");

    snprintf(sock, sizeof(sock), "%s/initd.sock", base);
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un srv = { .sun_family = AF_UNIX };
    snprintf(srv.sun_path, sizeof(srv.sun_path), "%s", sock);
    ASSERT_EQ_INT(bind(sfd, (struct sockaddr *)&srv, sizeof(srv)), 0);

    substrate_initd_t st;
    substrate_initd_state_init(&st, 1555UL);
    substrate_initd_set_base_prefix(&st, base);
    snprintf(st.cg_apps, sizeof(st.cg_apps), "%s", cg_apps);

    /* Send APT_SYNC from app_kill helper via fork or thread while server handles it */
    pid_t pid = fork();
    if (pid == 0) {
        char rep[256];
        int rc = ak_send_dgram(sock, "APT_SYNC", rep, sizeof(rep));
        _exit((rc == 0 && strstr(rep, "OK SYNC_QUEUED") != NULL) ? 0 : 1);
    }
    struct pollfd pfd = { .fd = sfd, .events = POLLIN };
    ASSERT_EQ_INT(poll(&pfd, 1, 1000), 1);
    handle_control_dgram(&st, sfd);
    int wst = 0;
    waitpid(pid, &wst, 0);
    ASSERT_TRUE(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);

    close(sfd);
    rm_rf_tmp(base);
}

/* =========================================================================
 * 7. Test libguest_vfs.c Path Rewriting & Blocked-Syscall Translation
 * ========================================================================= */

static void test_libguest_vfs_rules(void) {
    char base[] = "/tmp/test_gc_gv_XXXXXX";
    ASSERT_TRUE(mkdtemp(base) != NULL);

    gv_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s/sysroot", base);
    snprintf(cfg.persist_root, sizeof(cfg.persist_root), "%s/persist", base);
    snprintf(cfg.upper_root, sizeof(cfg.upper_root), "%s/upper", base);
    cfg.initialized = 1;

    char upper_etc[PATH_MAX], upper_hosts[PATH_MAX];
    snprintf(upper_etc, sizeof(upper_etc), "%s/etc", cfg.upper_root);
    initd_mkdir_p(upper_etc, 0755);
    snprintf(upper_hosts, sizeof(upper_hosts), "%s/hosts", upper_etc);
    initd_write_str(upper_hosts, "127.0.0.1 localhost\n");

    char out[PATH_MAX];
    /* Overlay hit in upper_root */
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/etc/hosts", out, sizeof(out), 0), 1);
    ASSERT_EQ_STR(out, upper_hosts);

    /* Sysroot fallback */
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/usr/bin/clang", out, sizeof(out), 0), 1);
    char expected[PATH_MAX];
    snprintf(expected, sizeof(expected), "%s/usr/bin/clang", cfg.sysroot);
    ASSERT_EQ_STR(out, expected);

    /* /home -> persist_root */
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/home/debian/src", out, sizeof(out), 0), 1);
    snprintf(expected, sizeof(expected), "%s/home/debian/src", cfg.persist_root);
    ASSERT_EQ_STR(out, expected);

    /* Host trees & already-rewritten paths NOT rewritten */
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/proc/self/maps", out, sizeof(out), 0), 0);
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/android/system/info.json", out, sizeof(out), 0), 0);
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, expected, out, sizeof(out), 0), 0);
    ASSERT_EQ_INT(gv_rewrite_path_with_cfg(&cfg, "/etcetera/foo", out, sizeof(out), 0), 0);

    /* Blocked syscalls classification */
    ASSERT_EQ_INT(gv_classify_syscall(__NR_rseq, 0, 0, 0, 1000), GV_SYS_ENOSYS);
    ASSERT_EQ_INT(gv_classify_syscall(__NR_futex_waitv, 0, 0, 0, 1000), GV_SYS_ENOSYS);
    ASSERT_EQ_INT(gv_classify_syscall(__NR_close_range, 3, 99, 0, 1000), GV_SYS_ENOSYS);
    ASSERT_EQ_INT(gv_classify_syscall(__NR_io_uring_setup, 8, 0, 0, 1000), GV_SYS_ENOSYS);
    ASSERT_EQ_INT(gv_classify_syscall(__NR_faccessat2, AT_FDCWD, 0, F_OK, 1000), GV_SYS_FACCESSAT2_TO_FACCESSAT);
    ASSERT_EQ_INT(gv_classify_syscall(__NR_openat2, AT_FDCWD, 0, 0, 1000), GV_SYS_OPENAT2_TO_OPENAT);

    /* ColorOS / OxygenOS setresuid(-1, 0, 0) guard */
    ASSERT_EQ_INT(gv_classify_syscall(SYS_setresuid, (long)(uid_t)-1, 0, 0, 10050),
                  GV_SYS_SETRESUID_BLOCKED);
    ASSERT_EQ_INT(gv_classify_syscall(SYS_setresuid, (long)(uid_t)-1, (long)(uid_t)-1, (long)(uid_t)-1, 10050),
                  GV_SYS_SETRESUID_NOOP);
    ASSERT_EQ_INT(gv_classify_syscall(SYS_setresuid, 10050, 10050, 10050, 10050),
                  GV_SYS_PASSTHROUGH);
    ASSERT_EQ_INT(gv_classify_syscall(SYS_setuid, 0, 0, 0, 10050),
                  GV_SYS_SETRESUID_BLOCKED);
    ASSERT_EQ_INT(gv_classify_syscall(SYS_setreuid, (long)(uid_t)-1, 0, 0, 10050),
                  GV_SYS_SETRESUID_BLOCKED);

    /* openat2 open_how translation */
    gv_open_how_t how = { .flags = O_RDONLY, .mode = 0, .resolve = RESOLVE_NO_SYMLINKS };
    int fl = 0; mode_t md = 0;
    ASSERT_EQ_INT(gv_translate_openat2_flags(&how, sizeof(how), &fl, &md), 0);
    ASSERT_TRUE((fl & O_NOFOLLOW) != 0);

    rm_rf_tmp(base);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== SUBSTRATE-MD-1.0 guest-core Unit Test Suite ===\n");
    RUN_TEST(test_vfs_11_domains_and_validation);
    RUN_TEST(test_fuse_ringbuffer_and_wire_protocol);
    RUN_TEST(test_controlbus_250ms_rpc_and_deadline);
    RUN_TEST(test_spa_audio_sink_and_spsc);
    RUN_TEST(test_blake3_vectors_and_initd);
    RUN_TEST(test_cli_tools_and_dgram_roundtrip);
    RUN_TEST(test_libguest_vfs_rules);
    printf("=== ALL %d guest-core TESTS PASSED ===\n", g_tests_run);
    return 0;
}
