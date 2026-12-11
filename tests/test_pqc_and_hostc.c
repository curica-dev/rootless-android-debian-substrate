#define _GNU_SOURCE
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "substrate_pqc.h"
#include "substrate_audio_ring.h"
#include "substrate_jni_compat.h"
#include "crypto/substrate_crypto.h"

/* External helpers from libsymbiote_loader.c (compiled with -DSYMBIOTE_NO_START) */
typedef struct {
    uintptr_t lo;
    uintptr_t hi;
    uint8_t   prot;
} symbiote_page_iv_t;

extern int symbiote_elf_has_bti(const uint8_t *elf, const Elf64_Ehdr *eh, const Elf64_Phdr *ph);
extern int symbiote_add_merged_interval(symbiote_page_iv_t *ivs, uint32_t *niv,
                                        uintptr_t lo, uintptr_t hi, uint8_t prot);
extern int symbiote_check_wx_collision(const symbiote_page_iv_t *ivs, uint32_t niv);
extern uintptr_t symbiote_map_elf(const uint8_t *elf, uint64_t page_sz, int host_supports_bti,
                                  uintptr_t *out_load_base, Elf64_Addr *out_phdr,
                                  int *out_needs_4k_uml_fallback);

/* External helpers from aaudio_ring_bridge.c, splash_wayland_bridge.c, native_runner_hostd.c */
extern uint32_t substrate_audio_read_ring(substrate_audio_ring_t *ring, int16_t *out_pcm, uint32_t num_frames);
extern jlong Java_dev_substrate_debian_SubstrateApp_nativeAudioStartBridge(
    JNIEnv *env, jclass cls, jint shmFd, jint eventFd, jint sampleRateHz, jint initialQuantumFrames);
extern jint Java_dev_substrate_debian_SubstrateApp_nativeAudioGetCallbackTid(JNIEnv *env, jclass cls, jlong handle);
extern void Java_dev_substrate_debian_SubstrateApp_nativeAudioStopBridge(JNIEnv *env, jclass cls, jlong handle);

extern jlong Java_dev_substrate_debian_SubstrateApp_nativeSplashAttachSurface(
    JNIEnv *env, jclass cls, jobject surface, jint width, jint height, jint refreshHz, jint tier);
extern void Java_dev_substrate_debian_SubstrateApp_nativeSplashSetStage(
    JNIEnv *env, jclass cls, jlong handle, jint stage, jstring logLine);
extern void Java_dev_substrate_debian_SubstrateApp_nativeSplashToggleConsole(JNIEnv *env, jclass cls, jlong handle);
extern jint Java_dev_substrate_debian_SubstrateApp_nativeSplashGetRenderTid(JNIEnv *env, jclass cls, jlong handle);
extern void Java_dev_substrate_debian_SubstrateApp_nativeSplashDetachSurface(JNIEnv *env, jclass cls, jlong handle);

extern int substrate_rewrite_guest_path(const char *sysroot, const char *guest_path, char *out_buf, size_t out_cap);
extern int substrate_translate_blocked_syscall(long nr, long *out_nr, int *out_errno);
extern int substrate_cache_elf_blake3(const char *src_path, const char *cache_dir, char *out_cached_path, size_t out_cap);
extern int substrate_runner_start_daemon(const char *control_sock_path, const char *cache_dir_path, int max_concurrency_no_adb);
extern void substrate_runner_stop_daemon(void);
extern const char *substrate_runner_get_sock_path(void);
extern int substrate_runner_get_max_concurrency(void);

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v = 0;
        CHECK(sscanf(hex + 2U * i, "%02x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void test_hash_and_kdf_vectors(void) {
    printf("[test] Testing SHA-256, SHA-512, SHA3-512, BLAKE3-256, HMAC/HKDF-SHA512, Argon2id...\n");

    uint8_t d32[32], exp32[32], d64[64], exp64[64];

    /* SHA-256("abc") */
    substrate_sha256("abc", 3U, d32);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp32, 32U);
    CHECK(memcmp(d32, exp32, 32U) == 0);

    /* SHA-512("abc") */
    substrate_sha512("abc", 3U, d64);
    hex_to_bytes("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", exp64, 64U);
    CHECK(memcmp(d64, exp64, 64U) == 0);

    /* SHA3-512("") and SHA3-512("abc") */
    substrate_sha3_512("", 0U, d64);
    hex_to_bytes("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                 "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", exp64, 64U);
    CHECK(memcmp(d64, exp64, 64U) == 0);

    substrate_sha3_512("abc", 3U, d64);
    hex_to_bytes("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                 "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", exp64, 64U);
    CHECK(memcmp(d64, exp64, 64U) == 0);

    /* BLAKE3("") official vector */
    substrate_blake3_256("", 0U, d32);
    hex_to_bytes("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", exp32, 32U);
    CHECK(memcmp(d32, exp32, 32U) == 0);

    /* RFC 4231 Test Case 1 HMAC-SHA512 */
    uint8_t key20[20];
    memset(key20, 0x0b, sizeof(key20));
    hmac_sha512(key20, 20U, (const uint8_t *)"Hi There", 8U, d64);
    hex_to_bytes("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                 "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", exp64, 64U);
    CHECK(memcmp(d64, exp64, 64U) == 0);

    /* Independent Argon2id vector verified against Python cryptography */
    CHECK(argon2id_hash_raw(3U, 64U, 2U, "substrate-secret", 16U,
                            "0123456789abcdef", 16U, d32, 32U) == 0);
    hex_to_bytes("1128835e9d918633bc8513f8df3c99397c2dc21b6080965d3a43f07626b754ce", exp32, 32U);
    CHECK(memcmp(d32, exp32, 32U) == 0);

    /* Independent HKDF-SHA512 vector */
    uint8_t salt32[32], ikm64[64];
    memset(salt32, 0x11, 32U);
    memset(ikm64, 0x22, 64U);
    static const uint8_t info[] = "SUBSTRATE-MD-1.0-LUKS2-MASTER-KEY-V1";
    hkdf_sha512(salt32, 32U, ikm64, 64U, info, sizeof(info) - 1U, d64, 64U);
    hex_to_bytes("b94eeef2d007567485b6c5b764262908ca90a728d4b3f3fd3489ac4b01384687"
                 "08eb221287050abd511ebaa7980759a81fef8b49af4b6bb10e62f6d292f056ba", exp64, 64U);
    CHECK(memcmp(d64, exp64, 64U) == 0);

    printf("  -> OK\n");
}

static void test_subpqc02_and_pqc_tool(void) {
    printf("[test] Testing ML-DSA-87 + SLH-DSA-SHAKE-256s SUBPQC02 sign, verify & tamper codes -1..-5...\n");

    CHECK(MLDSA87_PK_BYTES == 2592U);
    CHECK(MLDSA87_SIG_BYTES == 4627U);
    CHECK(SLHDSA_SHAKE256S_PK_BYTES == 64U);
    CHECK(SLHDSA_SHAKE256S_SIG_BYTES == 29792U);
    CHECK(offsetof(substrate_pqc_verity_manifest_t, sig_mldsa87) == 160U);
    CHECK(offsetof(substrate_pqc_verity_manifest_t, sig_slhdsa) == 4787U);
    CHECK(sizeof(substrate_pqc_verity_manifest_t) == 34579U);

    char tmpdir[] = "/tmp/test-pqc-XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);

    char ml_pk_p[256], ml_sk_p[256], slh_pk_p[256], slh_sk_p[256];
    char sqsh_p[256], init_p[256], out_p[256];
    snprintf(ml_pk_p, sizeof(ml_pk_p), "%s/mldsa87.pk", tmpdir);
    snprintf(ml_sk_p, sizeof(ml_sk_p), "%s/mldsa87.sk", tmpdir);
    snprintf(slh_pk_p, sizeof(slh_pk_p), "%s/slhdsa256s.pk", tmpdir);
    snprintf(slh_sk_p, sizeof(slh_sk_p), "%s/slhdsa256s.sk", tmpdir);
    snprintf(sqsh_p, sizeof(sqsh_p), "%s/base.sqsh", tmpdir);
    snprintf(init_p, sizeof(init_p), "%s/initramfs.cpio.zst", tmpdir);
    snprintf(out_p, sizeof(out_p), "%s/base.subpqc02", tmpdir);

    /* Create synthetic 8192-byte SquashFS + trailing 4096-byte verity hash tree */
    uint8_t sqsh_buf[12288];
    for (size_t i = 0; i < sizeof(sqsh_buf); i++) sqsh_buf[i] = (uint8_t)((i * 37U) ^ 0x5AU);
    FILE *f = fopen(sqsh_p, "wb");
    CHECK(f != NULL);
    CHECK(fwrite(sqsh_buf, 1U, sizeof(sqsh_buf), f) == sizeof(sqsh_buf));
    fclose(f);

    uint8_t init_buf[4096];
    for (size_t i = 0; i < sizeof(init_buf); i++) init_buf[i] = (uint8_t)(i ^ 0xA5U);
    f = fopen(init_p, "wb");
    CHECK(f != NULL);
    CHECK(fwrite(init_buf, 1U, sizeof(init_buf), f) == sizeof(init_buf));
    fclose(f);

    /* Run build/host-tools/pqc_sign_verity --keygen */
    char cmd[2048];
    snprintf(cmd, sizeof(cmd),
             "./build/host-tools/pqc_sign_verity --keygen "
             "--mldsa-pk %s --mldsa-sk %s --slhdsa-pk %s --slhdsa-sk %s",
             ml_pk_p, ml_sk_p, slh_pk_p, slh_sk_p);
    CHECK(system(cmd) == 0);

    const char *verity_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    snprintf(cmd, sizeof(cmd),
             "./build/host-tools/pqc_sign_verity --sqsh %s --data-bytes 8192 --hash-offset 8192 "
             "--verity-root %s --initramfs %s --mldsa-sk %s --slhdsa-sk %s --epoch 1797000000 --out %s",
             sqsh_p, verity_hex, init_p, ml_sk_p, slh_sk_p, out_p);
    CHECK(system(cmd) == 0);

    snprintf(cmd, sizeof(cmd),
             "./build/host-tools/pqc_sign_verity --verify --manifest %s --initramfs %s "
             "--mldsa-pk %s --slhdsa-pk %s --min-epoch 1797000000 --sqsh %s",
             out_p, init_p, ml_pk_p, slh_pk_p, sqsh_p);
    CHECK(system(cmd) == 0);

    /* Load signed manifest & public keys for in-process verification & failure testing */
    substrate_pqc_verity_manifest_t mf, bad;
    uint8_t mldsa_pk[MLDSA87_PK_BYTES];
    uint8_t slh_pk[SLHDSA_SHAKE256S_PK_BYTES];
    uint8_t init_sha3[64];

    f = fopen(out_p, "rb"); CHECK(f != NULL);
    CHECK(fread(&mf, 1U, sizeof(mf), f) == sizeof(mf));
    fclose(f);
    f = fopen(ml_pk_p, "rb"); CHECK(f != NULL);
    CHECK(fread(mldsa_pk, 1U, sizeof(mldsa_pk), f) == sizeof(mldsa_pk));
    fclose(f);
    f = fopen(slh_pk_p, "rb"); CHECK(f != NULL);
    CHECK(fread(slh_pk, 1U, sizeof(slh_pk), f) == sizeof(slh_pk));
    fclose(f);
    CHECK(substrate_sha3_512_file(init_p, init_sha3) == 0);

    /* Verify BLAKE3-256 over [0..8192) */
    uint8_t exp_b3[32];
    substrate_blake3_256(sqsh_buf, 8192U, exp_b3);
    CHECK(memcmp(mf.install_blake3_root, exp_b3, 32U) == 0);

    /* Valid manifest passes */
    CHECK(substrate_verify_boot_manifest(&mf, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == 0);

    /* Context separation check: wrong context fails */
    CHECK(mldsa87_verify_ctx(mf.sig_mldsa87, MLDSA87_SIG_BYTES,
                             (const uint8_t *)&mf, 160U,
                             (const uint8_t *)"WRONG-CTX", 9U, mldsa_pk) != 0);
    CHECK(slh_dsa_shake_256s_verify_ctx(mf.sig_slhdsa, SLHDSA_SHAKE256S_SIG_BYTES,
                                        (const uint8_t *)&mf, 160U,
                                        (const uint8_t *)"WRONG-CTX", 9U, slh_pk) != 0);

    /* -1: Magic header mismatch */
    bad = mf;
    bad.magic[7] = '1';
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -1);

    /* -2: Rollback epoch violation */
    CHECK(substrate_verify_boot_manifest(&mf, init_sha3, 1797000001ULL, mldsa_pk, slh_pk) == -2);

    /* -3: Malformed block geometry (non-4KB data_bytes or overlapping hash offset) */
    bad = mf;
    bad.data_bytes = 4097ULL;
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -3);
    bad = mf;
    bad.verity_hash_offset = bad.data_bytes - 4096ULL;
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -3);

    /* -4: Tampered body, tampered ML-DSA-87 sig, or tampered SLH-DSA sig */
    bad = mf;
    bad.dm_verity_sha256_root[0] ^= 0x01U;
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -4);

    bad = mf;
    bad.sig_mldsa87[100] ^= 0x01U;
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -4);

    bad = mf;
    bad.sig_slhdsa[1000] ^= 0x01U;
    CHECK(substrate_verify_boot_manifest(&bad, init_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -4);

    /* -5: Measured initramfs SHA3-512 mismatch */
    uint8_t bad_sha3[64];
    memcpy(bad_sha3, init_sha3, 64U);
    bad_sha3[0] ^= 0x80U;
    CHECK(substrate_verify_boot_manifest(&mf, bad_sha3, 1797000000ULL, mldsa_pk, slh_pk) == -5);

    unlink(ml_pk_p); unlink(ml_sk_p); unlink(slh_pk_p); unlink(slh_sk_p);
    unlink(sqsh_p); unlink(init_p); unlink(out_p);
    rmdir(tmpdir);
    printf("  -> OK\n");
}

static void test_luks2_kdf_and_backoff(void) {
    printf("[test] Testing LUKS2 Argon2id + StrongBox + HKDF-SHA512 & exponential backoff...\n");

    uint8_t salt32[32], hmac32[32], key16[64], key32[64], key64[64], exp16[64];
    for (size_t i = 0; i < 32U; i++) {
        salt32[i] = (uint8_t)i;
        hmac32[i] = (uint8_t)(0xA0U + i);
    }

    CHECK(substrate_unseal_luks2_master_key(
              (const uint8_t *)"greeter-pin-4242", 16U,
              salt32, hmac32, 2048U, key16) == 0);
    hex_to_bytes("f520a73e46341b0a659c1c81d738dd9c884580a66e17e618e2e5e58bc44ca936"
                 "7ad650fa2a2ffc5e40ba3f08d13835535a6e21183a220098822fb16b567fb9dd", exp16, 64U);
    CHECK(memcmp(key16, exp16, 64U) == 0);

    CHECK(substrate_unseal_luks2_master_key(
              (const uint8_t *)"greeter-pin-4242", 16U,
              salt32, hmac32, 3072U, key32) == 0);
    CHECK(memcmp(key32, key16, 64U) != 0); /* 32 MiB tier differs from 16 MiB tier */

    CHECK(substrate_unseal_luks2_master_key(
              (const uint8_t *)"greeter-pin-4242", 16U,
              salt32, hmac32, 8192U, key64) == 0);
    CHECK(memcmp(key64, key32, 64U) != 0); /* 64 MiB tier differs from 32 MiB tier */

    /* Exponential backoff schedule: 0, 0, 0, 30, 60, 300 s */
    substrate_backoff_t st = { 0U, 0ULL };
    CHECK(substrate_backoff_delay_sec(0U) == 0U);
    CHECK(substrate_backoff_delay_sec(1U) == 0U);
    CHECK(substrate_backoff_delay_sec(2U) == 0U);
    CHECK(substrate_backoff_delay_sec(3U) == 30U);
    CHECK(substrate_backoff_delay_sec(4U) == 60U);
    CHECK(substrate_backoff_delay_sec(5U) == 300U);
    CHECK(substrate_backoff_delay_sec(9U) == 300U);

    CHECK(substrate_backoff_check(&st, 1000ULL) == 0U);
    CHECK(substrate_backoff_record_failure(&st, 1000ULL) == 0U); /* fail 1 */
    CHECK(substrate_backoff_record_failure(&st, 1001ULL) == 0U); /* fail 2 */
    CHECK(substrate_backoff_record_failure(&st, 1002ULL) == 30U); /* fail 3 -> 30s */
    CHECK(substrate_backoff_check(&st, 1012ULL) == 20U);
    CHECK(substrate_backoff_check(&st, 1032ULL) == 0U);
    CHECK(substrate_backoff_record_failure(&st, 1032ULL) == 60U); /* fail 4 -> 60s */
    CHECK(substrate_backoff_record_failure(&st, 1092ULL) == 300U); /* fail 5 -> 300s */
    substrate_backoff_record_success(&st);
    CHECK(st.failed_attempts == 0U && substrate_backoff_check(&st, 1093ULL) == 0U);

    printf("  -> OK\n");
}

static void build_synthetic_elf(
    uint8_t *buf, size_t buf_sz,
    uint64_t code_vaddr, uint64_t code_sz,
    uint64_t data_vaddr, uint64_t data_sz,
    int with_bti)
{
    memset(buf, 0, buf_sz);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    eh->e_ident[EI_MAG0] = ELFMAG0;
    eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2;
    eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_ident[EI_VERSION] = EV_CURRENT;
    eh->e_type = ET_DYN;
    eh->e_machine = EM_AARCH64;
    eh->e_version = EV_CURRENT;
    eh->e_entry = code_vaddr;
    eh->e_phoff = sizeof(Elf64_Ehdr);
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = with_bti ? 3U : 2U;

    Elf64_Phdr *ph = (Elf64_Phdr *)(buf + eh->e_phoff);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_offset = 0;
    ph[0].p_vaddr = code_vaddr;
    ph[0].p_paddr = code_vaddr;
    ph[0].p_filesz = code_sz;
    ph[0].p_memsz = code_sz;
    ph[0].p_align = 0x1000;

    ph[1].p_type = PT_LOAD;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_offset = 0x4000;
    ph[1].p_vaddr = data_vaddr;
    ph[1].p_paddr = data_vaddr;
    ph[1].p_filesz = 64;
    ph[1].p_memsz = data_sz;
    ph[1].p_align = 0x1000;

    if (with_bti) {
        size_t prop_off = 0x200;
        ph[2].p_type = 0x6474e553U; /* PT_GNU_PROPERTY */
        ph[2].p_flags = PF_R;
        ph[2].p_offset = prop_off;
        ph[2].p_vaddr = prop_off;
        ph[2].p_paddr = prop_off;
        ph[2].p_filesz = 32;
        ph[2].p_memsz = 32;
        ph[2].p_align = 8;

        uint8_t *p = buf + prop_off;
        /* Elf64_Nhdr: namesz=4, descsz=16, type=5, "GNU\0" */
        p[0] = 4; p[4] = 16; p[8] = 5;
        memcpy(p + 12, "GNU\0", 4);
        /* GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xc0000000, datasz=4, bit0=BTI */
        p[16] = 0x00; p[17] = 0x00; p[18] = 0x00; p[19] = 0xc0;
        p[20] = 4;
        p[24] = 1; /* GNU_PROPERTY_AARCH64_FEATURE_1_BTI */
    }
}

static void test_symbiote_loader(void) {
    printf("[test] Testing symbiote_map_elf interval merging, PROT_BTI & W^X 4KB fallback...\n");

    /* 1. Legal 16 KB boundary sharing (.rodata PF_R + .data PF_R|PF_W) */
    symbiote_page_iv_t ivs[64];
    uint32_t niv = 0;
    CHECK(symbiote_add_merged_interval(ivs, &niv, 0x0000, 0x4000, PROT_READ | PROT_EXEC) == 0);
    CHECK(symbiote_add_merged_interval(ivs, &niv, 0x4000, 0x8000, PROT_READ) == 0);
    CHECK(symbiote_add_merged_interval(ivs, &niv, 0x4000, 0xc000, PROT_READ | PROT_WRITE) == 0);
    CHECK(symbiote_check_wx_collision(ivs, niv) == 0);

    /* Multi-way split overlap */
    symbiote_page_iv_t ov[64];
    uint32_t nov = 0;
    CHECK(symbiote_add_merged_interval(ov, &nov, 0x0000, 0x8000, PROT_READ) == 0);
    CHECK(symbiote_add_merged_interval(ov, &nov, 0x4000, 0xc000, PROT_WRITE) == 0);
    CHECK(symbiote_add_merged_interval(ov, &nov, 0x2000, 0xa000, PROT_EXEC) == 0);
    /* [0x4000..0x8000) has READ|WRITE|EXEC -> W^X collision detected! */
    CHECK(symbiote_check_wx_collision(ov, nov) == 1);

    /* 2. Synthetic ELF64 BTI detection & 16 KB clean map */
    uint8_t elf[32768];
    build_synthetic_elf(elf, sizeof(elf), 0x0000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL, 1);
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    CHECK(symbiote_elf_has_bti(elf, eh, ph) == 1);

    uintptr_t load_base = 0;
    Elf64_Addr mapped_phdr = 0;
    int needs_4k = 0;
    uintptr_t entry = symbiote_map_elf(elf, 16384ULL, 0, &load_base, &mapped_phdr, &needs_4k);
    CHECK(entry != 0);
    CHECK(needs_4k == 0);
    CHECK(load_base != 0);
    CHECK(mapped_phdr != 0);
    CHECK(munmap((void *)load_base, 32768U) == 0);

    /* 3. Legacy 4 KB-aligned ELF with PF_R|PF_X [0..4096) + PF_R|PF_W [4096..8192) */
    build_synthetic_elf(elf, sizeof(elf), 0x0000ULL, 0x1000ULL, 0x1000ULL, 0x1000ULL, 0);
    CHECK(symbiote_elf_has_bti(elf, eh, ph) == 0);

    needs_4k = 0;
    entry = symbiote_map_elf(elf, 16384ULL, 0, &load_base, &mapped_phdr, &needs_4k);
    CHECK(entry == 0);
    CHECK(needs_4k == 1); /* Must trigger transparent 4KB UML fallback! */

    /* Same legacy ELF succeeds cleanly when page_sz == 4096 */
    needs_4k = 0;
    entry = symbiote_map_elf(elf, 4096ULL, 0, &load_base, &mapped_phdr, &needs_4k);
    CHECK(entry != 0);
    CHECK(needs_4k == 0);
    CHECK(munmap((void *)load_base, 8192U) == 0);

    printf("  -> OK\n");
}

static void test_splash_audio_and_runner(void) {
    printf("[test] Testing splash bridge, 64KB SPSC AAudio ring, and native_runner_hostd...\n");

    /* 1. Splash lifecycle & ADPF render TID */
    jlong sh = Java_dev_substrate_debian_SubstrateApp_nativeSplashAttachSurface(NULL, NULL, NULL, 1080, 2400, 120, 0);
    CHECK(sh != 0);
    jint rtid = Java_dev_substrate_debian_SubstrateApp_nativeSplashGetRenderTid(NULL, NULL, sh);
    CHECK(rtid > 0);
    Java_dev_substrate_debian_SubstrateApp_nativeSplashToggleConsole(NULL, NULL, sh);
    Java_dev_substrate_debian_SubstrateApp_nativeSplashSetStage(NULL, NULL, sh, 2, NULL);
    Java_dev_substrate_debian_SubstrateApp_nativeSplashSetStage(NULL, NULL, sh, 5, NULL);
    Java_dev_substrate_debian_SubstrateApp_nativeSplashDetachSurface(NULL, NULL, sh);

    /* 2. AAudio 64KB SPSC ringbuffer wraparound & JNI lifecycle */
    int shm_fd = memfd_create("test-audio-ring", MFD_CLOEXEC);
    CHECK(shm_fd >= 0);
    CHECK(ftruncate(shm_fd, SUBSTRATE_AUDIO_SHM_BYTES) == 0);
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(efd >= 0);

    substrate_audio_ring_t *ring = mmap(NULL, SUBSTRATE_AUDIO_SHM_BYTES, PROT_READ | PROT_WRITE,
                                        MAP_SHARED, shm_fd, 0);
    CHECK(ring != MAP_FAILED);
    ring->magic = SUBSTRATE_AUDIO_MAGIC;
    ring->version = 1U;
    ring->sample_rate_hz = 48000U;
    ring->channels = 2U;
    atomic_store_explicit(&ring->quantum_frames, 256U, memory_order_release);

    /* Write near-wraparound and read back across boundary */
    atomic_store_explicit(&ring->write_frames, SUBSTRATE_AUDIO_RING_FRAMES - 10U, memory_order_relaxed);
    atomic_store_explicit(&ring->read_frames, SUBSTRATE_AUDIO_RING_FRAMES - 10U, memory_order_relaxed);
    for (uint32_t f = 0; f < 32U; f++) {
        uint32_t slot = (uint32_t)((SUBSTRATE_AUDIO_RING_FRAMES - 10U + f) % SUBSTRATE_AUDIO_RING_FRAMES);
        ring->samples[slot * 2U + 0U] = (int16_t)(1000 + f);
        ring->samples[slot * 2U + 1U] = (int16_t)(-1000 - f);
    }
    atomic_store_explicit(&ring->write_frames, SUBSTRATE_AUDIO_RING_FRAMES + 22U, memory_order_release);

    int16_t pcm[64];
    uint32_t got = substrate_audio_read_ring(ring, pcm, 32U);
    CHECK(got == 32U);
    for (uint32_t f = 0; f < 32U; f++) {
        CHECK(pcm[f * 2U + 0U] == (int16_t)(1000 + f));
        CHECK(pcm[f * 2U + 1U] == (int16_t)(-1000 - f));
    }
    /* Underrun test */
    got = substrate_audio_read_ring(ring, pcm, 8U);
    CHECK(got == 0U);
    CHECK(pcm[0] == 0 && pcm[15] == 0);
    CHECK(atomic_load_explicit(&ring->consumer_xruns, memory_order_relaxed) == 1ULL);
    munmap(ring, SUBSTRATE_AUDIO_SHM_BYTES);

    jlong ah = Java_dev_substrate_debian_SubstrateApp_nativeAudioStartBridge(NULL, NULL, shm_fd, efd, 48000, 256);
    CHECK(ah != 0);
    CHECK(Java_dev_substrate_debian_SubstrateApp_nativeAudioGetCallbackTid(NULL, NULL, ah) > 0);
    Java_dev_substrate_debian_SubstrateApp_nativeAudioStopBridge(NULL, NULL, ah);

    /* 3. native_runner_hostd VFS path rewrite, syscall translation, BLAKE3 cache & daemon */
    char outp[512];
    CHECK(substrate_rewrite_guest_path("/data/rootfs", "/etc/passwd", outp, sizeof(outp)) == 1);
    CHECK(strcmp(outp, "/data/rootfs/etc/passwd") == 0);
    CHECK(substrate_rewrite_guest_path("/data/rootfs", "/android/system/info.json", outp, sizeof(outp)) == 0);
    CHECK(strcmp(outp, "/android/system/info.json") == 0);

    long tnr = 0;
    int terr = 0;
#ifdef __x86_64__
    CHECK(substrate_translate_blocked_syscall(334L /* rseq */, &tnr, &terr) == 1 && terr == ENOSYS);
    CHECK(substrate_translate_blocked_syscall(439L /* faccessat2 */, &tnr, &terr) == 2 && tnr == 269L);
    CHECK(substrate_translate_blocked_syscall(437L /* openat2 */, &tnr, &terr) == 2 && tnr == 257L);
#endif
    CHECK(substrate_translate_blocked_syscall(449L /* futex_waitv */, &tnr, &terr) == 1 && terr == ENOSYS);
    CHECK(substrate_translate_blocked_syscall(436L /* close_range */, &tnr, &terr) == 1 && terr == ENOSYS);
    CHECK(substrate_translate_blocked_syscall(425L /* io_uring_setup */, &tnr, &terr) == 1 && terr == ENOSYS);

    char rdir[] = "/tmp/test-runner-XXXXXX";
    CHECK(mkdtemp(rdir) != NULL);
    char rsock[256], rcache[256], cached[512];
    snprintf(rsock, sizeof(rsock), "%s/native-runner.sock", rdir);
    snprintf(rcache, sizeof(rcache), "%s/cache", rdir);
    mkdir(rcache, 0755);

    CHECK(substrate_cache_elf_blake3("/bin/true", rcache, cached, sizeof(cached)) == 0);
    struct stat st;
    CHECK(stat(cached, &st) == 0);
    CHECK((st.st_mode & 0777) == 0555);

    CHECK(substrate_runner_start_daemon(rsock, rcache, 20) == 0);
    CHECK(substrate_runner_get_max_concurrency() == 20);
    CHECK(strcmp(substrate_runner_get_sock_path(), rsock) == 0);

    /* Live SCM_RIGHTS fd 0/1/2 exec test (/bin/cat) */
    {
        int p_in[2], p_out[2], p_err[2];
        CHECK(pipe(p_in) == 0 && pipe(p_out) == 0 && pipe(p_err) == 0);
        const char *msg_in = "SUBSTRATE_SCM_RIGHTS_OK\n";
        CHECK(write(p_in[1], msg_in, strlen(msg_in)) == (ssize_t)strlen(msg_in));
        close(p_in[1]);

        int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(cfd >= 0);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        size_t rlen = strlen(rsock);
        CHECK(rlen < sizeof(addr.sun_path));
        memcpy(addr.sun_path, rsock, rlen + 1U);
        CHECK(connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

        struct {
            uint32_t magic, cmd;
            int32_t  target_pid, sig_or_cols, rows;
            uint32_t affinity_mask;
            char     exe[512];
            char     sysroot[512];
            char     arg_str[1024];
            uint32_t arg_bytes;
        } req;
        memset(&req, 0, sizeof(req));
        req.magic = 0x534E524EU;
        req.cmd = 1U;
        snprintf(req.exe, sizeof(req.exe), "/bin/cat");

        int send_fds[3] = { p_in[0], p_out[1], p_err[1] };
        char cbuf[CMSG_SPACE(sizeof(send_fds))];
        struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cbuf;
        mh.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(send_fds));
        memcpy(CMSG_DATA(cm), send_fds, sizeof(send_fds));
        CHECK(sendmsg(cfd, &mh, 0) == (ssize_t)sizeof(req));

        close(p_in[0]); close(p_out[1]); close(p_err[1]);
        int exit_rc = -1;
        CHECK(read(cfd, &exit_rc, sizeof(exit_rc)) == (ssize_t)sizeof(exit_rc));
        CHECK(exit_rc == 0);
        close(cfd);

        char outbuf[64] = {0};
        ssize_t nread = read(p_out[0], outbuf, sizeof(outbuf) - 1U);
        CHECK(nread == (ssize_t)strlen(msg_in));
        CHECK(strcmp(outbuf, msg_in) == 0);
        close(p_out[0]); close(p_err[0]);
    }
    /* Live async launch (cmd=4), JOB_INFO (cmd=5), SETAFFINITY (cmd=6) & NUL-safe arg_str (/bin/echo) */
    {
        int p_in[2], p_out[2], p_err[2];
        CHECK(pipe(p_in) == 0 && pipe(p_out) == 0 && pipe(p_err) == 0);
        close(p_in[1]);

        int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(cfd >= 0);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, rsock, strlen(rsock) + 1U);
        CHECK(connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

        struct {
            uint32_t magic, cmd;
            int32_t  target_pid, sig_or_cols, rows;
            uint32_t affinity_mask;
            char     exe[512];
            char     sysroot[512];
            char     arg_str[1024];
            uint32_t arg_bytes;
        } req;
        memset(&req, 0, sizeof(req));
        req.magic = 0x534E524EU;
        req.cmd = 4U; /* START_ASYNC */
        req.affinity_mask = 0x1U;
        snprintf(req.exe, sizeof(req.exe), "/bin/echo");
        memcpy(req.arg_str, "hello\0world\0", 12);
        req.arg_bytes = 12U;

        int send_fds[3] = { p_in[0], p_out[1], p_err[1] };
        char cbuf[CMSG_SPACE(sizeof(send_fds))];
        struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cbuf;
        mh.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(send_fds));
        memcpy(CMSG_DATA(cm), send_fds, sizeof(send_fds));
        CHECK(sendmsg(cfd, &mh, 0) == (ssize_t)sizeof(req));

        close(p_in[0]); close(p_out[1]); close(p_err[1]);
        int32_t async_pid = 0;
        CHECK(read(cfd, &async_pid, sizeof(async_pid)) == (ssize_t)sizeof(async_pid));
        CHECK(async_pid > 0);
        close(cfd);

        char outbuf[64] = {0};
        ssize_t nread = read(p_out[0], outbuf, sizeof(outbuf) - 1U);
        CHECK(nread == 12);
        CHECK(strcmp(outbuf, "hello world\n") == 0);
        close(p_out[0]); close(p_err[0]);

        /* Query JOB_INFO (cmd=5) after completion */
        usleep(30000);
        int qfd = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(qfd >= 0);
        CHECK(connect(qfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        memset(&req, 0, sizeof(req));
        req.magic = 0x534E524EU;
        req.cmd = 5U;
        req.target_pid = async_pid;
        CHECK(write(qfd, &req, sizeof(req)) == (ssize_t)sizeof(req));
        char jbuf[256] = {0};
        ssize_t jn = read(qfd, jbuf, sizeof(jbuf) - 1U);
        CHECK(jn > 0 && strstr(jbuf, "\"exit_code\":0") != NULL);
        close(qfd);

        char echo_cached[512];
        if (substrate_cache_elf_blake3("/bin/echo", rcache, echo_cached, sizeof(echo_cached)) == 0) {
            unlink(echo_cached);
        }
    }
    substrate_runner_stop_daemon();

    /* Also verify passing substrate-control.sock derives substrate-native-runner.sock without clobbering */
    char csock[256], nsock[256];
    snprintf(csock, sizeof(csock), "%s/substrate-control.sock", rdir);
    snprintf(nsock, sizeof(nsock), "%s/substrate-native-runner.sock", rdir);
    CHECK(substrate_runner_start_daemon(csock, rcache, 20) == 0);
    CHECK(strcmp(substrate_runner_get_sock_path(), nsock) == 0);
    substrate_runner_stop_daemon();

    char cat_cached[512];
    if (substrate_cache_elf_blake3("/bin/cat", rcache, cat_cached, sizeof(cat_cached)) == 0) {
        unlink(cat_cached);
    }
    unlink(cached);
    rmdir(rcache);
    rmdir(rdir);
    printf("  -> OK\n");
}

int main(void) {
    test_hash_and_kdf_vectors();
    test_subpqc02_and_pqc_tool();
    test_luks2_kdf_and_backoff();
    test_symbiote_loader();
    test_splash_audio_and_runner();
    printf("ALL crypto-hostc UNIT TESTS PASSED!\n");
    return 0;
}
