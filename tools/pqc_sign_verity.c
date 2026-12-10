#define _POSIX_C_SOURCE 200809L
#include "substrate_pqc.h"
#include "crypto/substrate_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void zero_mem(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int parse_hex(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || strlen(hex) != out_len * 2U) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned int b = 0;
        char c1 = hex[2U * i];
        char c2 = hex[2U * i + 1U];
        int hi = (c1 >= '0' && c1 <= '9') ? (c1 - '0') :
                 (c1 >= 'a' && c1 <= 'f') ? (c1 - 'a' + 10) :
                 (c1 >= 'A' && c1 <= 'F') ? (c1 - 'A' + 10) : -1;
        int lo = (c2 >= '0' && c2 <= '9') ? (c2 - '0') :
                 (c2 >= 'a' && c2 <= 'f') ? (c2 - 'a' + 10) :
                 (c2 >= 'A' && c2 <= 'F') ? (c2 - 'A' + 10) : -1;
        if (hi < 0 || lo < 0) return -1;
        b = (unsigned int)((hi << 4) | lo);
        out[i] = (uint8_t)b;
    }
    return 0;
}

static int read_exact_file(const char *path, uint8_t *buf, size_t exact_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < exact_len) {
        ssize_t n = read(fd, buf + off, exact_len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        off += (size_t)n;
    }
    uint8_t extra;
    ssize_t tail = read(fd, &extra, 1);
    close(fd);
    if (tail > 0) return -EFBIG;
    return 0;
}

static int write_file_mode(const char *path, const uint8_t *buf, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    (void)fchmod(fd, mode);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0) return -errno;
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s --keygen --mldsa-pk <pk> --mldsa-sk <sk> --slhdsa-pk <pk> --slhdsa-sk <sk>\n"
        "  %s --sqsh <file> --data-bytes <N> --hash-offset <N> --verity-root <hex64>\n"
        "     --initramfs <cpio.zst> --mldsa-sk <sk> --slhdsa-sk <sk> --out <subpqc02> [--epoch <utc>]\n"
        "  %s --verify --manifest <subpqc02> --initramfs <cpio.zst> --mldsa-pk <pk> --slhdsa-pk <pk>\n"
        "     [--min-epoch <utc>] [--sqsh <file>]\n",
        prog, prog, prog);
}

int main(int argc, char **argv) {
    int mode_keygen = 0;
    int mode_verify = 0;
    const char *mldsa_pk_path = NULL;
    const char *mldsa_sk_path = NULL;
    const char *slhdsa_pk_path = NULL;
    const char *slhdsa_sk_path = NULL;
    const char *sqsh_path = NULL;
    const char *initramfs_path = NULL;
    const char *verity_root_hex = NULL;
    const char *out_path = NULL;
    const char *manifest_path = NULL;
    uint64_t data_bytes = 0;
    uint64_t hash_offset = 0;
    uint64_t epoch_utc = 0;
    uint64_t min_epoch_utc = 0;
    int have_data_bytes = 0;
    int have_hash_offset = 0;
    int have_epoch = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--keygen") == 0) {
            mode_keygen = 1;
        } else if (strcmp(argv[i], "--verify") == 0) {
            mode_verify = 1;
        } else if (strcmp(argv[i], "--mldsa-pk") == 0 && i + 1 < argc) {
            mldsa_pk_path = argv[++i];
        } else if (strcmp(argv[i], "--mldsa-sk") == 0 && i + 1 < argc) {
            mldsa_sk_path = argv[++i];
        } else if (strcmp(argv[i], "--slhdsa-pk") == 0 && i + 1 < argc) {
            slhdsa_pk_path = argv[++i];
        } else if (strcmp(argv[i], "--slhdsa-sk") == 0 && i + 1 < argc) {
            slhdsa_sk_path = argv[++i];
        } else if (strcmp(argv[i], "--sqsh") == 0 && i + 1 < argc) {
            sqsh_path = argv[++i];
        } else if (strcmp(argv[i], "--data-bytes") == 0 && i + 1 < argc) {
            data_bytes = strtoull(argv[++i], NULL, 0);
            have_data_bytes = 1;
        } else if (strcmp(argv[i], "--hash-offset") == 0 && i + 1 < argc) {
            hash_offset = strtoull(argv[++i], NULL, 0);
            have_hash_offset = 1;
        } else if (strcmp(argv[i], "--verity-root") == 0 && i + 1 < argc) {
            verity_root_hex = argv[++i];
        } else if (strcmp(argv[i], "--initramfs") == 0 && i + 1 < argc) {
            initramfs_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
            manifest_path = argv[++i];
        } else if (strcmp(argv[i], "--epoch") == 0 && i + 1 < argc) {
            epoch_utc = strtoull(argv[++i], NULL, 0);
            have_epoch = 1;
        } else if (strcmp(argv[i], "--min-epoch") == 0 && i + 1 < argc) {
            min_epoch_utc = strtoull(argv[++i], NULL, 0);
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    if (mode_keygen) {
        if (!mldsa_pk_path || !mldsa_sk_path || !slhdsa_pk_path || !slhdsa_sk_path) {
            print_usage(argv[0]);
            return 2;
        }
        uint8_t mldsa_pk[MLDSA87_PK_BYTES];
        uint8_t mldsa_sk[MLDSA87_SK_BYTES];
        uint8_t slh_pk[SLHDSA_SHAKE256S_PK_BYTES];
        uint8_t slh_sk[SLHDSA_SHAKE256S_SK_BYTES];

        if (mldsa87_keygen(mldsa_pk, mldsa_sk) != 0) {
            fprintf(stderr, "FATAL: mldsa87_keygen failed\n");
            zero_mem(mldsa_sk, sizeof(mldsa_sk));
            return 1;
        }
        if (slh_dsa_shake_256s_keygen(slh_pk, slh_sk) != 0) {
            fprintf(stderr, "FATAL: slh_dsa_shake_256s_keygen failed\n");
            zero_mem(mldsa_sk, sizeof(mldsa_sk));
            zero_mem(slh_sk, sizeof(slh_sk));
            return 1;
        }

        int rc = 0;
        if (write_file_mode(mldsa_pk_path, mldsa_pk, sizeof(mldsa_pk), 0644) != 0 ||
            write_file_mode(mldsa_sk_path, mldsa_sk, sizeof(mldsa_sk), 0600) != 0 ||
            write_file_mode(slhdsa_pk_path, slh_pk, sizeof(slh_pk), 0644) != 0 ||
            write_file_mode(slhdsa_sk_path, slh_sk, sizeof(slh_sk), 0600) != 0) {
            fprintf(stderr, "FATAL: failed writing key files\n");
            rc = 1;
        }

        zero_mem(mldsa_sk, sizeof(mldsa_sk));
        zero_mem(slh_sk, sizeof(slh_sk));
        return rc;
    }

    if (mode_verify) {
        if (!manifest_path || !initramfs_path || !mldsa_pk_path || !slhdsa_pk_path) {
            print_usage(argv[0]);
            return 2;
        }
        substrate_pqc_verity_manifest_t mf;
        uint8_t mldsa_pk[MLDSA87_PK_BYTES];
        uint8_t slh_pk[SLHDSA_SHAKE256S_PK_BYTES];
        uint8_t init_sha3[64];

        if (read_exact_file(manifest_path, (uint8_t *)&mf, sizeof(mf)) != 0 ||
            read_exact_file(mldsa_pk_path, mldsa_pk, sizeof(mldsa_pk)) != 0 ||
            read_exact_file(slhdsa_pk_path, slh_pk, sizeof(slh_pk)) != 0 ||
            substrate_sha3_512_file(initramfs_path, init_sha3) != 0) {
            fprintf(stderr, "FATAL: failed reading verify inputs\n");
            return 1;
        }

        if (memcmp(mf.magic, "SUBPQC02", 8) != 0) {
            fprintf(stderr, "VERIFY FAIL (-1): bad magic\n");
            return 1;
        }
        if (mf.build_epoch_utc < min_epoch_utc) {
            fprintf(stderr, "VERIFY FAIL (-2): rollback epoch\n");
            return 1;
        }
        if ((mf.data_bytes & 4095ULL) != 0ULL || mf.verity_hash_offset < mf.data_bytes) {
            fprintf(stderr, "VERIFY FAIL (-3): invalid block geometry\n");
            return 1;
        }
        size_t body_len = offsetof(substrate_pqc_verity_manifest_t, sig_mldsa87);
        const uint8_t *ctx = (const uint8_t *)SUBPQC_BOOT_CTX;
        size_t ctx_len = sizeof(SUBPQC_BOOT_CTX) - 1U;
        if (mldsa87_verify_ctx(mf.sig_mldsa87, MLDSA87_SIG_BYTES,
                               (const uint8_t *)&mf, body_len, ctx, ctx_len, mldsa_pk) != 0 ||
            slh_dsa_shake_256s_verify_ctx(mf.sig_slhdsa, SLHDSA_SHAKE256S_SIG_BYTES,
                                          (const uint8_t *)&mf, body_len, ctx, ctx_len, slh_pk) != 0) {
            fprintf(stderr, "VERIFY FAIL (-4): signature verification failed\n");
            return 1;
        }
        if (memcmp(init_sha3, mf.initramfs_sha3_512, 64) != 0) {
            fprintf(stderr, "VERIFY FAIL (-5): initramfs SHA3-512 mismatch\n");
            return 1;
        }
        if (sqsh_path) {
            uint8_t b3[32];
            if (substrate_blake3_file(sqsh_path, mf.data_bytes, b3) != 0 ||
                memcmp(b3, mf.install_blake3_root, 32) != 0) {
                fprintf(stderr, "VERIFY FAIL: sqsh BLAKE3 root mismatch\n");
                return 1;
            }
        }
        printf("SUBPQC02 VERIFIED OK (epoch=%llu data_bytes=%llu)\n",
               (unsigned long long)mf.build_epoch_utc,
               (unsigned long long)mf.data_bytes);
        return 0;
    }

    if (!sqsh_path || !have_data_bytes || !have_hash_offset || !verity_root_hex ||
        !initramfs_path || !mldsa_sk_path || !slhdsa_sk_path || !out_path) {
        print_usage(argv[0]);
        return 2;
    }

    if ((data_bytes & 4095ULL) != 0ULL || hash_offset < data_bytes) {
        fprintf(stderr, "FATAL: invalid --data-bytes / --hash-offset alignment\n");
        return 1;
    }

    substrate_pqc_verity_manifest_t mf;
    memset(&mf, 0, sizeof(mf));
    memcpy(mf.magic, "SUBPQC02", 8U);

    if (!have_epoch) {
        const char *sde = getenv("SOURCE_DATE_EPOCH");
        epoch_utc = (sde && *sde) ? strtoull(sde, NULL, 10) : (uint64_t)time(NULL);
    }
    mf.build_epoch_utc = epoch_utc;
    mf.data_bytes = data_bytes;
    mf.verity_hash_offset = hash_offset;

    if (parse_hex(verity_root_hex, mf.dm_verity_sha256_root, 32U) != 0) {
        fprintf(stderr, "FATAL: --verity-root must be 64 hex chars\n");
        return 1;
    }

    if (substrate_blake3_file(sqsh_path, data_bytes, mf.install_blake3_root) != 0) {
        fprintf(stderr, "FATAL: failed computing BLAKE3 over %s (%llu bytes)\n",
                sqsh_path, (unsigned long long)data_bytes);
        return 1;
    }

    if (substrate_sha3_512_file(initramfs_path, mf.initramfs_sha3_512) != 0) {
        fprintf(stderr, "FATAL: failed computing SHA3-512 over %s\n", initramfs_path);
        return 1;
    }

    uint8_t mldsa_sk[MLDSA87_SK_BYTES];
    uint8_t slh_sk[SLHDSA_SHAKE256S_SK_BYTES];
    if (read_exact_file(mldsa_sk_path, mldsa_sk, sizeof(mldsa_sk)) != 0 ||
        read_exact_file(slhdsa_sk_path, slh_sk, sizeof(slh_sk)) != 0) {
        fprintf(stderr, "FATAL: failed reading private keys\n");
        zero_mem(mldsa_sk, sizeof(mldsa_sk));
        zero_mem(slh_sk, sizeof(slh_sk));
        return 1;
    }

    const size_t body_len = offsetof(substrate_pqc_verity_manifest_t, sig_mldsa87);
    const uint8_t *ctx = (const uint8_t *)SUBPQC_BOOT_CTX;
    const size_t ctx_len = sizeof(SUBPQC_BOOT_CTX) - 1U;
    size_t ml_siglen = 0, slh_siglen = 0;

    if (mldsa87_sign_ctx(mf.sig_mldsa87, &ml_siglen, (const uint8_t *)&mf, body_len,
                         ctx, ctx_len, mldsa_sk) != 0 ||
        ml_siglen != MLDSA87_SIG_BYTES) {
        fprintf(stderr, "FATAL: ML-DSA-87 signing failed\n");
        zero_mem(mldsa_sk, sizeof(mldsa_sk));
        zero_mem(slh_sk, sizeof(slh_sk));
        return 1;
    }

    if (slh_dsa_shake_256s_sign_ctx(mf.sig_slhdsa, &slh_siglen, (const uint8_t *)&mf, body_len,
                                    ctx, ctx_len, slh_sk) != 0 ||
        slh_siglen != SLHDSA_SHAKE256S_SIG_BYTES) {
        fprintf(stderr, "FATAL: SLH-DSA-SHAKE-256s signing failed\n");
        zero_mem(mldsa_sk, sizeof(mldsa_sk));
        zero_mem(slh_sk, sizeof(slh_sk));
        return 1;
    }

    zero_mem(mldsa_sk, sizeof(mldsa_sk));
    zero_mem(slh_sk, sizeof(slh_sk));

    if (write_file_mode(out_path, (const uint8_t *)&mf, sizeof(mf), 0644) != 0) {
        fprintf(stderr, "FATAL: failed writing manifest %s\n", out_path);
        return 1;
    }
    return 0;
}
