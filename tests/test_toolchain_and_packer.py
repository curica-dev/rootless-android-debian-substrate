#!/usr/bin/env python3
"""Comprehensive test suite for the toolchain slice (pack_align16, verify_elf_tls64,
SignApkHybrid v2/v3/v3.1/v3.2, zipalign -P 16, gen_qr.sh, and .toolchain integrity).
"""
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TC = os.path.join(ROOT_DIR, ".toolchain")


def find_jdk24_plus() -> str:
    candidates = []
    if os.environ.get("JAVA_HOME"):
        candidates.append(os.environ["JAVA_HOME"])
    candidates.extend([
        "/usr/lib/jvm/java-25-openjdk-amd64",
        "/usr/lib/jvm/java-24-openjdk-amd64",
        "/usr/lib/jvm/default-java",
    ])
    if os.path.isdir("/usr/lib/jvm"):
        for entry in sorted(os.listdir("/usr/lib/jvm"), reverse=True):
            candidates.append(os.path.join("/usr/lib/jvm", entry))
    for home in candidates:
        java_bin = os.path.join(home, "bin", "java")
        javac_bin = os.path.join(home, "bin", "javac")
        if not (os.path.isfile(java_bin) and os.path.isfile(javac_bin)):
            continue
        out = subprocess.check_output([java_bin, "-version"], stderr=subprocess.STDOUT, text=True)
        for line in out.splitlines():
            if "version" in line:
                ver_str = line.split('"')[1]
                parts = ver_str.split(".")
                major = int(parts[1]) if parts[0] == "1" and len(parts) > 1 else int(parts[0])
                if major >= 24:
                    return home
                break
    raise RuntimeError("JDK 24+ not found")


def build_minimal_elf64(
    machine: int = 183,
    load_align: int = 16384,
    vaddr: int = 0x10000,
    offset: int = 0x10000,
    tls_align: int | None = None,
    tls_vaddr: int = 0x10040,
    stack_exec: bool = False,
) -> bytes:
    """Construct a minimal ELF64 binary for negative/positive header alignment tests."""
    phdrs = [
        # PT_LOAD (1), PF_R|PF_X (5)
        struct.pack("<IIQQQQQQ", 1, 5, offset, vaddr, vaddr, 0x200, 0x200, load_align),
    ]
    if tls_align is not None:
        # PT_TLS (7), PF_R (4)
        phdrs.append(
            struct.pack("<IIQQQQQQ", 7, 4, 0x200, tls_vaddr, tls_vaddr, 16, 16, tls_align)
        )
    if stack_exec:
        # PT_GNU_STACK with PF_X
        phdrs.append(struct.pack("<IIQQQQQQ", 0x6474E551, 7, 0, 0, 0, 0, 0, 16))

    e_phoff = 64
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        machine,
        1,
        0,
        e_phoff,
        0,
        0,
        64,
        56,
        len(phdrs),
        64,
        0,
        0,
    )
    return ehdr + b"".join(phdrs) + b"\x00" * 1024


class ToolchainAndPackerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.jdk_home = find_jdk24_plus()
        cls.java = os.path.join(cls.jdk_home, "bin", "java")
        cls.javac = os.path.join(cls.jdk_home, "bin", "javac")
        cls.keytool = os.path.join(cls.jdk_home, "bin", "keytool")
        cls.zig = os.path.join(TC, "bin", "zig")
        cls.aapt2 = os.path.join(TC, "bin", "aapt2")
        cls.zipalign = os.path.join(TC, "bin", "zipalign")
        cls.r8_jar = os.path.join(TC, "jars", "r8.jar")
        cls.apksig_jar = os.path.join(TC, "jars", "apksig.jar")
        cls.hidden_jar = os.path.join(TC, "jars", "android-37-hidden.jar")

    def test_01_substrate_toml_matches_spec(self) -> None:
        toml_path = os.path.join(ROOT_DIR, "substrate.toml")
        with open(toml_path, "rb") as f:
            cfg = tomllib.load(f)
        self.assertEqual(cfg["project"]["app_id"], "dev.substrate.debian")
        self.assertEqual(cfg["project"]["version_name"], "1.0.0")
        self.assertEqual(cfg["project"]["version_code"], 10000)
        self.assertEqual(cfg["project"]["min_sdk"], 28)
        self.assertEqual(cfg["project"]["target_sdk"], 37)

        self.assertEqual(cfg["toolchain"]["zig_version"], "0.17.1")
        self.assertEqual(
            cfg["toolchain"]["zig_minisign_pk"],
            "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U",
        )
        self.assertEqual(cfg["toolchain"]["ndk_release"], "r29")
        self.assertEqual(cfg["toolchain"]["ndk_api_level"], 28)
        self.assertEqual(cfg["toolchain"]["aapt2_version"], "9.5.1-16666295")
        self.assertEqual(cfg["toolchain"]["r8_version"], "9.3.28")
        self.assertEqual(cfg["toolchain"]["apksig_version"], "9.5.0")
        self.assertEqual(cfg["toolchain"]["min_jdk_major"], 24)
        self.assertEqual(cfg["toolchain"]["linux_um_ver"], "7.3.8")
        self.assertEqual(cfg["toolchain"]["debian_suite"], "trixie")

        self.assertEqual(cfg["crypto"]["pqc"]["manifest_format"], "SUBPQC02")
        self.assertEqual(
            cfg["crypto"]["pqc"]["boot_domain_ctx"],
            "SUBSTRATE-MD-1.0-BOOT-MANIFEST-V1",
        )
        self.assertEqual(cfg["crypto"]["pqc"]["verity_block_bytes"], 4096)
        self.assertEqual(cfg["crypto"]["pqc"]["apk_v32_block_id"], "0x70e1c89f")
        self.assertEqual(cfg["crypto"]["pqc"]["max_keystore_aliases"], 16)

        self.assertEqual(cfg["governance"]["uml_vcpus_low_ram"], 2)
        self.assertEqual(cfg["governance"]["uml_vcpus_standard"], 4)
        self.assertAlmostEqual(cfg["governance"]["host_headroom_ratio"], 0.92)
        self.assertAlmostEqual(cfg["governance"]["per_app_max_ratio"], 0.65)
        self.assertEqual(cfg["governance"]["max_native_no_adb"], 20)
        self.assertEqual(cfg["governance"]["psi_stage1_some_us"], 50000)
        self.assertEqual(cfg["governance"]["psi_stage2_some_us"], 150000)
        self.assertEqual(cfg["governance"]["psi_stage3_full_us"], 80000)

    def test_02_toolchain_ready_and_keystores(self) -> None:
        self.assertTrue(os.path.isfile(os.path.join(TC, "READY")))
        for p in (
            self.zig,
            self.aapt2,
            self.zipalign,
            self.r8_jar,
            self.apksig_jar,
            self.hidden_jar,
            os.path.join(TC, "ndk-sysroot", "usr", "include", "jni.h"),
            os.path.join(TC, "ndk-sysroot", "usr", "lib", "aarch64-linux-android", "28", "libc.so"),
            os.path.join(
                TC,
                "ndk-sysroot",
                "usr",
                "lib",
                "aarch64-linux-android",
                "28",
                "libclang_rt.builtins-aarch64-android.a",
            ),
        ):
            self.assertTrue(os.path.exists(p), f"Missing toolchain artifact: {p}")

        zig_ver = subprocess.check_output([self.zig, "version"], text=True).strip()
        self.assertEqual(zig_ver, "0.17.1")

        # Verify hidden jar contains required @hide + API 37 classes
        with zipfile.ZipFile(self.hidden_jar, "r") as zf:
            names = set(zf.namelist())
        for cls in (
            "android/app/IActivityManager.class",
            "android/app/ActivityManagerNative.class",
            "android/view/IWindowManager.class",
            "android/net/wifi/IWifiManager.class",
            "android/net/IEthernetManager.class",
            "android/os/ServiceManager.class",
            "android/os/SystemProperties.class",
            "android/app/MemoryBudgetManager.class",
            "android/app/admin/DevicePolicyManager.class",
        ):
            self.assertIn(cls, names, f"Missing class in android-37-hidden.jar: {cls}")

        # Verify all 3 PKCS#12 keystores
        ks_expectations = [
            ("substrate_legacy_p384.p12", "legacy_k0", "EC"),
            ("substrate_hybrid_p384.p12", "hybrid_ec_k1", "EC"),
            ("substrate_hybrid_mldsa87.p12", "hybrid_pqc_k1", "ML-DSA-87"),
        ]
        for fname, alias, alg in ks_expectations:
            ks_path = os.path.join(TC, "keys", fname)
            self.assertTrue(os.path.isfile(ks_path))
            out = subprocess.check_output(
                [
                    self.keytool,
                    "-list",
                    "-v",
                    "-keystore",
                    ks_path,
                    "-storepass",
                    "substrate",
                    "-alias",
                    alias,
                ],
                text=True,
            )
            self.assertIn(alg, out)

    def test_03_verify_elf_tls64(self) -> None:
        verifier = os.path.join(ROOT_DIR, "tools", "verify_elf_tls64.py")
        sysroot = os.path.join(TC, "ndk-sysroot")
        ndk_lib = os.path.join(sysroot, "usr", "lib", "aarch64-linux-android", "28")

        with tempfile.TemporaryDirectory() as td:
            c_src = os.path.join(td, "sample.c")
            with open(c_src, "w", encoding="utf-8") as f:
                f.write(
                    "#include <stdint.h>\n"
                    "const uint64_t ro = 0x123456789abcdef0ULL;\n"
                    "uint64_t rw = 42;\n"
                    "uint64_t add_vals(uint64_t x) { return x + ro + rw; }\n"
                )
            obj = os.path.join(td, "sample.o")
            subprocess.run(
                [
                    self.zig,
                    "cc",
                    "-target",
                    "aarch64-linux-android.28",
                    "-fPIC",
                    "-O2",
                    "-isystem",
                    os.path.join(sysroot, "usr", "include"),
                    "-isystem",
                    os.path.join(sysroot, "usr", "include", "aarch64-linux-android"),
                    "-c",
                    c_src,
                    "-o",
                    obj,
                ],
                check=True,
            )
            so16k = os.path.join(td, "libok16k.so")
            subprocess.run(
                [
                    self.zig,
                    "ld.lld",
                    "-shared",
                    "-z",
                    "now",
                    "-z",
                    "relro",
                    "-z",
                    "noexecstack",
                    "-z",
                    "max-page-size=16384",
                    "-z",
                    "common-page-size=16384",
                    "-L",
                    ndk_lib,
                    os.path.join(ndk_lib, "crtbegin_so.o"),
                    obj,
                    os.path.join(ndk_lib, "libclang_rt.builtins-aarch64-android.a"),
                    "-lc",
                    os.path.join(ndk_lib, "crtend_so.o"),
                    "-o",
                    so16k,
                ],
                check=True,
            )
            subprocess.run([sys.executable, verifier, so16k], check=True)

            # Negative: 4 KB page size must fail
            so4k = os.path.join(td, "libbad4k.so")
            subprocess.run(
                [
                    self.zig,
                    "ld.lld",
                    "-shared",
                    "-z",
                    "max-page-size=4096",
                    "-z",
                    "common-page-size=4096",
                    obj,
                    "-o",
                    so4k,
                ],
                check=True,
            )
            res_bad4k = subprocess.run(
                [sys.executable, verifier, so4k], capture_output=True, text=True
            )
            self.assertNotEqual(res_bad4k.returncode, 0)

            # Synthetic PT_TLS 64B (pass) vs 4B (fail) vs bad arch vs exec stack
            tls_ok = os.path.join(td, "tls64.so")
            tls_bad = os.path.join(td, "tls4.so")
            exec_bad = os.path.join(td, "execstack.so")
            arch_bad = os.path.join(td, "x86.so")
            with open(tls_ok, "wb") as f:
                f.write(build_minimal_elf64(tls_align=64))
            with open(tls_bad, "wb") as f:
                f.write(build_minimal_elf64(tls_align=4))
            with open(exec_bad, "wb") as f:
                f.write(build_minimal_elf64(stack_exec=True))
            with open(arch_bad, "wb") as f:
                f.write(build_minimal_elf64(machine=62))

            subprocess.run([sys.executable, verifier, tls_ok], check=True)
            for bad_f in (tls_bad, exec_bad, arch_bad):
                r = subprocess.run([sys.executable, verifier, bad_f], capture_output=True)
                self.assertNotEqual(r.returncode, 0, f"Expected failure on {bad_f}")

    def test_04_pack_align16_sign_verify_and_gen_qr(self) -> None:
        packer = os.path.join(ROOT_DIR, "tools", "pack_align16.py")
        signer_java = os.path.join(ROOT_DIR, "tools", "SignApkHybrid.java")
        gen_qr = os.path.join(ROOT_DIR, "tools", "gen_qr.sh")

        with tempfile.TemporaryDirectory() as td:
            # Build real AndroidManifest.xml + resources.arsc using aapt2
            res_stage = os.path.join(td, "res")
            shutil.copytree(os.path.join(ROOT_DIR, "res", "drawable"), os.path.join(res_stage, "drawable"))
            shutil.copytree(os.path.join(ROOT_DIR, "res", "values"), os.path.join(res_stage, "values"))
            shutil.copytree(os.path.join(ROOT_DIR, "res", "values-v30"), os.path.join(res_stage, "values-v30"))
            shutil.copytree(os.path.join(ROOT_DIR, "res", "xml"), os.path.join(res_stage, "xml"))

            res_zip = os.path.join(td, "res.zip")
            base_apk = os.path.join(td, "base.apk")
            subprocess.run([self.aapt2, "compile", "--dir", res_stage, "-o", res_zip], check=True)
            subprocess.run(
                [
                    self.aapt2,
                    "link",
                    "-I",
                    self.hidden_jar,
                    "--manifest",
                    os.path.join(ROOT_DIR, "res", "AndroidManifest.xml"),
                    "--min-sdk-version",
                    "28",
                    "--target-sdk-version",
                    "37",
                    "--version-code",
                    "10000",
                    "--version-name",
                    "1.0.0",
                    "-o",
                    base_apk,
                    res_zip,
                ],
                check=True,
            )

            dex = os.path.join(td, "classes.dex")
            with open(dex, "wb") as f:
                f.write(b"dex\n035\x00" + b"\xaa" * 2048)

            lib_dir = os.path.join(td, "lib")
            os.makedirs(os.path.join(lib_dir, "arm64-v8a"))
            with open(os.path.join(lib_dir, "arm64-v8a", "libdummy.so"), "wb") as f:
                f.write(build_minimal_elf64())

            assets_dir = os.path.join(td, "assets")
            os.makedirs(assets_dir)
            with open(os.path.join(assets_dir, "base-debian.sqsh"), "wb") as f:
                f.write(b"hsqs" + b"\x11" * 4092)
            with open(os.path.join(assets_dir, "initramfs.cpio.zst"), "wb") as f:
                f.write(b"\x28\xb5\x2f\xfd" + b"\x22" * 512)
            with open(os.path.join(assets_dir, "base-debian.subpqc02"), "wb") as f:
                f.write(b"SUBPQC02" + b"\x33" * 4088)
            with open(os.path.join(assets_dir, "readme.txt"), "wb") as f:
                f.write(b"compressible text " * 20)

            # 1. Flash-frugal pack (compressed .so)
            frugal_apk = os.path.join(td, "frugal-unsigned.apk")
            subprocess.run(
                [
                    sys.executable,
                    packer,
                    "--base",
                    base_apk,
                    "--dex",
                    dex,
                    "--lib-dir",
                    lib_dir,
                    "--assets",
                    assets_dir,
                    "--out",
                    frugal_apk,
                ],
                check=True,
            )
            self._assert_zip_entry_props(frugal_apk, uncompressed_libs=False)
            subprocess.run([self.zipalign, "-c", "-P", "16", "-v", "4", frugal_apk], check=True)

            # 2. Uncompressed-libs pack (16 KB aligned .so)
            uncomp_apk = os.path.join(td, "uncomp-unsigned.apk")
            subprocess.run(
                [
                    sys.executable,
                    packer,
                    "--base",
                    base_apk,
                    "--dex",
                    dex,
                    "--lib-dir",
                    lib_dir,
                    "--assets",
                    assets_dir,
                    "--uncompressed-libs",
                    "--out",
                    uncomp_apk,
                ],
                check=True,
            )
            self._assert_zip_entry_props(uncomp_apk, uncompressed_libs=True)
            subprocess.run([self.zipalign, "-c", "-P", "16", "-v", "4", uncomp_apk], check=True)

            # 3. Compile SignApkHybrid.java, sign both APKs, verify with SignApkHybrid --verify & zipalign -c -P 16
            signer_cls = os.path.join(td, "signer-cls")
            os.makedirs(signer_cls)
            subprocess.run(
                [self.javac, "--release", "24", "-cp", self.apksig_jar, "-d", signer_cls, signer_java],
                check=True,
            )

            for unsigned, label in ((frugal_apk, "frugal"), (uncomp_apk, "uncomp")):
                signed = os.path.join(td, f"{label}-signed.apk")
                subprocess.run(
                    [
                        self.java,
                        "-cp",
                        f"{self.apksig_jar}:{signer_cls}",
                        "SignApkHybrid",
                        "--in",
                        unsigned,
                        "--out",
                        signed,
                        "--legacy-ks",
                        os.path.join(TC, "keys", "substrate_legacy_p384.p12"),
                        "--hybrid-ec-ks",
                        os.path.join(TC, "keys", "substrate_hybrid_p384.p12"),
                        "--hybrid-pqc-ks",
                        os.path.join(TC, "keys", "substrate_hybrid_mldsa87.p12"),
                    ],
                    check=True,
                )
                v_out = subprocess.check_output(
                    [
                        self.java,
                        "-cp",
                        f"{self.apksig_jar}:{signer_cls}",
                        "SignApkHybrid",
                        "--verify",
                        signed,
                    ],
                    text=True,
                )
                self.assertIn("v2=true", v_out)
                self.assertIn("v3=true", v_out)
                self.assertIn("v3.1=true", v_out)
                self.assertIn("v3.2(0x70e1c89f)=true", v_out)
                self.assertIn("pad4096=true", v_out)
                subprocess.run([self.zipalign, "-c", "-P", "16", "-v", "4", signed], check=True)

            # 4. Tamper tests on signed APK
            signed_frugal = os.path.join(td, "frugal-signed.apk")
            with open(signed_frugal, "rb") as f:
                signed_bytes = bytearray(f.read())

            # Tamper byte inside ZIP payload (near offset 100)
            tamper_zip = os.path.join(td, "tamper-zip.apk")
            b1 = bytearray(signed_bytes)
            b1[80] ^= 0x01
            with open(tamper_zip, "wb") as f:
                f.write(b1)
            r_tz = subprocess.run(
                [self.java, "-cp", f"{self.apksig_jar}:{signer_cls}", "SignApkHybrid", "--verify", tamper_zip],
                capture_output=True,
            )
            self.assertNotEqual(r_tz.returncode, 0)

            # Tamper byte inside 0x70e1c89f v3.2 block (near ML-DSA-87 signature)
            idx_magic = signed_bytes.rfind(b"APK Sig Block 42")
            self.assertGreater(idx_magic, 0)
            idx_v32 = signed_bytes.find(struct.pack("<I", 0x70E1C89F))
            self.assertGreater(idx_v32, 0)
            tamper_v32 = os.path.join(td, "tamper-v32.apk")
            b2 = bytearray(signed_bytes)
            b2[idx_v32 + 120] ^= 0x80
            with open(tamper_v32, "wb") as f:
                f.write(b2)
            r_tv = subprocess.run(
                [self.java, "-cp", f"{self.apksig_jar}:{signer_cls}", "SignApkHybrid", "--verify", tamper_v32],
                capture_output=True,
            )
            self.assertNotEqual(r_tv.returncode, 0)

            # 5. gen_qr.sh verification
            qr_png = os.path.join(td, "qr.png")
            qr_json = os.path.join(td, "qr.json")
            subprocess.run(
                [
                    gen_qr,
                    "--apk",
                    signed_frugal,
                    "--url",
                    "http://192.168.43.1:8080/mobile-debian.apk",
                    "--out-png",
                    qr_png,
                    "--out-json",
                    qr_json,
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            with open(qr_json, "r", encoding="utf-8") as f:
                qr_data = json.load(f)
            expected_b64 = (
                base64.urlsafe_b64encode(hashlib.sha256(bytes(signed_bytes)).digest())
                .rstrip(b"=")
                .decode("ascii")
            )
            self.assertEqual(len(qr_data), 6)
            self.assertEqual(
                qr_data["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"],
                "dev.substrate.debian/.engine.DpmAdmin",
            )
            self.assertEqual(
                qr_data["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"],
                "http://192.168.43.1:8080/mobile-debian.apk",
            )
            self.assertEqual(
                qr_data["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM"],
                expected_b64,
            )
            self.assertIs(qr_data["android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"], True)
            self.assertIs(qr_data["android.app.extra.PROVISIONING_ALLOW_OFFLINE"], True)
            self.assertIs(qr_data["android.app.extra.PROVISIONING_SKIP_ENCRYPTION"], False)

            with open(qr_png, "rb") as f:
                png_hdr = f.read(8)
            self.assertEqual(png_hdr, b"\x89PNG\r\n\x1a\n")

    def _assert_zip_entry_props(self, apk_path: str, uncompressed_libs: bool) -> None:
        with open(apk_path, "rb") as f:
            raw = f.read()
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                # Check data offset = header_offset + 30 + fname_len + extra_len
                lfh_off = info.header_offset
                fname_len, extra_len = struct.unpack_from("<HH", raw, lfh_off + 26)
                extra = raw[lfh_off + 30 + fname_len : lfh_off + 30 + fname_len + extra_len]
                data_off = lfh_off + 30 + fname_len + extra_len

                if info.filename in ("resources.arsc", "classes.dex"):
                    self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                    self.assertEqual(data_off % 4, 0, f"{info.filename} not 4B aligned")
                    if extra_len > 0:
                        self.assertEqual(struct.unpack_from("<H", extra, 0)[0], 0xD935)
                elif info.filename.startswith("lib/") and info.filename.endswith(".so"):
                    if uncompressed_libs:
                        self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                        self.assertEqual(data_off % 16384, 0, f"{info.filename} not 16KB aligned")
                        if extra_len > 0:
                            self.assertEqual(struct.unpack_from("<H", extra, 0)[0], 0xD935)
                    else:
                        self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                elif info.filename.endswith((".sqsh", ".zst", ".subpqc02")):
                    self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                    self.assertEqual(data_off % 4096, 0, f"{info.filename} not 4KB aligned")
                    if extra_len > 0:
                        self.assertEqual(struct.unpack_from("<H", extra, 0)[0], 0xD935)
                elif info.filename == "assets/readme.txt":
                    self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
