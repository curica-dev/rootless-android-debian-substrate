import com.android.apksig.ApkVerifier;
import com.android.apksig.KeyConfig;
import com.android.apksig.SigningCertificateLineage;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.internal.apk.ApkSigningBlockUtils;
import com.android.apksig.internal.apk.ContentDigestAlgorithm;
import com.android.apksig.internal.apk.SignatureAlgorithm;
import com.android.apksig.internal.apk.v2.V2SchemeSigner;
import com.android.apksig.internal.apk.v3.V3SchemeConstants;
import com.android.apksig.internal.apk.v3.V3SchemeSigner;
import com.android.apksig.internal.util.Pair;
import com.android.apksig.util.DataSink;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.android.apksig.util.RunnablesExecutor;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 3-Key Hybrid APK Signer & Verifier for SUBSTRATE-MD-1.0.
 *
 * Signs v2 (with v3 stripping protection) + v3 (API 28..32) + v3.1 (API 33+)
 * with legacy_k0, then embeds Android 17 Scheme v3.2 (0x70e1c89f) carrying
 * proof-of-rotation lineage (legacy_k0 -> hybrid_ec_k1 + hybrid_pqc_k1) and
 * dual signatures (SHA384withECDSA + ML-DSA-87), padded to 4096 B via 0x42726577.
 */
public final class SignApkHybrid {
    public static final int APK_SIGNATURE_SCHEME_V32_BLOCK_ID = 0x70e1c89f;
    private static final int V32_VERSION = 1;
    private static final int V32_MIN_SDK = 37;
    private static final byte[] PQC_ROTATION_DOMAIN =
            "SUBSTRATE-V32-PQC-ROTATION-V1".getBytes(StandardCharsets.UTF_8);

    private static final String DEFAULT_LEGACY_KS = ".toolchain/keys/substrate_legacy_p384.p12";
    private static final String DEFAULT_HYBRID_EC_KS = ".toolchain/keys/substrate_hybrid_p384.p12";
    private static final String DEFAULT_HYBRID_PQC_KS = ".toolchain/keys/substrate_hybrid_mldsa87.p12";
    private static final String DEFAULT_LEGACY_ALIAS = "legacy_k0";
    private static final String DEFAULT_HYBRID_EC_ALIAS = "hybrid_ec_k1";
    private static final String DEFAULT_HYBRID_PQC_ALIAS = "hybrid_pqc_k1";
    private static final String DEFAULT_PASS = "substrate";

    private record KeyMaterial(PrivateKey privateKey, X509Certificate certificate) {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printUsage();
            System.exit(2);
        }

        String verifyApk = null;
        String inApk = null;
        String outApk = null;
        String legacyKs = DEFAULT_LEGACY_KS;
        String hybridEcKs = DEFAULT_HYBRID_EC_KS;
        String hybridPqcKs = DEFAULT_HYBRID_PQC_KS;
        String legacyAlias = DEFAULT_LEGACY_ALIAS;
        String hybridEcAlias = DEFAULT_HYBRID_EC_ALIAS;
        String hybridPqcAlias = DEFAULT_HYBRID_PQC_ALIAS;
        String pass = DEFAULT_PASS;

        List<String> pos = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--verify" -> verifyApk = args[++i];
                case "--in" -> inApk = args[++i];
                case "--out" -> outApk = args[++i];
                case "--legacy-ks" -> legacyKs = args[++i];
                case "--hybrid-ec-ks" -> hybridEcKs = args[++i];
                case "--hybrid-pqc-ks" -> hybridPqcKs = args[++i];
                case "--legacy-alias" -> legacyAlias = args[++i];
                case "--hybrid-ec-alias" -> hybridEcAlias = args[++i];
                case "--hybrid-pqc-alias" -> hybridPqcAlias = args[++i];
                case "--pass" -> pass = args[++i];
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                default -> pos.add(args[i]);
            }
        }

        if (verifyApk != null) {
            verifyHybridApk(new File(verifyApk));
            return;
        }

        if (inApk == null && !pos.isEmpty()) inApk = pos.get(0);
        if (outApk == null && pos.size() >= 2) outApk = pos.get(1);
        if (inApk == null || outApk == null) {
            printUsage();
            System.exit(2);
        }

        KeyMaterial legacy = loadPkcs12(legacyKs, legacyAlias, pass);
        KeyMaterial hybridEc = loadPkcs12(hybridEcKs, hybridEcAlias, pass);
        KeyMaterial hybridPqc = loadPkcs12(hybridPqcKs, hybridPqcAlias, pass);

        signHybridApk(new File(inApk), new File(outApk), legacy, hybridEc, hybridPqc);
    }

    private static void printUsage() {
        System.err.println("Usage:");
        System.err.println("  SignApkHybrid --in <unsigned.apk> --out <signed.apk> [options]");
        System.err.println("  SignApkHybrid <unsigned.apk> <signed.apk>");
        System.err.println("  SignApkHybrid --verify <signed.apk>");
    }

    private static KeyMaterial loadPkcs12(String path, String alias, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pw = password.toCharArray();
        try (FileInputStream fis = new FileInputStream(path)) {
            ks.load(fis, pw);
        }
        PrivateKey key = (PrivateKey) ks.getKey(alias, pw);
        X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
        if (key == null || cert == null) {
            throw new IllegalStateException("Missing key/cert alias '" + alias + "' in " + path);
        }
        return new KeyMaterial(key, cert);
    }

    private static byte[] readAll(DataSource ds) throws IOException {
        int len = Math.toIntExact(ds.size());
        ByteBuffer buf = ds.getByteBuffer(0, len);
        byte[] out = new byte[len];
        buf.get(out);
        return out;
    }

    private static ApkSigningBlockUtils.SignerConfig makeBlockSignerConfig(
            KeyMaterial km, int minSdk, int maxSdk, List<SignatureAlgorithm> algs) {
        ApkSigningBlockUtils.SignerConfig cfg = new ApkSigningBlockUtils.SignerConfig();
        cfg.privateKey = km.privateKey();
        cfg.keyConfig = new KeyConfig.Jca(km.privateKey());
        cfg.certificates = Collections.singletonList(km.certificate());
        cfg.minSdkVersion = minSdk;
        cfg.maxSdkVersion = maxSdk;
        cfg.signerTargetsDevRelease = false;
        cfg.signatureAlgorithms = algs;
        return cfg;
    }

    private static byte[] encodeU32Prefixed(byte[] data) {
        ByteBuffer bb = ByteBuffer.allocate(4 + data.length).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(data.length);
        bb.put(data);
        return bb.array();
    }

    private static byte[] readU32Prefixed(ByteBuffer bb) {
        int len = bb.getInt();
        if (len < 0 || len > bb.remaining()) {
            throw new IllegalArgumentException("Invalid length prefix: " + len);
        }
        byte[] out = new byte[len];
        bb.get(out);
        return out;
    }

    private static byte[] signData(String jcaAlg, PrivateKey key, byte[] data) throws Exception {
        Signature sig = Signature.getInstance(jcaAlg);
        sig.initSign(key);
        sig.update(data);
        return sig.sign();
    }

    private static boolean verifySig(String jcaAlg, PublicKey pub, byte[] data, byte[] signature) throws Exception {
        Signature sig = Signature.getInstance(jcaAlg);
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(signature);
    }

    private static byte[] buildPqcAttestationPayload(byte[] ecCertDer, byte[] pqcCertDer) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(PQC_ROTATION_DOMAIN);
        baos.write(encodeU32Prefixed(ecCertDer));
        baos.write(encodeU32Prefixed(pqcCertDer));
        return baos.toByteArray();
    }

    public static void signHybridApk(
            File inFile,
            File outFile,
            KeyMaterial legacy,
            KeyMaterial hybridEc,
            KeyMaterial hybridPqc) throws Exception {

        if (Arrays.equals(legacy.certificate().getEncoded(), hybridEc.certificate().getEncoded())) {
            throw new IllegalArgumentException("Strict key isolation violated: legacy_k0 == hybrid_ec_k1");
        }

        try (RandomAccessFile raf = new RandomAccessFile(inFile, "r")) {
            DataSource ds = DataSources.asDataSource(raf, 0, raf.length());
            ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(ds);
            long beforeCdEnd = zipSections.getZipCentralDirectoryOffset();
            try {
                ApkUtils.ApkSigningBlock oldBlock = ApkUtils.findApkSigningBlock(ds, zipSections);
                beforeCdEnd = oldBlock.getStartOffset();
            } catch (Exception ignored) {
                // No pre-existing APK Signing Block; keep full beforeCentralDir
            }

            DataSource beforeCdRaw = ds.slice(0, beforeCdEnd);
            Pair<DataSource, Integer> paddedPair =
                    ApkSigningBlockUtils.generateApkSigningBlockPadding(beforeCdRaw, false);
            DataSource beforeCd = paddedPair.getFirst();
            DataSource cd = ds.slice(
                    zipSections.getZipCentralDirectoryOffset(),
                    zipSections.getZipCentralDirectorySizeBytes());
            ByteBuffer eocdOrig = zipSections.getZipEndOfCentralDirectory();
            eocdOrig.rewind();
            DataSource eocdDs = DataSources.asDataSource(eocdOrig);
            DataSource modifiedEocd = ApkSigningBlockUtils.copyWithModifiedCDOffset(beforeCd, eocdDs);

            // 1. APK Signature Scheme v2 (with v3 stripping protection 0xbeeff00d)
            List<SignatureAlgorithm> v2Algs = V2SchemeSigner.getSuggestedSignatureAlgorithms(
                    legacy.certificate().getPublicKey(), 28, false, false);
            ApkSigningBlockUtils.SignerConfig v2Cfg =
                    makeBlockSignerConfig(legacy, 28, Integer.MAX_VALUE, v2Algs);
            ApkSigningBlockUtils.SigningSchemeBlockAndDigests v2Result =
                    V2SchemeSigner.generateApkSignatureSchemeV2Block(
                            RunnablesExecutor.SINGLE_THREADED,
                            beforeCd, cd, modifiedEocd,
                            Collections.singletonList(v2Cfg),
                            true /* v3SigningEnabled -> stripping protection */,
                            null);

            // 2. APK Signature Scheme v3 (API 28..32) + v3.1 (API 33..INT_MAX) with legacy_k0
            List<SignatureAlgorithm> v3Algs = V3SchemeSigner.getSuggestedSignatureAlgorithms(
                    legacy.certificate().getPublicKey(), 28, false, false);
            ApkSigningBlockUtils.SignerConfig v3Cfg =
                    makeBlockSignerConfig(legacy, 28, 32, v3Algs);
            ApkSigningBlockUtils.SignerConfig v31Cfg =
                    makeBlockSignerConfig(legacy, 33, Integer.MAX_VALUE, v3Algs);

            ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Result =
                    new V3SchemeSigner.Builder(
                            beforeCd, cd, modifiedEocd, Collections.singletonList(v31Cfg))
                            .setRunnablesExecutor(RunnablesExecutor.SINGLE_THREADED)
                            .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                            .build()
                            .generateApkSignatureSchemeV3BlockAndDigests();

            ApkSigningBlockUtils.SigningSchemeBlockAndDigests v3Result =
                    new V3SchemeSigner.Builder(
                            beforeCd, cd, modifiedEocd, Collections.singletonList(v3Cfg))
                            .setRunnablesExecutor(RunnablesExecutor.SINGLE_THREADED)
                            .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID)
                            .setMinSdkVersionForV31(33)
                            .build()
                            .generateApkSignatureSchemeV3BlockAndDigests();

            // 3. Android 17 APK Signature Scheme v3.2 (0x70e1c89f) Hybrid ECDSA P-384 + ML-DSA-87
            Set<ContentDigestAlgorithm> digestAlgs = EnumSet.of(
                    ContentDigestAlgorithm.CHUNKED_SHA256,
                    ContentDigestAlgorithm.CHUNKED_SHA512);
            Map<ContentDigestAlgorithm, byte[]> v32Digests = new LinkedHashMap<>();
            ApkSigningBlockUtils.SignerConfig dummyCfg =
                    makeBlockSignerConfig(legacy, 37, Integer.MAX_VALUE, v3Algs);
            // Compute exact 1 MB chunked digests over (beforeCd, cd, modifiedEocd)
            v32Digests.putAll(computeDigestsForV32(beforeCd, cd, modifiedEocd, digestAlgs));

            SigningCertificateLineage ecLineage = new SigningCertificateLineage.Builder(
                    new SigningCertificateLineage.SignerConfig.Builder(
                            new KeyConfig.Jca(legacy.privateKey()), legacy.certificate()).build(),
                    new SigningCertificateLineage.SignerConfig.Builder(
                            new KeyConfig.Jca(hybridEc.privateKey()), hybridEc.certificate()).build())
                    .setMinSdkVersion(V32_MIN_SDK)
                    .build();
            byte[] ecLineageBytes = ecLineage.encodeSigningCertificateLineage();
            byte[] ecCertDer = hybridEc.certificate().getEncoded();
            byte[] pqcCertDer = hybridPqc.certificate().getEncoded();
            byte[] pqcAttestSig = signData(
                    "SHA384withECDSA",
                    legacy.privateKey(),
                    buildPqcAttestationPayload(ecCertDer, pqcCertDer));

            List<Pair<Integer, byte[]>> digestPairs = new ArrayList<>();
            for (Map.Entry<ContentDigestAlgorithm, byte[]> e : v32Digests.entrySet()) {
                digestPairs.add(Pair.of(e.getKey().getId(), e.getValue()));
            }
            byte[] encodedDigests =
                    ApkSigningBlockUtils.encodeAsSequenceOfLengthPrefixedPairsOfIntAndLengthPrefixedBytes(
                            digestPairs);

            ByteArrayOutputStream signedDataOut = new ByteArrayOutputStream();
            ByteBuffer hdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN);
            hdr.putInt(V32_VERSION);
            hdr.putInt(V32_MIN_SDK);
            hdr.putInt(Integer.MAX_VALUE);
            signedDataOut.write(hdr.array());
            signedDataOut.write(encodeU32Prefixed(encodedDigests));
            signedDataOut.write(encodeU32Prefixed(ecCertDer));
            signedDataOut.write(encodeU32Prefixed(pqcCertDer));
            signedDataOut.write(encodeU32Prefixed(ecLineageBytes));
            signedDataOut.write(encodeU32Prefixed(pqcAttestSig));
            byte[] v32SignedData = signedDataOut.toByteArray();

            byte[] ecSig = signData("SHA384withECDSA", hybridEc.privateKey(), v32SignedData);
            byte[] pqcSig = signData("ML-DSA-87", hybridPqc.privateKey(), v32SignedData);

            ByteArrayOutputStream v32BlockOut = new ByteArrayOutputStream();
            v32BlockOut.write(encodeU32Prefixed(v32SignedData));
            v32BlockOut.write(encodeU32Prefixed(ecSig));
            v32BlockOut.write(encodeU32Prefixed(pqcSig));
            byte[] v32BlockBytes = v32BlockOut.toByteArray();

            List<Pair<byte[], Integer>> blocks = new ArrayList<>();
            blocks.add(v2Result.signingSchemeBlock);
            blocks.add(v3Result.signingSchemeBlock);
            blocks.add(v31Result.signingSchemeBlock);
            blocks.add(Pair.of(v32BlockBytes, APK_SIGNATURE_SCHEME_V32_BLOCK_ID));

            // generateApkSigningBlock automatically pads total APK Signing Block to 4096 B via 0x42726577
            byte[] apkSigningBlock = ApkSigningBlockUtils.generateApkSigningBlock(blocks);
            if (apkSigningBlock.length % 4096 != 0) {
                throw new IllegalStateException("APK Signing Block not 4096-byte aligned: " + apkSigningBlock.length);
            }

            long newCdOffset = beforeCd.size() + apkSigningBlock.length;
            byte[] eocdBytes = readAll(eocdDs);
            ByteBuffer patchedEocd = ByteBuffer.wrap(eocdBytes).order(ByteOrder.LITTLE_ENDIAN);
            ApkUtils.setZipEocdCentralDirectoryOffset(patchedEocd, newCdOffset);

            File parent = outFile.getAbsoluteFile().getParentFile();
            if (parent != null) parent.mkdirs();
            File tmpOut = new File(outFile.getAbsolutePath() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmpOut)) {
                DataSink sink = new DataSink() {
                    private final byte[] chunk = new byte[65536];
                    @Override
                    public void consume(byte[] buf, int offset, int length) throws IOException {
                        fos.write(buf, offset, length);
                    }
                    @Override
                    public void consume(ByteBuffer buf) throws IOException {
                        while (buf.hasRemaining()) {
                            int n = Math.min(buf.remaining(), chunk.length);
                            buf.get(chunk, 0, n);
                            fos.write(chunk, 0, n);
                        }
                    }
                };
                beforeCd.feed(0, beforeCd.size(), sink);
                fos.write(apkSigningBlock);
                cd.feed(0, cd.size(), sink);
                fos.write(eocdBytes);
            }
            if (!tmpOut.renameTo(outFile)) {
                throw new IOException("Failed to rename " + tmpOut + " to " + outFile);
            }
        }
    }

    private static Map<ContentDigestAlgorithm, byte[]> computeDigestsForV32(
            DataSource beforeCd,
            DataSource cd,
            DataSource modifiedEocd,
            Set<ContentDigestAlgorithm> algs) throws Exception {
        // Compute via V2SchemeSigner/ApkSigningBlockUtils using a synthetic SignerConfig covering SHA256 & SHA512
        var dummyCfg = new ApkSigningBlockUtils.SignerConfig();
        dummyCfg.signatureAlgorithms = List.of(
                SignatureAlgorithm.ECDSA_WITH_SHA256,
                SignatureAlgorithm.ECDSA_WITH_SHA512);
        return ApkSigningBlockUtils.computeContentDigests(
                RunnablesExecutor.SINGLE_THREADED,
                beforeCd,
                cd,
                modifiedEocd,
                Collections.singletonList(dummyCfg)).getSecond();
    }

    public static void verifyHybridApk(File apkFile) throws Exception {
        ApkVerifier.Result res = new ApkVerifier.Builder(apkFile)
                .setMinCheckedPlatformVersion(24)
                .build()
                .verify();

        if (!res.isVerified() || res.containsErrors()) {
            throw new SecurityException("apksig ApkVerifier failed: " + res.getAllErrors());
        }
        if (!res.isVerifiedUsingV2Scheme()) {
            throw new SecurityException("APK is missing valid v2 signature");
        }
        if (!res.isVerifiedUsingV3Scheme()) {
            throw new SecurityException("APK is missing valid v3 signature");
        }
        if (!res.isVerifiedUsingV31Scheme()) {
            throw new SecurityException("APK is missing valid v3.1 signature");
        }
        if (res.getV2SchemeSigners().isEmpty() || res.getV3SchemeSigners().isEmpty() || res.getV31SchemeSigners().isEmpty()) {
            throw new SecurityException("Missing signer metadata for v2/v3/v3.1");
        }
        X509Certificate legacyCert = res.getV2SchemeSigners().get(0).getCertificate();

        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            DataSource ds = DataSources.asDataSource(raf, 0, raf.length());
            ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(ds);
            ApkUtils.ApkSigningBlock sigBlock = ApkUtils.findApkSigningBlock(ds, zipSections);
            if (sigBlock.getContents().size() % 4096 != 0) {
                throw new SecurityException("APK Signing Block size is not 4096-byte aligned");
            }

            List<Pair<byte[], Integer>> pairs =
                    ApkSigningBlockUtils.getApkSignatureBlocks(sigBlock.getContents());
            byte[] v32Raw = null;
            boolean hasPaddingBlock = false;
            for (Pair<byte[], Integer> p : pairs) {
                int id = p.getSecond();
                if (id == APK_SIGNATURE_SCHEME_V32_BLOCK_ID) {
                    v32Raw = p.getFirst();
                } else if (id == 0x42726577) {
                    hasPaddingBlock = true;
                }
            }
            if (v32Raw == null) {
                throw new SecurityException("Missing Android 17 Scheme v3.2 block (0x70e1c89f)");
            }

            ByteBuffer bb = ByteBuffer.wrap(v32Raw).order(ByteOrder.LITTLE_ENDIAN);
            byte[] signedData = readU32Prefixed(bb);
            byte[] ecSig = readU32Prefixed(bb);
            byte[] pqcSig = readU32Prefixed(bb);
            if (bb.hasRemaining()) {
                throw new SecurityException("Trailing garbage in v3.2 block");
            }

            ByteBuffer sd = ByteBuffer.wrap(signedData).order(ByteOrder.LITTLE_ENDIAN);
            int version = sd.getInt();
            int minSdk = sd.getInt();
            int maxSdk = sd.getInt();
            if (version != V32_VERSION || minSdk != V32_MIN_SDK || maxSdk < V32_MIN_SDK) {
                throw new SecurityException("Invalid v3.2 header version/sdk range");
            }
            byte[] encodedDigests = readU32Prefixed(sd);
            byte[] ecCertDer = readU32Prefixed(sd);
            byte[] pqcCertDer = readU32Prefixed(sd);
            byte[] ecLineageBytes = readU32Prefixed(sd);
            byte[] pqcAttestSig = readU32Prefixed(sd);
            if (sd.hasRemaining()) {
                throw new SecurityException("Trailing garbage in v3.2 signedData");
            }

            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate hybridEcCert =
                    (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(ecCertDer));
            X509Certificate hybridPqcCert =
                    (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(pqcCertDer));

            if (Arrays.equals(legacyCert.getEncoded(), hybridEcCert.getEncoded())) {
                throw new SecurityException("Key isolation violation: v3.2 EC cert reuses legacy_k0");
            }

            // Verify proof-of-rotation lineage (legacy_k0 -> hybrid_ec_k1)
            SigningCertificateLineage lineage =
                    SigningCertificateLineage.readFromV3AttributeValue(ecLineageBytes);
            if (lineage.size() != 2
                    || !lineage.isCertificateInLineage(legacyCert)
                    || !lineage.isCertificateLatestInLineage(hybridEcCert)) {
                throw new SecurityException("Invalid v3.2 EC proof-of-rotation lineage");
            }

            // Verify legacy_k0 -> (hybrid_ec_k1 + hybrid_pqc_k1) rotation attestation
            if (!verifySig("SHA384withECDSA", legacyCert.getPublicKey(),
                    buildPqcAttestationPayload(ecCertDer, pqcCertDer), pqcAttestSig)) {
                throw new SecurityException("Invalid legacy_k0 -> hybrid_pqc_k1 rotation attestation");
            }

            // Verify dual signatures over v3.2 signedData
            if (!verifySig("SHA384withECDSA", hybridEcCert.getPublicKey(), signedData, ecSig)) {
                throw new SecurityException("v3.2 SHA384withECDSA signature verification failed");
            }
            if (!verifySig("ML-DSA-87", hybridPqcCert.getPublicKey(), signedData, pqcSig)) {
                throw new SecurityException("v3.2 ML-DSA-87 signature verification failed");
            }

            // Verify content digests match protected APK sections
            DataSource beforeCd = ds.slice(0, sigBlock.getStartOffset());
            DataSource cd = ds.slice(
                    zipSections.getZipCentralDirectoryOffset(),
                    zipSections.getZipCentralDirectorySizeBytes());
            ByteBuffer eocdOrig = zipSections.getZipEndOfCentralDirectory();
            eocdOrig.rewind();
            DataSource modifiedEocd = ApkSigningBlockUtils.copyWithModifiedCDOffset(
                    beforeCd, DataSources.asDataSource(eocdOrig));
            Map<ContentDigestAlgorithm, byte[]> expectedDigests = computeDigestsForV32(
                    beforeCd, cd, modifiedEocd,
                    EnumSet.of(ContentDigestAlgorithm.CHUNKED_SHA256, ContentDigestAlgorithm.CHUNKED_SHA512));

            ByteBuffer digBuf = ByteBuffer.wrap(encodedDigests).order(ByteOrder.LITTLE_ENDIAN);
            int matchedDigests = 0;
            while (digBuf.hasRemaining()) {
                ByteBuffer pair = ApkSigningBlockUtils.getLengthPrefixedSlice(digBuf);
                int algId = pair.getInt();
                byte[] digVal = ApkSigningBlockUtils.readLengthPrefixedByteArray(pair);
                for (Map.Entry<ContentDigestAlgorithm, byte[]> e : expectedDigests.entrySet()) {
                    if (e.getKey().getId() == algId) {
                        if (!Arrays.equals(e.getValue(), digVal)) {
                            throw new SecurityException("v3.2 content digest mismatch for algId=" + algId);
                        }
                        matchedDigests++;
                    }
                }
            }
            if (matchedDigests < 2) {
                throw new SecurityException("v3.2 missing required CHUNKED_SHA256 + CHUNKED_SHA512 digests");
            }

            System.out.println(
                    "VERIFIED: v2=true v3=true v3.1=true v3.2(0x70e1c89f)=true "
                            + "(SHA384withECDSA + ML-DSA-87 + lineage legacy_k0->hybrid_ec_k1+hybrid_pqc_k1, "
                            + "pad4096=" + hasPaddingBlock + ")");
        }
    }
}
