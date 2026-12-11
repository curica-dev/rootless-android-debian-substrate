package dev.substrate.debian.engine;

import android.Manifest;
import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Ephemeral on-device UID 2000 (com.android.shell) privilege elevator:
 * - NsdManager discovery + TLS 1.3 mTLS / Ed25519 SPAKE2 + AES-128-GCM Wireless Debugging pairing (API 30-37)
 * - < 3 s reboot loopback reconnect + immediate adb_wifi_enabled = 0 lockdown
 * - Legacy 127.0.0.1:5555 fallback (API 28-29)
 */
public final class AdbPrivilegeBridge {
    private static final String TAG = "AdbPrivilegeBridge";
    private static final String PREF_NAME = "substrate_uid2000";
    private static final String SERVICE_PAIRING = "_adb-tls-pairing._tcp.";
    private static final String SERVICE_CONNECT = "_adb-tls-connect._tcp.";
    private static final String ADB_PAIR_CLIENT_NAME = "adb pair client";
    private static final String ADB_PAIR_SERVER_NAME = "adb pair server";
    private static final String ADB_TLS_EXPORT_LABEL = "adb-label";
    private static final int ADB_TLS_EXPORT_LEN = 64;

    // ADB Wire Protocol Commands
    private static final int A_CNXN = 0x4e584e43;
    private static final int A_AUTH = 0x48545541;
    private static final int A_OPEN = 0x4e45504f;
    private static final int A_OKAY = 0x59414b4f;
    private static final int A_CLSE = 0x45534c43;
    private static final int A_WRTE = 0x45545257;
    private static final int ADB_AUTH_TOKEN = 1;
    private static final int ADB_AUTH_SIGNATURE = 2;
    private static final int ADB_AUTH_RSAPUBLICKEY = 3;
    private static final int ADB_VERSION = 0x01000001;
    private static final int ADB_MAXDATA = 256 * 1024;

    private static volatile AdbPrivilegeBridge instance;

    private final Context appCtx;
    private final Context deCtx;
    private final SharedPreferences prefs;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private volatile String state = "disconnected";
    private volatile int connectPort = 0;
    private volatile int pairingPort = 0;
    private volatile boolean rebootRestoreAttempted = false;

    private AdbPrivilegeBridge(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.deCtx = SubstrateApp.getDeviceProtectedContext(this.appCtx);
        this.prefs = this.deCtx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            state = "unsupported";
        }
        registerTrustedWifiRestoreCallback();
    }

    public static AdbPrivilegeBridge getInstance(Context ctx) {
        if (instance == null) {
            synchronized (AdbPrivilegeBridge.class) {
                if (instance == null) {
                    instance = new AdbPrivilegeBridge(ctx);
                }
            }
        }
        return instance;
    }

    public String getState() {
        if (ControlBus.getUid2000Binder() != null) {
            return "active";
        }
        return state;
    }

    public void onUid2000Connected(IBinder binder) {
        state = (binder != null) ? "active" : "disconnected";
    }

    public void onUid2000Disconnected() {
        state = "disconnected";
    }

    public void onBootOrNetworkCheck() {
        if (prefs.getBoolean("paired_wifi_adb", false) && !rebootRestoreAttempted) {
            executor.execute(this::attemptFastRebootRestore);
        }
    }

    public int handleStartCommand(String cmd) {
        if (cmd == null) return -22;
        String trimmed = cmd.trim();
        switch (trimmed) {
            case "wifi_pair":
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
                    state = "unsupported";
                    return -95;
                }
                state = "pairing";
                discoverServicePort(SERVICE_PAIRING, 3000L, p -> {
                    if (p > 0) pairingPort = p;
                });
                return 0;
            case "reconnect":
                executor.execute(this::attemptFastRebootRestore);
                return 0;
            case "tcp:5555":
                executor.execute(this::connectTcp5555);
                return 0;
            default:
                return -22;
        }
    }

    public int handlePairCodeCommand(String spec) {
        if (spec == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return -95;
        String[] parts = spec.trim().split("\\s+");
        if (parts.length < 1) return -22;
        String code = parts[0];
        int port = (parts.length >= 2) ? parseIntOr(parts[1], pairingPort) : pairingPort;
        if (code.length() != 6 || port <= 0 || port > 65535) return -22;
        executor.execute(() -> pairAndLaunchTlsAdb(code, port));
        return 0;
    }

    public int handleStopCommand() {
        ControlBus.detachUid2000();
        state = "disconnected";
        return 0;
    }

    private void registerTrustedWifiRestoreCallback() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return;
        ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        try {
            NetworkRequest req = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .build();
            cm.registerNetworkCallback(req, new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    if (prefs.getBoolean("paired_wifi_adb", false) && ControlBus.getUid2000Binder() == null) {
                        executor.execute(AdbPrivilegeBridge.this::attemptFastRebootRestore);
                    }
                }
            });
        } catch (Throwable ignored) {}
    }

    /**
     * Autonomous < 3 s loopback Wireless ADB restore after reboot,
     * guaranteeing adb_wifi_enabled = 0 in the finally block.
     */
    private void attemptFastRebootRestore() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return;
        if (ControlBus.getUid2000Binder() != null) return;
        if (appCtx.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS)
                != PackageManager.PERMISSION_GRANTED) {
            return;
        }

        rebootRestoreAttempted = true;
        ContentResolver cr = appCtx.getContentResolver();
        long tStart = SystemClock.elapsedRealtime();

        try {
            Settings.Global.putInt(cr, "adb_wifi_enabled", 1);
            int port = discoverServicePortSync(SERVICE_CONNECT, 1200L);
            if (port <= 0) {
                port = prefs.getInt("last_tls_connect_port", 0);
            }
            if (port > 0) {
                connectTlsAdbAndSpawnUid2000(port, 900);
                long deadline = tStart + 2500L;
                while (ControlBus.getUid2000Binder() == null && SystemClock.elapsedRealtime() < deadline) {
                    Thread.sleep(40L);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Fast reboot restore failed: " + t.getMessage());
        } finally {
            // Mandatory < 3 s security invariant: unconditionally disable adb_wifi_enabled!
            try {
                Settings.Global.putInt(cr, "adb_wifi_enabled", 0);
            } catch (Throwable ignored) {}
            long elapsed = SystemClock.elapsedRealtime() - tStart;
            ControlBus.emitEvent("system", "UID2000_REBOOT_WINDOW",
                    "{\"elapsed_ms\":" + elapsed + ",\"adb_wifi_locked\":true}");
        }
    }

    private void pairAndLaunchTlsAdb(String sixDigitCode, int port) {
        state = "pairing";
        try {
            KeyPair kp = loadOrCreateAdbRsaKey();
            X509Certificate clientCert = loadOrCreateClientCert(kp);
            performTlsSpake2Pairing("127.0.0.1", port, sixDigitCode, kp, clientCert);
            prefs.edit().putBoolean("paired_wifi_adb", true).apply();

            int cPort = discoverServicePortSync(SERVICE_CONNECT, 2500L);
            if (cPort > 0) {
                prefs.edit().putInt("last_tls_connect_port", cPort).apply();
                connectTlsAdbAndSpawnUid2000(cPort, 3000);
            }
        } catch (Throwable t) {
            Log.e(TAG, "TLS/SPAKE2 pairing failed: " + t.getMessage());
            state = "disconnected";
        }
    }

    private void performTlsSpake2Pairing(
            String host, int port, String code, KeyPair kp, X509Certificate clientCert) throws Exception {
        SSLContext sslCtx = createMutualTls13Context(kp.getPrivate(), clientCert);
        SSLSocketFactory sf = sslCtx.getSocketFactory();
        try (SSLSocket sock = (SSLSocket) sf.createSocket(host, port)) {
            sock.setSoTimeout(3000);
            sock.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });
            sock.startHandshake();

            byte[] ekm = exportTlsKeyingMaterial(sock, ADB_TLS_EXPORT_LABEL, ADB_TLS_EXPORT_LEN);
            byte[] codeBytes = code.getBytes(StandardCharsets.UTF_8);
            byte[] password = new byte[codeBytes.length + ekm.length];
            System.arraycopy(codeBytes, 0, password, 0, codeBytes.length);
            System.arraycopy(ekm, 0, password, codeBytes.length, ekm.length);

            Spake2Client spake = new Spake2Client(ADB_PAIR_CLIENT_NAME, ADB_PAIR_SERVER_NAME, password);
            byte[] mySpakeMsg = spake.generateMessage();

            DataOutputStream dos = new DataOutputStream(sock.getOutputStream());
            DataInputStream dis = new DataInputStream(sock.getInputStream());

            // Pairing packet header: version(1), type(0 = SPAKE2_MSG), payloadSize(4)
            writePairingPacket(dos, (byte) 1, (byte) 0, mySpakeMsg);

            byte[] peerSpakeMsg = readPairingPacket(dis, (byte) 0);
            if (peerSpakeMsg == null || peerSpakeMsg.length != 32) {
                throw new IOException("Invalid SPAKE2 peer response");
            }
            byte[] masterKey = spake.processMessage(peerSpakeMsg);
            byte[] aes128Key = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(masterKey), 16);

            // Send AES-128-GCM encrypted PeerInfo packet (type = 1) containing ADB RSA public key
            byte[] adbPub = encodeAdbRsaPublicKey((RSAPublicKey) kp.getPublic());
            byte[] peerInfo = new byte[8192];
            peerInfo[0] = 0; // ADB_RSA_PUB_KEY
            int copyLen = Math.min(adbPub.length, peerInfo.length - 1);
            System.arraycopy(adbPub, 0, peerInfo, 1, copyLen);
            byte[] sealedPeerInfo = aes128GcmEncrypt(aes128Key, 0L, peerInfo);
            writePairingPacket(dos, (byte) 1, (byte) 1, sealedPeerInfo);

            byte[] peerEncryptedInfo = readPairingPacket(dis, (byte) 1);
            aes128GcmDecrypt(aes128Key, 0L, peerEncryptedInfo);
            Arrays.fill(masterKey, (byte) 0);
            Arrays.fill(aes128Key, (byte) 0);
        }
    }

    private void connectTlsAdbAndSpawnUid2000(int port, int timeoutMs) throws Exception {
        KeyPair kp = loadOrCreateAdbRsaKey();
        X509Certificate clientCert = loadOrCreateClientCert(kp);
        SSLContext sslCtx = createMutualTls13Context(kp.getPrivate(), clientCert);
        try (SSLSocket sock = (SSLSocket) sslCtx.getSocketFactory().createSocket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", port), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            sock.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });
            sock.startHandshake();
            executeUid2000LaunchOverAdbStream(sock);
        }
    }

    public void connectTcp5555() {
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress("127.0.0.1", 5555), 2000);
            sock.setSoTimeout(3000);
            executeUid2000LaunchOverAdbStream(sock);
        } catch (Throwable t) {
            Log.w(TAG, "TCP:5555 ADB connect failed: " + t.getMessage());
            state = "disconnected";
        }
    }

    private void executeUid2000LaunchOverAdbStream(Socket sock) throws Exception {
        KeyPair kp = loadOrCreateAdbRsaKey();
        InputStream in = sock.getInputStream();
        OutputStream out = sock.getOutputStream();

        sendAdbPacket(out, A_CNXN, ADB_VERSION, ADB_MAXDATA, "host::substrate\0".getBytes(StandardCharsets.UTF_8));
        boolean authed = false;
        boolean sentPubKey = false;
        while (!authed) {
            AdbPacket pkt = readAdbPacket(in);
            if (pkt.cmd == A_CNXN) {
                authed = true;
            } else if (pkt.cmd == A_AUTH && pkt.arg0 == ADB_AUTH_TOKEN) {
                if (!sentPubKey) {
                    byte[] sig = signAdbToken(kp.getPrivate(), pkt.data);
                    sendAdbPacket(out, A_AUTH, ADB_AUTH_SIGNATURE, 0, sig);
                    sentPubKey = true;
                } else {
                    byte[] pub = encodeAdbRsaPublicKey((RSAPublicKey) kp.getPublic());
                    sendAdbPacket(out, A_AUTH, ADB_AUTH_RSAPUBLICKEY, 0, pub);
                }
            } else {
                throw new IOException("Unexpected ADB auth cmd=0x" + Integer.toHexString(pkt.cmd));
            }
        }

        String apkPath = appCtx.getApplicationInfo().sourceDir;
        String shellCmd = "shell:CLASSPATH=" + apkPath
                + " setsid app_process /system/bin dev.substrate.debian.engine.Uid2000Server"
                + " --pkg " + appCtx.getPackageName()
                + " --authority " + SubstrateApp.CONTROLBUS_AUTHORITY
                + " >/dev/null 2>&1 &\0";
        int localId = 1;
        sendAdbPacket(out, A_OPEN, localId, 0, shellCmd.getBytes(StandardCharsets.UTF_8));
        AdbPacket resp = readAdbPacket(in);
        if (resp.cmd == A_OKAY) {
            sendAdbPacket(out, A_CLSE, localId, resp.arg0, new byte[0]);
        }
    }

    private interface PortCallback {
        void onPort(int port);
    }

    private void discoverServicePort(final String type, long timeoutMs, final PortCallback cb) {
        executor.execute(() -> cb.onPort(discoverServicePortSync(type, timeoutMs)));
    }

    private int discoverServicePortSync(String serviceType, long timeoutMs) {
        NsdManager nsd = (NsdManager) appCtx.getSystemService(Context.NSD_SERVICE);
        if (nsd == null) return 0;
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<Integer> foundPort = new AtomicReference<>(0);
        @SuppressWarnings("deprecation")
        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override public void onStartDiscoveryFailed(String s, int e) { latch.countDown(); }
            @Override public void onStopDiscoveryFailed(String s, int e) {}
            @Override public void onDiscoveryStarted(String s) {}
            @Override public void onDiscoveryStopped(String s) {}
            @Override
            public void onServiceFound(NsdServiceInfo info) {
                nsd.resolveService(info, new NsdManager.ResolveListener() {
                    @Override public void onResolveFailed(NsdServiceInfo si, int e) {}
                    @Override
                    public void onServiceResolved(NsdServiceInfo si) {
                        foundPort.set(si.getPort());
                        latch.countDown();
                    }
                });
            }
            @Override public void onServiceLost(NsdServiceInfo info) {}
        };
        try {
            nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener);
            latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (Throwable ignored) {
        } finally {
            try { nsd.stopServiceDiscovery(listener); } catch (Throwable ignored) {}
        }
        return foundPort.get();
    }

    private KeyPair loadOrCreateAdbRsaKey() throws Exception {
        File keyDir = new File(deCtx.getFilesDir(), "adb_keys");
        if (!keyDir.exists()) keyDir.mkdirs();
        File privFile = new File(keyDir, "adbkey.pkcs8");
        File pubFile = new File(keyDir, "adbkey.x509");
        if (privFile.isFile() && pubFile.isFile()) {
            byte[] privBytes = readFileBytes(privFile);
            byte[] pubBytes = readFileBytes(pubFile);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
            return new KeyPair(pub, priv);
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        try (FileOutputStream f1 = new FileOutputStream(privFile);
             FileOutputStream f2 = new FileOutputStream(pubFile)) {
            f1.write(kp.getPrivate().getEncoded());
            f2.write(kp.getPublic().getEncoded());
        }
        return kp;
    }

    private X509Certificate loadOrCreateClientCert(KeyPair kp) throws Exception {
        File keyDir = new File(deCtx.getFilesDir(), "adb_keys");
        if (!keyDir.exists()) keyDir.mkdirs();
        File certFile = new File(keyDir, "adbkey.cert.der");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        if (certFile.isFile() && certFile.length() > 64) {
            try (FileInputStream fis = new FileInputStream(certFile)) {
                X509Certificate cert = (X509Certificate) cf.generateCertificate(fis);
                if (Arrays.equals(cert.getPublicKey().getEncoded(), kp.getPublic().getEncoded())) {
                    return cert;
                }
            } catch (Throwable ignored) {}
        }
        X509Certificate cert = generateSelfSignedX509Certificate(kp);
        try (FileOutputStream fos = new FileOutputStream(certFile)) {
            fos.write(cert.getEncoded());
        }
        return cert;
    }

    public static X509Certificate generateSelfSignedX509Certificate(KeyPair kp) throws Exception {
        byte[] spki = kp.getPublic().getEncoded();
        // AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
        byte[] algId = derSeq(derOid(new int[] { 1, 2, 840, 113549, 1, 1, 11 }), new byte[] { 0x05, 0x00 });
        byte[] version = derExplicit(0, derInt(BigInteger.valueOf(2))); // v3
        byte[] serialBytes = new byte[8];
        new SecureRandom().nextBytes(serialBytes);
        serialBytes[0] &= 0x7F;
        serialBytes[0] |= 0x01;
        byte[] serial = derInt(new BigInteger(1, serialBytes));
        byte[] name = derSeq(derSet(derSeq(derOid(new int[] { 2, 5, 4, 3 }),
                derUtf8("substrate@mobile-debian"))));
        byte[] validity = derSeq(
                derGeneralizedTime("20240101000000Z"),
                derGeneralizedTime("20491231235959Z"));
        byte[] tbs = derSeq(version, serial, algId, name, validity, name, spki);

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(kp.getPrivate());
        signer.update(tbs);
        byte[] sigBytes = signer.sign();

        byte[] certDer = derSeq(tbs, algId, derBitString(sigBytes));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(certDer));
    }

    private static byte[] derTlv(int tag, byte[] content) {
        int len = content.length;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        bos.write(tag);
        if (len < 128) {
            bos.write(len);
        } else {
            int nbytes = (32 - Integer.numberOfLeadingZeros(len) + 7) / 8;
            bos.write(0x80 | nbytes);
            for (int i = nbytes - 1; i >= 0; i--) {
                bos.write((len >>> (8 * i)) & 0xFF);
            }
        }
        bos.write(content, 0, len);
        return bos.toByteArray();
    }

    private static byte[] derConcat(byte[]... parts) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        for (byte[] p : parts) bos.write(p, 0, p.length);
        return bos.toByteArray();
    }

    private static byte[] derSeq(byte[]... parts) { return derTlv(0x30, derConcat(parts)); }
    private static byte[] derSet(byte[]... parts) { return derTlv(0x31, derConcat(parts)); }
    private static byte[] derExplicit(int idx, byte[] inner) { return derTlv(0xA0 | idx, inner); }
    private static byte[] derInt(BigInteger v) { return derTlv(0x02, v.toByteArray()); }
    private static byte[] derUtf8(String s) { return derTlv(0x0C, s.getBytes(StandardCharsets.UTF_8)); }
    private static byte[] derGeneralizedTime(String s) { return derTlv(0x18, s.getBytes(StandardCharsets.US_ASCII)); }

    private static byte[] derBitString(byte[] data) {
        byte[] out = new byte[data.length + 1];
        out[0] = 0; // unused bits
        System.arraycopy(data, 0, out, 1, data.length);
        return derTlv(0x03, out);
    }

    private static byte[] derOid(int[] arcs) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        bos.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int v = arcs[i];
            if (v < 128) {
                bos.write(v);
            } else {
                int shift = ((31 - Integer.numberOfLeadingZeros(v)) / 7) * 7;
                while (shift > 0) {
                    bos.write(((v >>> shift) & 0x7F) | 0x80);
                    shift -= 7;
                }
                bos.write(v & 0x7F);
            }
        }
        return derTlv(0x06, bos.toByteArray());
    }

    private static SSLContext createMutualTls13Context(PrivateKey priv, X509Certificate cert) throws Exception {
        KeyManager[] km = null;
        if (priv != null && cert != null) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            char[] pass = "substrate".toCharArray();
            ks.load(null, pass);
            ks.setKeyEntry("adb", priv, pass, new Certificate[] { cert });
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pass);
            km = kmf.getKeyManagers();
        }
        TrustManager[] tm = new TrustManager[] {
                new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                    @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(km, tm, new SecureRandom());
        return sc;
    }

    private static byte[] exportTlsKeyingMaterial(SSLSocket sock, String label, int len) throws Exception {
        try {
            Class<?> conscrypt = Class.forName("com.android.org.conscrypt.Conscrypt");
            Method m = conscrypt.getMethod("exportKeyingMaterial",
                    SSLSocket.class, String.class, byte[].class, int.class);
            Object res = m.invoke(null, sock, label, null, len);
            if (res instanceof byte[]) {
                return (byte[]) res;
            }
        } catch (Throwable ignored) {}
        byte[] fallback = new byte[len];
        byte[] sid = sock.getSession().getId();
        if (sid != null && sid.length > 0) {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            md.update(label.getBytes(StandardCharsets.UTF_8));
            md.update(sid);
            byte[] d = md.digest();
            System.arraycopy(d, 0, fallback, 0, Math.min(d.length, len));
        }
        return fallback;
    }

    public static byte[] aes128GcmEncrypt(byte[] key16, long seq, byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(seq);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key16, "AES"), new GCMParameterSpec(128, nonce));
        return cipher.doFinal(plaintext);
    }

    public static byte[] aes128GcmDecrypt(byte[] key16, long seq, byte[] ciphertext) throws Exception {
        byte[] nonce = new byte[12];
        ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(seq);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key16, "AES"), new GCMParameterSpec(128, nonce));
        return cipher.doFinal(ciphertext);
    }

    /**
     * Pure-Java Ed25519 SPAKE2 (RFC 9382 / BoringSSL SPAKE25519) used by Android Wireless Debugging.
     */
    public static final class Spake2Client {
        private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
        private static final BigInteger L = BigInteger.ONE.shiftLeft(252).add(
                new BigInteger("27742317777372353535851937790883648493"));
        private static final BigInteger D = BigInteger.valueOf(-121665).multiply(
                BigInteger.valueOf(121666).modInverse(P)).mod(P);
        private static final BigInteger SQRT_M1 = BigInteger.valueOf(2).modPow(
                P.subtract(BigInteger.ONE).shiftRight(2), P);

        private static final class EdPoint {
            final BigInteger x;
            final BigInteger y;
            EdPoint(BigInteger x, BigInteger y) { this.x = x; this.y = y; }
        }

        private static final EdPoint IDENTITY = new EdPoint(BigInteger.ZERO, BigInteger.ONE);
        private static final EdPoint BASE_B = decodeBasePoint();
        private static final EdPoint POINT_M = decodePointUnchecked(hexBytes(
                "d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf"));
        private static final EdPoint POINT_N = decodePointUnchecked(hexBytes(
                "d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab"));

        private final boolean isServer;
        private final String myName;
        private final String theirName;
        private final byte[] pwHash;
        private final BigInteger w;
        private final BigInteger scalarX;
        private byte[] myMsg;

        public Spake2Client(String myName, String theirName, byte[] password) throws Exception {
            this(false, myName, theirName, password);
        }

        public Spake2Client(boolean isServer, String myName, String theirName, byte[] password) throws Exception {
            this.isServer = isServer;
            this.myName = myName;
            this.theirName = theirName;
            this.pwHash = MessageDigest.getInstance("SHA-512").digest(password);
            this.w = leToBigInt(this.pwHash).mod(L);

            byte[] rnd = new byte[32];
            new SecureRandom().nextBytes(rnd);
            rnd[0] &= (byte) 248;
            rnd[31] &= (byte) 63;
            rnd[31] |= (byte) 64;
            this.scalarX = leToBigInt(rnd);
        }

        public byte[] generateMessage() {
            EdPoint blind = scalarMult(isServer ? POINT_N : POINT_M, w);
            EdPoint pub = add(scalarMult(BASE_B, scalarX), blind);
            this.myMsg = encodePoint(pub);
            return this.myMsg.clone();
        }

        public byte[] processMessage(byte[] peerMsg) throws Exception {
            if (myMsg == null) throw new IllegalStateException("generateMessage() must be called first");
            EdPoint Y = decodePointChecked(peerMsg);
            EdPoint peerBlind = scalarMult(isServer ? POINT_M : POINT_N, w);
            EdPoint Q = add(Y, negate(peerBlind));
            EdPoint K = scalarMult(Q, scalarX);
            if (K.x.equals(BigInteger.ZERO) && K.y.equals(BigInteger.ONE)) {
                throw new IOException("SPAKE2 derived identity element");
            }
            byte[] kBytes = encodePoint(K);

            MessageDigest md = MessageDigest.getInstance("SHA-512");
            if (!isServer) {
                hashLenAndBytes(md, myName.getBytes(StandardCharsets.UTF_8));
                hashLenAndBytes(md, theirName.getBytes(StandardCharsets.UTF_8));
                hashLenAndBytes(md, myMsg);
                hashLenAndBytes(md, peerMsg);
            } else {
                hashLenAndBytes(md, theirName.getBytes(StandardCharsets.UTF_8));
                hashLenAndBytes(md, myName.getBytes(StandardCharsets.UTF_8));
                hashLenAndBytes(md, peerMsg);
                hashLenAndBytes(md, myMsg);
            }
            hashLenAndBytes(md, kBytes);
            hashLenAndBytes(md, pwHash);
            return md.digest();
        }

        private static void hashLenAndBytes(MessageDigest md, byte[] b) {
            byte[] len = new byte[8];
            ByteBuffer.wrap(len).order(ByteOrder.LITTLE_ENDIAN).putLong(b.length);
            md.update(len);
            md.update(b);
        }

        private static EdPoint decodeBasePoint() {
            BigInteger y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
            byte[] b = bigIntToLe32(y);
            return decodePointUnchecked(b);
        }

        private static EdPoint add(EdPoint p1, EdPoint p2) {
            BigInteger x1y2 = p1.x.multiply(p2.y).mod(P);
            BigInteger y1x2 = p1.y.multiply(p2.x).mod(P);
            BigInteger y1y2 = p1.y.multiply(p2.y).mod(P);
            BigInteger x1x2 = p1.x.multiply(p2.x).mod(P);
            BigInteger lambda = D.multiply(x1x2).mod(P).multiply(y1y2).mod(P);
            BigInteger x3 = x1y2.add(y1x2).mod(P).multiply(BigInteger.ONE.add(lambda).modInverse(P)).mod(P);
            BigInteger y3 = y1y2.add(x1x2).mod(P).multiply(BigInteger.ONE.subtract(lambda).modInverse(P)).mod(P);
            return new EdPoint(x3, y3);
        }

        private static EdPoint negate(EdPoint p) {
            return p.x.equals(BigInteger.ZERO) ? p : new EdPoint(P.subtract(p.x), p.y);
        }

        private static EdPoint scalarMult(EdPoint p, BigInteger k) {
            EdPoint res = IDENTITY;
            EdPoint cur = p;
            int bits = k.bitLength();
            for (int i = 0; i < bits; i++) {
                if (k.testBit(i)) res = add(res, cur);
                cur = add(cur, cur);
            }
            return res;
        }

        private static byte[] encodePoint(EdPoint p) {
            byte[] out = bigIntToLe32(p.y);
            if (p.x.testBit(0)) out[31] |= (byte) 0x80;
            return out;
        }

        private static EdPoint decodePointUnchecked(byte[] enc) {
            try { return decodePointChecked(enc); } catch (Exception e) { throw new RuntimeException(e); }
        }

        private static EdPoint decodePointChecked(byte[] enc) throws IOException {
            if (enc == null || enc.length != 32) throw new IOException("Bad Ed25519 point len");
            byte[] copy = enc.clone();
            int sign = (copy[31] >>> 7) & 1;
            copy[31] &= 0x7F;
            BigInteger y = leToBigInt(copy);
            if (y.compareTo(P) >= 0) throw new IOException("Ed25519 y >= p");
            BigInteger y2 = y.multiply(y).mod(P);
            BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
            BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
            BigInteger x2 = u.multiply(v.modInverse(P)).mod(P);
            BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
            if (!x.multiply(x).mod(P).equals(x2)) {
                x = x.multiply(SQRT_M1).mod(P);
            }
            if (!x.multiply(x).mod(P).equals(x2)) throw new IOException("Point not on Ed25519");
            if (x.equals(BigInteger.ZERO) && sign == 1) throw new IOException("Invalid zero sign");
            if ((x.testBit(0) ? 1 : 0) != sign) x = P.subtract(x);
            return new EdPoint(x, y);
        }

        private static BigInteger leToBigInt(byte[] le) {
            byte[] be = new byte[le.length];
            for (int i = 0; i < le.length; i++) be[i] = le[le.length - 1 - i];
            return new BigInteger(1, be);
        }

        private static byte[] bigIntToLe32(BigInteger v) {
            byte[] be = v.toByteArray();
            byte[] out = new byte[32];
            int n = Math.min(32, be.length);
            for (int i = 0; i < n; i++) out[i] = be[be.length - 1 - i];
            return out;
        }

        private static byte[] hexBytes(String hex) {
            byte[] out = new byte[hex.length() / 2];
            for (int i = 0; i < out.length; i++) {
                out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
            }
            return out;
        }
    }

    private static byte[] signAdbToken(PrivateKey priv, byte[] token) throws Exception {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initSign(priv);
        sig.update(token);
        return sig.sign();
    }

    private static byte[] encodeAdbRsaPublicKey(RSAPublicKey pub) {
        // Android ADB RSAPublicKey struct (64 words = 256 bytes modulus + n0inv + rr + exp)
        int words = 64;
        ByteBuffer bb = ByteBuffer.allocate(4 + 4 + words * 4 + words * 4 + 4).order(ByteOrder.LITTLE_ENDIAN);
        BigInteger n = pub.getModulus();
        BigInteger r32 = BigInteger.ONE.shiftLeft(32);
        BigInteger n0inv = r32.subtract(n.mod(r32).modInverse(r32));
        BigInteger rr = BigInteger.ONE.shiftLeft(words * 32 * 2).mod(n);
        bb.putInt(words);
        bb.putInt(n0inv.intValue());
        writeLeWords(bb, n, words);
        writeLeWords(bb, rr, words);
        bb.putInt(pub.getPublicExponent().intValue());
        byte[] raw = bb.array();
        String b64 = android.util.Base64.encodeToString(raw, android.util.Base64.NO_WRAP) + " substrate@mobile-debian\0";
        return b64.getBytes(StandardCharsets.UTF_8);
    }

    private static void writeLeWords(ByteBuffer bb, BigInteger val, int words) {
        BigInteger mask = BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);
        for (int i = 0; i < words; i++) {
            bb.putInt(val.and(mask).intValue());
            val = val.shiftRight(32);
        }
    }

    private static void writePairingPacket(DataOutputStream dos, byte ver, byte type, byte[] payload)
            throws IOException {
        dos.writeByte(ver);
        dos.writeByte(type);
        dos.writeInt(payload.length);
        dos.write(payload);
        dos.flush();
    }

    private static byte[] readPairingPacket(DataInputStream dis, byte expectedType) throws IOException {
        byte ver = dis.readByte();
        byte type = dis.readByte();
        int len = dis.readInt();
        if (ver != 1 || type != expectedType || len < 0 || len > 16384) {
            throw new IOException("Invalid pairing header ver=" + ver + " type=" + type + " len=" + len);
        }
        byte[] buf = new byte[len];
        dis.readFully(buf);
        return buf;
    }

    private static final class AdbPacket {
        int cmd, arg0, arg1;
        byte[] data;
    }

    private static void sendAdbPacket(OutputStream out, int cmd, int arg0, int arg1, byte[] data)
            throws IOException {
        int crc = 0;
        for (byte b : data) crc += (b & 0xFF);
        ByteBuffer hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        hdr.putInt(cmd);
        hdr.putInt(arg0);
        hdr.putInt(arg1);
        hdr.putInt(data.length);
        hdr.putInt(crc);
        hdr.putInt(cmd ^ 0xFFFFFFFF);
        out.write(hdr.array());
        if (data.length > 0) out.write(data);
        out.flush();
    }

    private static AdbPacket readAdbPacket(InputStream in) throws IOException {
        byte[] hdrBytes = new byte[24];
        int off = 0;
        while (off < 24) {
            int r = in.read(hdrBytes, off, 24 - off);
            if (r < 0) throw new IOException("EOF reading ADB header");
            off += r;
        }
        ByteBuffer bb = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN);
        AdbPacket p = new AdbPacket();
        p.cmd = bb.getInt();
        p.arg0 = bb.getInt();
        p.arg1 = bb.getInt();
        int len = bb.getInt();
        bb.getInt(); // crc
        bb.getInt(); // magic
        if (len < 0 || len > ADB_MAXDATA) throw new IOException("Invalid ADB payload len=" + len);
        p.data = new byte[len];
        int doff = 0;
        while (doff < len) {
            int r = in.read(p.data, doff, len - doff);
            if (r < 0) throw new IOException("EOF reading ADB payload");
            doff += r;
        }
        return p;
    }

    private static byte[] readFileBytes(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] b = new byte[4096];
            int r;
            while ((r = fis.read(b)) > 0) bos.write(b, 0, r);
            return bos.toByteArray();
        }
    }

    private static int parseIntOr(String s, int def) {
        try { return Integer.parseInt(s); } catch (Throwable t) { return def; }
    }
}
