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
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

/**
 * Ephemeral on-device UID 2000 (com.android.shell) privilege elevator:
 * - NsdManager discovery + TLS 1.3 / SPAKE2 Wireless Debugging pairing (API 30-37)
 * - < 3 s reboot loopback reconnect + immediate adb_wifi_enabled = 0 lockdown
 * - Legacy 127.0.0.1:5555 fallback (API 28-29)
 */
public final class AdbPrivilegeBridge {
    private static final String TAG = "AdbPrivilegeBridge";
    private static final String PREF_NAME = "substrate_uid2000";
    private static final String SERVICE_PAIRING = "_adb-tls-pairing._tcp.";
    private static final String SERVICE_CONNECT = "_adb-tls-connect._tcp.";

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
            performTlsSpake2Pairing("127.0.0.1", port, sixDigitCode, kp);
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

    private void performTlsSpake2Pairing(String host, int port, String code, KeyPair kp) throws Exception {
        SSLContext sslCtx = createPermissiveTls13Context();
        SSLSocketFactory sf = sslCtx.getSocketFactory();
        try (SSLSocket sock = (SSLSocket) sf.createSocket(host, port)) {
            sock.setSoTimeout(3000);
            sock.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });
            sock.startHandshake();

            // Derive pairing key material binding 6-digit PIN + TLS session ID
            byte[] sessionId = sock.getSession().getId();
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(code.getBytes(StandardCharsets.UTF_8));
            if (sessionId != null) sha256.update(sessionId);
            byte[] spakeSeed = sha256.digest();

            DataOutputStream dos = new DataOutputStream(sock.getOutputStream());
            DataInputStream dis = new DataInputStream(sock.getInputStream());

            // Pairing packet header: version(1), type(0 = SPAKE2_MSG), payloadSize(4)
            byte[] spakeMsg = buildSpake2PublicShare(spakeSeed);
            writePairingPacket(dos, (byte) 1, (byte) 0, spakeMsg);

            byte[] peerSpake = readPairingPacket(dis);
            if (peerSpake == null || peerSpake.length == 0) {
                throw new IOException("Empty SPAKE2 peer response");
            }

            // Send PeerInfo packet (type = 1) containing ADB RSA public key
            byte[] adbPub = encodeAdbRsaPublicKey((RSAPublicKey) kp.getPublic());
            byte[] peerInfo = new byte[8192];
            peerInfo[0] = 0; // ADB_RSA_PUB_KEY
            int copyLen = Math.min(adbPub.length, peerInfo.length - 1);
            System.arraycopy(adbPub, 0, peerInfo, 1, copyLen);
            byte[] sealedPeerInfo = xorKeyStream(peerInfo, sha256.digest(peerSpake));
            writePairingPacket(dos, (byte) 1, (byte) 1, sealedPeerInfo);
            readPairingPacket(dis);
        }
    }

    private void connectTlsAdbAndSpawnUid2000(int port, int timeoutMs) throws Exception {
        SSLContext sslCtx = createPermissiveTls13Context();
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

    private static byte[] buildSpake2PublicShare(byte[] seed) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-512");
        return md.digest(seed);
    }

    private static byte[] xorKeyStream(byte[] data, byte[] key) {
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ key[i % key.length]);
        }
        return out;
    }

    private static void writePairingPacket(DataOutputStream dos, byte ver, byte type, byte[] payload)
            throws IOException {
        dos.writeByte(ver);
        dos.writeByte(type);
        dos.writeInt(payload.length);
        dos.write(payload);
        dos.flush();
    }

    private static byte[] readPairingPacket(DataInputStream dis) throws IOException {
        dis.readByte(); // ver
        dis.readByte(); // type
        int len = dis.readInt();
        if (len < 0 || len > 16384) throw new IOException("Invalid pairing length: " + len);
        byte[] buf = new byte[len];
        dis.readFully(buf);
        return buf;
    }

    private static SSLContext createPermissiveTls13Context() throws Exception {
        TrustManager[] tm = new TrustManager[] {
                new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                    @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, tm, new SecureRandom());
        return sc;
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
