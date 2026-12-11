package dev.substrate.debian.engine;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import dev.substrate.debian.ui.WorkstationActivity;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Verifies SUBPQC02 (ML-DSA-87 + SLH-DSA-SHAKE-256s + initramfs SHA3-512) against StrongBox
 * anti-rollback epochs, probes Vulkan/Venus Tier A vs. Tier B Cairo, sizes 2 GB-16 GB RAM
 * budgets via ResourceGovernor, spawns passt + libuml_kernel.so, and drives captive portal proxy.sock.
 */
public final class BootOrchestrator {
    private static final String TAG = "BootOrchestrator";

    public static final int TIER_B_CAIRO = 0;
    public static final int TIER_A_VENUS = 1;

    private static final int SUBPQC02_BODY_LEN = 160;
    private static final int MLDSA87_SIG_BYTES = 4627;
    private static final int SLHDSA_SIG_BYTES = 29792;
    private static final int SUBPQC02_TOTAL_BYTES = SUBPQC02_BODY_LEN + MLDSA87_SIG_BYTES + SLHDSA_SIG_BYTES;
    private static final String ROLLBACK_ALIAS = "substrate_rollback_hmac";
    private static final String LUKS_SEAL_ALIAS = "substrate_luks_hmac";
    private static final int[] BACKOFF_SECONDS = new int[] { 0, 0, 0, 30, 60, 300 };

    private static volatile BootOrchestrator instance;

    private final Context appCtx;
    private final Context deCtx;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final AtomicBoolean bootStarted = new AtomicBoolean(false);

    private volatile int activeTier = TIER_B_CAIRO;
    private volatile String umlSyscallTier = "seccomp";
    private volatile boolean manifestVerified = false;
    private volatile int manifestVerifyRc = -1;
    private volatile String dmVerityRootHex = "";
    private volatile long dmVerityHashOffset = 0L;
    private volatile long buildEpochUtc = 0L;
    private volatile long minStrongboxEpochUtc = 0L;

    private volatile Process umlProcess;
    private volatile Process passtProcess;
    private volatile long splashHandle = 0L;

    private volatile Network activeDefaultNetwork;
    private volatile Network quarantinedPortalNetwork;
    private volatile boolean captivePortalActive = false;
    private volatile String captivePortalUrl = "";
    private volatile String captivePortalSsid = "";
    private volatile boolean captivePortalRfc8908 = false;
    private volatile ServerSocket portalSocksServer;
    private volatile int portalSocksPort = 0;

    private BootOrchestrator(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.deCtx = SubstrateApp.getDeviceProtectedContext(this.appCtx);
        this.minStrongboxEpochUtc = loadAntiRollbackEpoch();
        registerNetworkMonitor();
    }

    public static BootOrchestrator getInstance(Context ctx) {
        if (instance == null) {
            synchronized (BootOrchestrator.class) {
                if (instance == null) {
                    instance = new BootOrchestrator(ctx);
                }
            }
        }
        return instance;
    }

    public void attachSplashHandle(long handle) {
        this.splashHandle = handle;
    }

    public int getActiveTier() {
        return activeTier;
    }

    public void ensureBootStartedAsync() {
        if (bootStarted.compareAndSet(false, true)) {
            executor.execute(this::runBootSequence);
        }
    }

    public void rebootDebian() {
        executor.execute(() -> {
            stopUmlAndPasst();
            bootStarted.set(false);
            ensureBootStartedAsync();
        });
    }

    private void runBootSequence() {
        SubstrateApp.ensureNativeLoaded(appCtx);
        ResourceGovernor gov = ResourceGovernor.getInstance(appCtx);
        ResourceGovernor.MemoryBudget budget = gov.computeMemoryBudget();

        // SUBSTRATE_STAGE=1: Verify SUBPQC02 + GPU/RAM probe
        emitSplashStage(1, "[  OK  ] Verifying SUBPQC02 (ML-DSA-87 + SLH-DSA-SHAKE-256s)");
        activeTier = probeGraphicsTier(budget.physicalRamMb);
        umlSyscallTier = probeHostUmlTier();

        File runtimeDir = new File(deCtx.getFilesDir(), "runtime");
        if (!runtimeDir.exists()) runtimeDir.mkdirs();

        stageAssetsIfPresent(runtimeDir);
        boolean ok = verifyStagedBootArtifacts(runtimeDir);
        if (!ok) {
            emitSplashStage(1, "[FAILED] SUBPQC02 verification failed (rc=" + manifestVerifyRc + ")");
            ControlBus.emitEvent("system", "BOOT_VERIFY_FAILED", "{\"rc\":" + manifestVerifyRc + "}");
            File mf = new File(runtimeDir, "base-debian.subpqc02");
            File sq = new File(runtimeDir, "base-debian.sqsh");
            File ir = new File(runtimeDir, "initramfs.cpio.zst");
            if (mf.isFile() || sq.isFile() || ir.isFile()) {
                return;
            }
        } else {
            emitSplashStage(1, "[  OK  ] Verified base-debian.subpqc02 & initramfs SHA3-512");
        }

        // Start bare-metal native runner daemon in host APK
        String controlSock = SubstrateApp.resolveControlSocketPath(appCtx);
        File cacheDir = new File(deCtx.getCacheDir(), "native-cache");
        if (!cacheDir.exists()) cacheDir.mkdirs();
        if (SubstrateApp.isNativeLoaded()) {
            try {
                SubstrateApp.nativeRunnerStartDaemon(controlSock, cacheDir.getAbsolutePath(), 20);
            } catch (Throwable t) {
                Log.w(TAG, "nativeRunnerStartDaemon deferred: " + t.getMessage());
            }
        }

        launchPasst(runtimeDir);
        launchUmlKernel(runtimeDir, budget, controlSock);
    }

    public int probeGraphicsTier(long physicalRamMb) {
        if (physicalRamMb < 3800L) {
            return TIER_B_CAIRO;
        }
        PackageManager pm = appCtx.getPackageManager();
        boolean hasVulkan11 = false;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            hasVulkan11 = pm.hasSystemFeature(
                    PackageManager.FEATURE_VULKAN_HARDWARE_VERSION, 0x00401000);
        }
        if (!hasVulkan11) {
            return TIER_B_CAIRO;
        }
        String gpuRenderer = Build.HARDWARE != null ? Build.HARDWARE.toLowerCase() : "";
        if (gpuRenderer.contains("goldfish") || gpuRenderer.contains("ranchu")) {
            return TIER_B_CAIRO;
        }
        return TIER_A_VENUS;
    }

    private String probeHostUmlTier() {
        String rel = Build.VERSION.RELEASE;
        int sdk = Build.VERSION.SDK_INT;
        if (sdk >= Build.VERSION_CODES.Q) {
            return "seccomp";
        }
        if (rel != null && rel.startsWith("9")) {
            return "syscall";
        }
        return "sysemu";
    }

    private void stageAssetsIfPresent(File runtimeDir) {
        String[] assets = new String[] {
                "base-debian.sqsh",
                "base-debian.subpqc02",
                "initramfs.cpio.zst",
                "mldsa87.pk",
                "slhdsa256s.pk"
        };
        for (String name : assets) {
            File out = new File(runtimeDir, name);
            if (out.isFile() && out.length() > 0) continue;
            try (InputStream is = appCtx.getAssets().open(name);
                 FileOutputStream fos = new FileOutputStream(out)) {
                byte[] buf = new byte[65536];
                int r;
                while ((r = is.read(buf)) > 0) {
                    fos.write(buf, 0, r);
                }
            } catch (Throwable ignored) {
                if (out.isFile() && out.length() == 0) out.delete();
            }
        }
    }

    private boolean verifyStagedBootArtifacts(File runtimeDir) {
        File mfFile = new File(runtimeDir, "base-debian.subpqc02");
        File initrdFile = new File(runtimeDir, "initramfs.cpio.zst");
        File mldsaPkFile = new File(runtimeDir, "mldsa87.pk");
        File slhdsaPkFile = new File(runtimeDir, "slhdsa256s.pk");

        if (!mfFile.isFile() || !initrdFile.isFile() || !mldsaPkFile.isFile() || !slhdsaPkFile.isFile()) {
            manifestVerified = false;
            manifestVerifyRc = -10;
            return false;
        }
        byte[] manifestBytes = readAllBytes(mfFile, SUBPQC02_TOTAL_BYTES + 4096);
        byte[] mldsaPk = readAllBytes(mldsaPkFile, 4096);
        byte[] slhdsaPk = readAllBytes(slhdsaPkFile, 256);
        byte[] initramfsBytes = readAllBytes(initrdFile, 32 * 1024 * 1024);

        if (manifestBytes == null || manifestBytes.length < SUBPQC02_TOTAL_BYTES
                || mldsaPk == null || slhdsaPk == null || initramfsBytes == null
                || !SubstrateApp.isNativeLoaded()) {
            manifestVerifyRc = -11;
            return false;
        }

        byte[] measuredSha3 = SubstrateApp.nativeSha3_512(initramfsBytes);
        if (measuredSha3 == null || measuredSha3.length != 64) {
            manifestVerifyRc = -12;
            return false;
        }

        int rc = SubstrateApp.nativeVerifyBootManifest(
                manifestBytes, measuredSha3, minStrongboxEpochUtc, mldsaPk, slhdsaPk);
        this.manifestVerifyRc = rc;
        if (rc != 0) {
            this.manifestVerified = false;
            return false;
        }

        ByteBuffer bb = ByteBuffer.wrap(manifestBytes).order(ByteOrder.LITTLE_ENDIAN);
        bb.position(8);
        this.buildEpochUtc = bb.getLong();
        bb.getLong(); // data_bytes
        this.dmVerityHashOffset = bb.getLong();
        byte[] verityRoot = new byte[32];
        bb.get(verityRoot);
        this.dmVerityRootHex = toHex(verityRoot);
        this.manifestVerified = true;

        if (this.buildEpochUtc > this.minStrongboxEpochUtc) {
            this.minStrongboxEpochUtc = this.buildEpochUtc;
            saveAntiRollbackEpoch(this.minStrongboxEpochUtc);
        }
        return true;
    }

    private void launchPasst(File runtimeDir) {
        String libDir = appCtx.getApplicationInfo().nativeLibraryDir;
        File passtBin = new File(libDir, "libpasst.so");
        if (!passtBin.isFile()) {
            return;
        }
        SubstrateApp.chmodReadExec0555(passtBin);
        File sock = new File(runtimeDir, "passt.sock");
        if (sock.exists()) sock.delete();
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    passtBin.getAbsolutePath(),
                    "--foreground",
                    "--socket", sock.getAbsolutePath());
            pb.redirectErrorStream(true);
            passtProcess = pb.start();
        } catch (Throwable t) {
            Log.w(TAG, "passt launch skipped: " + t.getMessage());
        }
    }

    private void launchUmlKernel(File runtimeDir, ResourceGovernor.MemoryBudget budget, String controlSock) {
        String libDir = appCtx.getApplicationInfo().nativeLibraryDir;
        File umlBin = new File(libDir, "libuml_kernel.so");
        if (!umlBin.isFile()) {
            Log.i(TAG, "libuml_kernel.so not packaged yet; host services remain active");
            return;
        }
        SubstrateApp.chmodReadExec0555(umlBin);

        File sqsh = new File(runtimeDir, "base-debian.sqsh");
        File persist = new File(runtimeDir, "persist.img");
        File initrd = new File(runtimeDir, "initramfs.cpio.zst");

        List<String> cmd = new ArrayList<>();
        cmd.add(umlBin.getAbsolutePath());
        cmd.add("mem=" + budget.activeGuestCapMb + "M");
        cmd.add("ncpus=" + budget.vcpuCount);
        if (sqsh.isFile()) cmd.add("ubda=" + sqsh.getAbsolutePath());
        if (persist.isFile()) cmd.add("ubdb=" + persist.getAbsolutePath());
        if (initrd.isFile()) cmd.add("initrd=" + initrd.getAbsolutePath());
        if (!dmVerityRootHex.isEmpty()) {
            cmd.add("substrate.verity_root=" + dmVerityRootHex);
            cmd.add("substrate.verity_hash_off=" + dmVerityHashOffset);
        }
        cmd.add("substrate.tier=" + (activeTier == TIER_A_VENUS ? "venus" : "cairo"));
        cmd.add("substrate.gsk=" + (activeTier == TIER_A_VENUS ? "ngl" : "cairo"));
        cmd.add("substrate.mglru_ttl_ms=" + budget.mglruMinTtlMs);

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.environment().put("SUBSTRATE_CONTROL_SOCK", controlSock);
            pb.environment().put("HOME", runtimeDir.getAbsolutePath());
            pb.environment().put("TMPDIR", runtimeDir.getAbsolutePath());
            pb.redirectErrorStream(true);
            umlProcess = pb.start();

            executor.execute(() -> monitorUmlConsole(umlProcess));
        } catch (Throwable t) {
            Log.e(TAG, "Failed to exec libuml_kernel.so", t);
        }
    }

    private void monitorUmlConsole(Process p) {
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("SUBSTRATE_STAGE=")) {
                    try {
                        int st = Integer.parseInt(line.substring("SUBSTRATE_STAGE=".length()).trim());
                        emitSplashStage(st, line);
                    } catch (NumberFormatException ignored) {}
                } else if (line.startsWith("SUBSTRATE_VCPU0_TID=")) {
                    try {
                        int tid = Integer.parseInt(line.substring("SUBSTRATE_VCPU0_TID=".length()).trim());
                        if (tid > 0) ResourceGovernor.getInstance(appCtx).setUmlVcpu0Tid(tid);
                    } catch (NumberFormatException ignored) {}
                } else if (line.startsWith("SUBSTRATE_UML_KERNEL ")) {
                    int tidPos = line.indexOf(" tid=");
                    if (tidPos > 0) {
                        try {
                            String rem = line.substring(tidPos + 5).trim().split("\\s+")[0];
                            int tid = Integer.parseInt(rem);
                            if (tid > 0) ResourceGovernor.getInstance(appCtx).setUmlVcpu0Tid(tid);
                        } catch (NumberFormatException ignored) {}
                    }
                    if (splashHandle != 0L) {
                        emitSplashStage(-1, line);
                    }
                } else if (splashHandle != 0L) {
                    emitSplashStage(-1, line);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void emitSplashStage(int stage, String line) {
        if (splashHandle != 0L && SubstrateApp.isNativeLoaded()) {
            try {
                SubstrateApp.nativeSplashSetStage(splashHandle, Math.max(stage, 1), line);
            } catch (Throwable ignored) {}
        }
    }

    private synchronized void stopUmlAndPasst() {
        if (umlProcess != null) {
            try { umlProcess.destroyForcibly(); } catch (Throwable ignored) {}
            umlProcess = null;
        }
        if (passtProcess != null) {
            try { passtProcess.destroyForcibly(); } catch (Throwable ignored) {}
            passtProcess = null;
        }
    }

    public boolean sendInitdCommand(String cmd) {
        ControlBus.emitEvent("system", "INITD_CMD", "{\"cmd\":\"" + cmd + "\"}");
        return true;
    }

    // --- StrongBox / TEE Anti-Rollback & LUKS2 Unseal (/android/security/*) ---

    private byte[] computeStrongboxHmac(String alias, byte[] input) {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (!ks.containsAlias(alias)) {
                KeyGenerator kg = KeyGenerator.getInstance(
                        KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore");
                KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                        alias, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                        .setDigests(KeyProperties.DIGEST_SHA256);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    b.setIsStrongBoxBacked(true);
                }
                try {
                    kg.init(b.build());
                    kg.generateKey();
                } catch (Throwable strongboxUnavailable) {
                    KeyGenParameterSpec.Builder tee = new KeyGenParameterSpec.Builder(
                            alias, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                            .setDigests(KeyProperties.DIGEST_SHA256);
                    kg.init(tee.build());
                    kg.generateKey();
                }
            }
            SecretKey key = (SecretKey) ks.getKey(alias, null);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return mac.doFinal(input);
        } catch (Throwable t) {
            Log.w(TAG, "Keystore HMAC unavailable: " + t.getMessage());
            return null;
        }
    }

    private long loadAntiRollbackEpoch() {
        File f = new File(deCtx.getFilesDir(), "rollback_epoch.json");
        if (!f.isFile()) return 0L;
        try {
            byte[] raw = readAllBytes(f, 4096);
            if (raw == null) return Long.MAX_VALUE;
            JSONObject obj = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            if (!obj.has("min_epoch_utc") || !obj.has("hmac_hex")) {
                return Long.MAX_VALUE;
            }
            long epoch = obj.getLong("min_epoch_utc");
            if (epoch < 0L) {
                return Long.MAX_VALUE;
            }
            byte[] storedMac = fromHex(obj.getString("hmac_hex"));
            if (storedMac == null || storedMac.length != 32) {
                return Long.MAX_VALUE;
            }
            byte[] msg = Long.toString(epoch).getBytes(StandardCharsets.UTF_8);
            byte[] expectedMac = computeStrongboxHmac(ROLLBACK_ALIAS, msg);
            if (expectedMac == null || expectedMac.length != 32) {
                return Long.MAX_VALUE;
            }
            if (!MessageDigest.isEqual(storedMac, expectedMac)) {
                Log.e(TAG, "rollback_epoch.json HMAC verification failed; failing closed");
                return Long.MAX_VALUE;
            }
            return epoch;
        } catch (Throwable t) {
            return Long.MAX_VALUE;
        }
    }

    private void saveAntiRollbackEpoch(long epoch) {
        try {
            byte[] msg = Long.toString(epoch).getBytes(StandardCharsets.UTF_8);
            byte[] mac = computeStrongboxHmac(ROLLBACK_ALIAS, msg);
            if (mac == null || mac.length != 32) {
                Log.w(TAG, "Keystore HMAC unavailable; skipping rollback_epoch.json persistence");
                return;
            }
            JSONObject obj = new JSONObject();
            obj.put("min_epoch_utc", epoch);
            obj.put("hmac_hex", toHex(mac));
            byte[] outBytes = obj.toString().getBytes(StandardCharsets.UTF_8);
            File f = new File(deCtx.getFilesDir(), "rollback_epoch.json");
            File tmp = new File(deCtx.getFilesDir(), "rollback_epoch.json.tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp, false)) {
                fos.write(outBytes);
                fos.getFD().sync();
            }
            if (!tmp.renameTo(f)) {
                try (FileOutputStream fos = new FileOutputStream(f, false)) {
                    fos.write(outBytes);
                    fos.getFD().sync();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
    }

    public synchronized String handleLuksSealRequest(byte[] greeterSecret, byte[] salt32) {
        File backoffFile = new File(deCtx.getFilesDir(), "luks_backoff.json");
        int failures = 0;
        long unlockAtMs = 0L;
        try {
            if (backoffFile.isFile()) {
                byte[] bRaw = readAllBytes(backoffFile, 4096);
                if (bRaw != null) {
                    JSONObject b = new JSONObject(new String(bRaw, StandardCharsets.UTF_8));
                    failures = b.optInt("failures", 0);
                    unlockAtMs = b.optLong("unlock_at_ms", 0L);
                }
            }
        } catch (Throwable ignored) {}

        long now = System.currentTimeMillis();
        if (now < unlockAtMs) {
            long remSec = (unlockAtMs - now + 999L) / 1000L;
            return "{\"rc\":-13,\"retry_after_sec\":" + remSec + "}";
        }
        if (greeterSecret == null || greeterSecret.length == 0 || salt32 == null || salt32.length != 32) {
            int nextFail = failures + 1;
            recordBackoffFailure(backoffFile, nextFail);
            long remSec = BACKOFF_SECONDS[Math.min(nextFail, BACKOFF_SECONDS.length - 1)];
            return "{\"rc\":-22,\"retry_after_sec\":" + remSec + "}";
        }
        byte[] hmac = computeStrongboxHmac(LUKS_SEAL_ALIAS, salt32);
        if (hmac == null || hmac.length != 32) {
            if (hmac != null) {
                Arrays.fill(hmac, (byte) 0);
            }
            return "{\"rc\":-19}";
        }
        int ramMb = (int) ResourceGovernor.getInstance(appCtx).computeMemoryBudget().physicalRamMb;
        if (!SubstrateApp.isNativeLoaded()) {
            Arrays.fill(hmac, (byte) 0);
            return "{\"rc\":-38}";
        }
        byte[] key64 = SubstrateApp.nativeUnsealLuks2MasterKey(greeterSecret, salt32, hmac, ramMb);
        Arrays.fill(hmac, (byte) 0);
        if (key64 == null || key64.length != 64) {
            int nextFail = failures + 1;
            recordBackoffFailure(backoffFile, nextFail);
            long remSec = BACKOFF_SECONDS[Math.min(nextFail, BACKOFF_SECONDS.length - 1)];
            return "{\"rc\":-13,\"retry_after_sec\":" + remSec + "}";
        }
        String b64 = android.util.Base64.encodeToString(key64, android.util.Base64.NO_WRAP);
        Arrays.fill(key64, (byte) 0);
        // Backoff reset and USB unlock occur only after cryptsetup verification succeeds (verify_succeeded / power_ctl unlock).
        return "{\"rc\":0,\"key_b64\":\"" + b64 + "\"}";
    }

    public synchronized String recordLuksVerifyResult(boolean succeeded) {
        File backoffFile = new File(deCtx.getFilesDir(), "luks_backoff.json");
        if (succeeded) {
            recordBackoffFailure(backoffFile, 0);
            return "{\"rc\":0,\"retry_after_sec\":0}";
        }
        int failures = 0;
        try {
            if (backoffFile.isFile()) {
                byte[] bRaw = readAllBytes(backoffFile, 4096);
                if (bRaw != null) {
                    JSONObject b = new JSONObject(new String(bRaw, StandardCharsets.UTF_8));
                    failures = b.optInt("failures", 0);
                }
            }
        } catch (Throwable ignored) {}
        int nextFail = failures + 1;
        recordBackoffFailure(backoffFile, nextFail);
        int delaySec = BACKOFF_SECONDS[Math.min(nextFail, BACKOFF_SECONDS.length - 1)];
        return "{\"rc\":-13,\"failures\":" + nextFail + ",\"retry_after_sec\":" + delaySec + "}";
    }

    private void recordBackoffFailure(File backoffFile, int failures) {
        int idx = Math.min(failures, BACKOFF_SECONDS.length - 1);
        long delayMs = (failures <= 0) ? 0L : BACKOFF_SECONDS[idx] * 1000L;
        try {
            JSONObject obj = new JSONObject();
            obj.put("failures", failures);
            obj.put("unlock_at_ms", System.currentTimeMillis() + delayMs);
            try (FileOutputStream fos = new FileOutputStream(backoffFile, false)) {
                fos.write(obj.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {}
    }

    // --- Connectivity & Quarantined Captive Portal SOCKS5 Proxy (/android/net/*) ---

    private void registerNetworkMonitor() {
        ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        try {
            NetworkRequest req = new NetworkRequest.Builder().build();
            cm.registerNetworkCallback(req, new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    updateNetworkState(cm, network, "LINK_UP");
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
                        engageCaptivePortalProxy(cm, network, caps);
                    } else if (network.equals(quarantinedPortalNetwork)) {
                        dismissCaptivePortal();
                    }
                    updateNetworkState(cm, network, "UPLINK_SWITCH");
                }

                @Override
                public void onLost(Network network) {
                    if (network.equals(quarantinedPortalNetwork)) {
                        dismissCaptivePortal();
                    }
                    updateNetworkState(cm, network, "LINK_DOWN");
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "NetworkCallback unavailable: " + t.getMessage());
        }
    }

    private void updateNetworkState(ConnectivityManager cm, Network network, String evt) {
        try {
            Network def = cm.getActiveNetwork();
            if (def != null) activeDefaultNetwork = def;
            ControlBus.emitEvent("net", evt, "{\"net_id\":" + network.hashCode() + "}");
        } catch (Throwable ignored) {}
    }

    private synchronized void engageCaptivePortalProxy(
            ConnectivityManager cm, Network network, NetworkCapabilities caps) {
        this.quarantinedPortalNetwork = network;
        this.captivePortalActive = true;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                LinkProperties lp = cm.getLinkProperties(network);
                if (lp != null) {
                    Object cpd = lp.getClass().getMethod("getCaptivePortalData").invoke(lp);
                    if (cpd != null) {
                        Object uri = cpd.getClass().getMethod("getUserPortalUrl").invoke(cpd);
                        if (uri != null) {
                            captivePortalUrl = uri.toString();
                        }
                        captivePortalRfc8908 = true;
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (captivePortalUrl.isEmpty()) {
            captivePortalUrl = "http://connectivitycheck.gstatic.com/generate_204";
        }
        startCaptivePortalSocks5(network);
        ControlBus.emitEvent("net", "CAPTIVE_PORTAL", getCaptivePortalInfoJson());
    }

    private synchronized void startCaptivePortalSocks5(final Network net) {
        if (portalSocksServer != null && !portalSocksServer.isClosed()) {
            return;
        }
        try {
            final ServerSocket srv = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            portalSocksServer = srv;
            portalSocksPort = srv.getLocalPort();
            executor.execute(() -> {
                while (!srv.isClosed()) {
                    try {
                        Socket client = srv.accept();
                        executor.execute(() -> handleSocks5Client(client, net));
                    } catch (Throwable ignored) {
                        break;
                    }
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "Failed to bind captive portal SOCKS5 proxy: " + t.getMessage());
        }
    }

    private void handleSocks5Client(Socket client, Network net) {
        try (Socket c = client) {
            InputStream cin = c.getInputStream();
            OutputStream cout = c.getOutputStream();
            int ver = cin.read();
            int nmethods = cin.read();
            if (ver != 5 || nmethods <= 0) return;
            for (int i = 0; i < nmethods; i++) cin.read();
            cout.write(new byte[] { 5, 0 }); // No auth
            cout.flush();

            byte[] hdr = new byte[4];
            if (cin.read(hdr) != 4 || hdr[0] != 5 || hdr[1] != 1) return; // CONNECT only
            String host;
            if (hdr[3] == 1) {
                byte[] ip = new byte[4];
                if (cin.read(ip) != 4) return;
                host = InetAddress.getByAddress(ip).getHostAddress();
            } else if (hdr[3] == 3) {
                int len = cin.read();
                byte[] name = new byte[len];
                if (cin.read(name) != len) return;
                host = new String(name, StandardCharsets.UTF_8);
            } else {
                return;
            }
            int port = ((cin.read() & 0xFF) << 8) | (cin.read() & 0xFF);
            try (Socket upstream = net.getSocketFactory().createSocket(host, port)) {
                cout.write(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
                cout.flush();
                Thread pump = new Thread(() -> copyStream(upstream, c));
                pump.start();
                copyStream(c, upstream);
                pump.join(2000L);
            }
        } catch (Throwable ignored) {}
    }

    private static void copyStream(Socket inSock, Socket outSock) {
        try {
            InputStream in = inSock.getInputStream();
            OutputStream out = outSock.getOutputStream();
            byte[] buf = new byte[8192];
            int r;
            while ((r = in.read(buf)) > 0) {
                out.write(buf, 0, r);
                out.flush();
            }
        } catch (Throwable ignored) {}
    }

    public synchronized void dismissCaptivePortal() {
        captivePortalActive = false;
        quarantinedPortalNetwork = null;
        if (portalSocksServer != null) {
            try { portalSocksServer.close(); } catch (Throwable ignored) {}
            portalSocksServer = null;
            portalSocksPort = 0;
        }
    }

    public boolean isCaptivePortalActive() {
        return captivePortalActive;
    }

    public String getCaptivePortalInfoJson() {
        try {
            JSONObject o = new JSONObject();
            o.put("active", captivePortalActive);
            o.put("ssid", captivePortalSsid);
            o.put("portal_url", captivePortalUrl);
            o.put("rfc8908", captivePortalRfc8908);
            o.put("socks5_port", portalSocksPort);
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    // --- System / Display / Network / Attestation JSON Views ---

    public String getSystemInfoJson() {
        ResourceGovernor.MemoryBudget b = ResourceGovernor.getInstance(appCtx).computeMemoryBudget();
        boolean isOwner = false;
        try {
            android.app.admin.DevicePolicyManager dpm =
                    (android.app.admin.DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            isOwner = dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName());
        } catch (Throwable ignored) {}
        try {
            JSONObject o = new JSONObject();
            o.put("api_level", Build.VERSION.SDK_INT);
            o.put("oem", Build.MANUFACTURER);
            o.put("model", Build.MODEL);
            String soc = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) ? Build.SOC_MODEL : Build.HARDWARE;
            o.put("soc", soc);
            o.put("kernel", System.getProperty("os.version", ""));
            o.put("uml_tier", umlSyscallTier);
            o.put("page_size", Os.sysconf(android.system.OsConstants._SC_PAGESIZE));
            o.put("device_owner", isOwner);
            o.put("guest_ram_mb", b.activeGuestCapMb);
            o.put("vcpus", b.vcpuCount);
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    public String getAttestationJson() {
        try {
            JSONObject o = new JSONObject();
            o.put("format", "SUBPQC02");
            o.put("verified", manifestVerified);
            o.put("rc", manifestVerifyRc);
            o.put("build_epoch_utc", buildEpochUtc);
            o.put("min_strongbox_epoch_utc", minStrongboxEpochUtc);
            o.put("dm_verity_sha256_root", dmVerityRootHex);
            o.put("verity_hash_offset", dmVerityHashOffset);
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    public String getDisplayInfoJson() {
        WorkstationActivity act = WorkstationActivity.getActiveInstance();
        int w = 1080, h = 2400, hz = 60, dpi = 420;
        boolean extConnected = false;
        String extMode = "native_curtain";
        int oledCurtain = 0;
        if (act != null) {
            w = act.getPanelWidth();
            h = act.getPanelHeight();
            hz = act.getRefreshHz();
            dpi = act.getDensityDpi();
            extConnected = act.isExternalConnected();
            extMode = act.getExternalMode();
            oledCurtain = act.isOledCurtainEngaged() ? 1 : 0;
        }
        try {
            JSONObject internal = new JSONObject();
            internal.put("width", w);
            internal.put("height", h);
            internal.put("refresh_hz", hz);
            internal.put("dpi", dpi);
            JSONObject external = new JSONObject();
            external.put("connected", extConnected);
            external.put("mode", extMode);
            JSONObject root = new JSONObject();
            root.put("tier", activeTier == TIER_A_VENUS ? "venus_vulkan" : "cairo_dirty_rect");
            root.put("gsk_renderer", activeTier == TIER_A_VENUS ? "ngl" : "cairo");
            root.put("internal", internal);
            root.put("external", external);
            root.put("oled_curtain", oledCurtain);
            return root.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    public String getTopologyJson() {
        int cpus = Math.max(2, Runtime.getRuntime().availableProcessors());
        long pageSz = 4096L;
        try {
            pageSz = Os.sysconf(android.system.OsConstants._SC_PAGESIZE);
        } catch (Throwable ignored) {}
        try {
            JSONArray clusters = new JSONArray();
            if (cpus >= 8) {
                clusters.put(new JSONObject().put("mask", "0x0f").put("max_mhz", 1800));
                clusters.put(new JSONObject().put("mask", "0xf0").put("max_mhz", 3200));
            } else {
                clusters.put(new JSONObject().put("mask", "0x0f").put("max_mhz", 2000));
            }
            JSONObject o = new JSONObject();
            o.put("clusters", clusters);
            o.put("cpus", cpus);
            o.put("page_size", pageSz);
            o.put("bti", Build.VERSION.SDK_INT >= 30);
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    public String getNetInfoJson() {
        ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
        try {
            JSONObject o = new JSONObject();
            JSONArray uplinks = new JSONArray();
            if (cm != null) {
                Network net = cm.getActiveNetwork();
                if (net != null) {
                    LinkProperties lp = cm.getLinkProperties(net);
                    NetworkCapabilities nc = cm.getNetworkCapabilities(net);
                    JSONObject u = new JSONObject();
                    if (lp != null) {
                        u.put("iface", lp.getInterfaceName());
                        JSONArray addrs = new JSONArray();
                        for (LinkAddress la : lp.getLinkAddresses()) {
                            addrs.put(la.toString());
                        }
                        u.put("addresses", addrs);
                        for (RouteInfo ri : lp.getRoutes()) {
                            if (ri.isDefaultRoute() && ri.getGateway() != null) {
                                u.put("gateway", ri.getGateway().getHostAddress());
                                break;
                            }
                        }
                    }
                    if (nc != null) {
                        u.put("metered", !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
                        u.put("wifi", nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI));
                        u.put("cellular", nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR));
                        u.put("ethernet", nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
                    }
                    uplinks.put(u);
                }
            }
            o.put("uplinks", uplinks);
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    public int handlePowerCtl(String token) {
        if (token == null) return -22;
        switch (token.trim()) {
            case "lock":
                LauncherTakeover.setLockedUsbProtection(appCtx, DpmAdmin.getComponentName(appCtx), true);
                ControlBus.emitEvent("system", "POWER_LOCK", "{}");
                return 0;
            case "unlock":
                LauncherTakeover.setLockedUsbProtection(appCtx, DpmAdmin.getComponentName(appCtx), false);
                ControlBus.emitEvent("system", "POWER_UNLOCK", "{}");
                return 0;
            case "balloon_punch_now":
                ControlBus.emitEvent("system", "BALLOON_PUNCH_NOW", "{}");
                return 0;
            case "reboot_debian":
                rebootDebian();
                return 0;
            case "recovery":
                WorkstationActivity act = WorkstationActivity.getActiveInstance();
                if (act != null) {
                    act.runOnUiThread(() -> {
                        LauncherTakeover.releaseToRecovery(act, DpmAdmin.getComponentName(act));
                        act.openRecoveryOverlay();
                    });
                }
                return 0;
            case "poweroff":
                stopUmlAndPasst();
                return 0;
            default:
                return -22; // -EINVAL
        }
    }

    private static byte[] readAllBytes(File f, int maxBytes) {
        if (f.length() > maxBytes) return null;
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int r;
            while ((r = fis.read(buf)) > 0) bos.write(buf, 0, r);
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        }
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) {
            sb.append(Character.forDigit((v >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(v & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        if (hex == null) return null;
        int len = hex.length();
        if (len == 0 || (len & 1) != 0) return null;
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
