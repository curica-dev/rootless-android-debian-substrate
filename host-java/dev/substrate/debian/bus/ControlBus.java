package dev.substrate.debian.bus;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.hardware.Sensor;
import android.hardware.biometrics.BiometricManager;
import android.media.AudioManager;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.engine.AdbPrivilegeBridge;
import dev.substrate.debian.engine.ApkStdioMux;
import dev.substrate.debian.engine.BootOrchestrator;
import dev.substrate.debian.engine.DpmAdmin;
import dev.substrate.debian.engine.ResourceGovernor;
import dev.substrate.debian.engine.SettingsSyncEngine;
import dev.substrate.debian.engine.SubstrateMediaService;
import dev.substrate.debian.engine.SurfaceInterceptor;
import dev.substrate.debian.engine.TelecomDialerService;
import dev.substrate.debian.engine.Uid2000Server;
import dev.substrate.debian.ui.WorkstationActivity;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Unified L2 ControlBus:
 * - ContentProvider receiving Uid2000Server IBinder & ParcelFileDescriptor handles via call()
 *   and serving zero-write RAM ContentProvider stdin URIs via openFile()
 * - 250 ms-bounded AF_UNIX JSON-line RPC server dispatching all 11 /android/* domains
 */
public class ControlBus extends ContentProvider {
    private static final String TAG = "ControlBus";
    public static final int RPC_DEADLINE_MS = 250;

    private static volatile ControlBus instance;
    private static volatile IBinder uid2000Binder;
    private static final ConcurrentHashMap<String, Deque<String>> EVENT_STREAMS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ByteArrayOutputStream> STDIN_RAM_PIPES = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> STDIN_MIME_TYPES = new ConcurrentHashMap<>();

    private final ExecutorService rpcWorkers = Executors.newCachedThreadPool();
    private final ExecutorService acceptPool = Executors.newSingleThreadExecutor();
    private final ConcurrentHashMap<String, String> nativeJobs = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> promotedElfs = new ConcurrentHashMap<>();
    private volatile String nativePolicy = "auto";
    private volatile boolean cellularEnabled = true;
    private volatile boolean cellularRoaming = false;
    private volatile LocalServerSocket serverSocket;
    private volatile boolean running = false;

    public static final class RpcResult {
        public final int rc;
        public final String data;
        public final boolean b64;

        public RpcResult(int rc, String data, boolean b64) {
            this.rc = rc;
            this.data = data != null ? data : "";
            this.b64 = b64;
        }

        public static RpcResult ok(String text) {
            return new RpcResult(0, text, false);
        }

        public static RpcResult okBytes(byte[] bytes) {
            String enc = bytes != null ? Base64.encodeToString(bytes, Base64.NO_WRAP) : "";
            return new RpcResult(0, enc, true);
        }

        public static RpcResult err(int errno, String msg) {
            return new RpcResult(errno, msg, false);
        }
    }

    public static ControlBus getInstance() {
        return instance;
    }

    public static IBinder getUid2000Binder() {
        return uid2000Binder;
    }

    public static void detachUid2000() {
        uid2000Binder = null;
        Context ctx = SubstrateApp.getInstance();
        if (ctx != null) {
            ResourceGovernor.getInstance(ctx).setUid2000Elevated(false);
            AdbPrivilegeBridge.getInstance(ctx).onUid2000Disconnected();
        }
        emitEvent("system", "UID2000_STATE", "{\"state\":\"disconnected\"}");
    }

    public static void emitEvent(String domain, String type, String payloadJson) {
        Deque<String> q = EVENT_STREAMS.computeIfAbsent(domain, k -> new ArrayDeque<>());
        String line = "{\"ts\":" + System.currentTimeMillis()
                + ",\"type\":\"" + type + "\",\"data\":"
                + (payloadJson != null && !payloadJson.isEmpty() ? payloadJson : "{}") + "}\n";
        synchronized (q) {
            while (q.size() >= 256) q.pollFirst();
            q.addLast(line);
        }
    }

    public static String drainEvents(String domain) {
        Deque<String> q = EVENT_STREAMS.get(domain);
        if (q == null) return "";
        StringBuilder sb = new StringBuilder();
        synchronized (q) {
            while (!q.isEmpty()) sb.append(q.pollFirst());
        }
        return sb.toString();
    }

    public static Uri registerStdinPipeUri(String pkg, String mimeType) {
        STDIN_RAM_PIPES.computeIfAbsent(pkg, k -> new ByteArrayOutputStream());
        if (mimeType != null && !mimeType.isEmpty()) {
            STDIN_MIME_TYPES.put(pkg, mimeType);
        }
        return Uri.parse("content://" + SubstrateApp.CONTROLBUS_AUTHORITY + "/stdin/" + pkg);
    }

    public static void writeStdinPipeData(String pkg, byte[] bytes) {
        ByteArrayOutputStream bos = STDIN_RAM_PIPES.computeIfAbsent(pkg, k -> new ByteArrayOutputStream());
        synchronized (bos) {
            try { bos.write(bytes); } catch (IOException ignored) {}
        }
    }

    @Override
    public boolean onCreate() {
        instance = this;
        Context ctx = getContext();
        if (ctx != null) {
            SubstrateApp.ensureNativeLoaded(ctx);
            startUnixRpcServer(ctx);
        }
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        int callerUid = Binder.getCallingUid();
        if (callerUid != Process.myUid() && callerUid != 2000 && callerUid != 0) {
            throw new SecurityException("Unauthorized ControlBus caller uid=" + callerUid);
        }
        Bundle reply = new Bundle();
        Context ctx = getContext();
        if (ctx == null || method == null) {
            reply.putInt("rc", -22);
            return reply;
        }

        switch (method) {
            case "register_uid2000_binder": {
                IBinder b = (extras != null) ? extras.getBinder("uid2000_binder") : null;
                if (b == null) {
                    reply.putInt("rc", -22);
                    return reply;
                }
                uid2000Binder = b;
                try {
                    b.linkToDeath(ControlBus::detachUid2000, 0);
                } catch (Throwable ignored) {}
                ResourceGovernor.getInstance(ctx).setUid2000Elevated(true);
                AdbPrivilegeBridge.getInstance(ctx).onUid2000Connected(b);
                emitEvent("system", "UID2000_STATE", "{\"state\":\"active\"}");
                reply.putInt("rc", 0);
                return reply;
            }
            case "unregister_uid2000":
                detachUid2000();
                reply.putInt("rc", 0);
                return reply;
            case "exchange_fd":
            case "deliver_stdio_fd": {
                if (extras == null) {
                    reply.putInt("rc", -22);
                    return reply;
                }
                ParcelFileDescriptor shmFd = extras.getParcelable("shm_fd");
                ParcelFileDescriptor eventFd = extras.getParcelable("event_fd");
                if (shmFd != null && eventFd != null) {
                    int rate = extras.getInt("sample_rate_hz", 48000);
                    int quantum = extras.getInt("quantum_frames", 256);
                    SubstrateMediaService.ensureStarted(ctx, SubstrateMediaService.ACTION_START_MEDIA);
                    SubstrateMediaService sms = SubstrateMediaService.getActiveInstance();
                    boolean started = sms != null && sms.startAudioBridge(shmFd, eventFd, rate, quantum);
                    reply.putInt("rc", started ? 0 : -11);
                    return reply;
                }
                reply.putInt("rc", 0);
                return reply;
            }
            case "ping":
                reply.putInt("rc", 0);
                reply.putBoolean("uid2000", uid2000Binder != null);
                return reply;
            default:
                reply.putInt("rc", -38);
                return reply;
        }
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (uri == null) throw new FileNotFoundException("Null URI");
        String path = uri.getPath();
        if (path != null && path.startsWith("/stdin/")) {
            String pkg = path.substring("/stdin/".length());
            ByteArrayOutputStream bos = STDIN_RAM_PIPES.get(pkg);
            byte[] payload;
            if (bos != null) {
                synchronized (bos) {
                    payload = bos.toByteArray();
                    bos.reset();
                }
            } else {
                payload = new byte[0];
            }
            try {
                ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                rpcWorkers.execute(() -> {
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                        os.write(payload);
                        os.flush();
                    } catch (IOException ignored) {}
                });
                return pipe[0];
            } catch (IOException e) {
                throw new FileNotFoundException(e.getMessage());
            }
        }
        throw new FileNotFoundException("Unsupported URI: " + uri);
    }

    @Override
    public String getType(Uri uri) {
        if (uri != null && uri.getPath() != null && uri.getPath().startsWith("/stdin/")) {
            String pkg = uri.getPath().substring("/stdin/".length());
            return STDIN_MIME_TYPES.getOrDefault(pkg, "application/octet-stream");
        }
        return null;
    }

    @Override public Cursor query(Uri u, String[] p, String s, String[] sa, String so) { return null; }
    @Override public Uri insert(Uri u, ContentValues cv) { return null; }
    @Override public int delete(Uri u, String s, String[] sa) { return 0; }
    @Override public int update(Uri u, ContentValues cv, String s, String[] sa) { return 0; }

    // --- 250 ms-Bounded AF_UNIX JSON-Line RPC Server ---

    private synchronized void startUnixRpcServer(Context ctx) {
        if (running) return;
        running = true;
        String sockPath = SubstrateApp.resolveControlSocketPath(ctx);
        acceptPool.execute(() -> runAcceptLoop(sockPath));
    }

    private void runAcceptLoop(String sockPath) {
        try {
            serverSocket = bindUnixServerSocket(sockPath);
        } catch (Throwable t) {
            Log.w(TAG, "Filesystem AF_UNIX bind failed, trying abstract socket: " + t.getMessage());
            try {
                serverSocket = new LocalServerSocket("substrate-control.sock");
            } catch (IOException e) {
                Log.e(TAG, "ControlBus AF_UNIX listener failed to start", e);
                return;
            }
        }

        while (running && serverSocket != null) {
            try {
                LocalSocket client = serverSocket.accept();
                rpcWorkers.execute(() -> handleClientConnection(client));
            } catch (IOException e) {
                if (running) Log.w(TAG, "ControlBus accept warning: " + e.getMessage());
                break;
            }
        }
    }

    private static LocalServerSocket bindUnixServerSocket(String sockPath) throws Exception {
        File sockFile = new File(sockPath);
        File parent = sockFile.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        if (sockFile.exists()) sockFile.delete();

        FileDescriptor fd = Os.socket(OsConstants.AF_UNIX, OsConstants.SOCK_STREAM, 0);
        Class<?> usaCls = Class.forName("android.system.UnixSocketAddress");
        Method createFs = usaCls.getMethod("createFileSystem", String.class);
        SocketAddress sa = (SocketAddress) createFs.invoke(null, sockPath);
        Os.bind(fd, sa);
        Os.chmod(sockPath, 0660);
        Os.listen(fd, 64);
        return new LocalServerSocket(fd);
    }

    private void handleClientConnection(LocalSocket client) {
        try (LocalSocket sock = client;
             BufferedReader br = new BufferedReader(
                     new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             OutputStream os = sock.getOutputStream()) {
            sock.setSoTimeout(5000);
            String line;
            while ((line = br.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                String respLine = processJsonRpcLine(line);
                os.write((respLine + "\n").getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        } catch (Throwable ignored) {}
    }

    public String processJsonRpcLine(String line) {
        long id = 0L;
        try {
            JSONObject req = new JSONObject(line);
            id = req.optLong("id", 0L);
            String op = req.optString("op", "READ");
            String path = req.optString("path", "");
            String data = req.optString("data", "");
            boolean b64 = req.optBoolean("b64", false);

            Future<RpcResult> fut = rpcWorkers.submit(() -> dispatch(op, path, data, b64));
            RpcResult res;
            try {
                res = fut.get(RPC_DEADLINE_MS, TimeUnit.MILLISECONDS);
            } catch (TimeoutException te) {
                fut.cancel(true);
                res = RpcResult.err(-110, "ETIMEDOUT");
            }
            return new JSONObject()
                    .put("id", id)
                    .put("rc", res.rc)
                    .put("data", res.data)
                    .put("b64", res.b64)
                    .toString();
        } catch (Throwable t) {
            try {
                return new JSONObject()
                        .put("id", id)
                        .put("rc", -22)
                        .put("data", t.getMessage() != null ? t.getMessage() : "EINVAL")
                        .put("b64", false)
                        .toString();
            } catch (Throwable ignored) {
                return "{\"id\":0,\"rc\":-22,\"data\":\"EINVAL\",\"b64\":false}";
            }
        }
    }

    // --- 11-Domain /android/* Dispatcher ---

    public RpcResult dispatch(String op, String path, String data, boolean b64) {
        Context ctx = getContext();
        if (ctx == null) ctx = SubstrateApp.getInstance();
        if (ctx == null || path == null || !path.startsWith("/android/")) {
            return RpcResult.err(-2, "ENOENT");
        }
        String rel = path.substring("/android/".length());
        byte[] rawData = b64
                ? Base64.decode(data, Base64.DEFAULT)
                : data.getBytes(StandardCharsets.UTF_8);
        String textData = new String(rawData, StandardCharsets.UTF_8);

        if (rel.startsWith("system/")) {
            return dispatchSystem(ctx, op, rel.substring("system/".length()), textData);
        } else if (rel.startsWith("settings/")) {
            return dispatchSettings(ctx, op, rel.substring("settings/".length()), textData, rawData);
        } else if (rel.startsWith("native/")) {
            return dispatchNative(ctx, op, rel.substring("native/".length()), textData);
        } else if (rel.startsWith("apk/")) {
            return dispatchApk(ctx, op, rel.substring("apk/".length()), textData, rawData);
        } else if (rel.startsWith("telephony/")) {
            return dispatchTelephony(ctx, op, rel.substring("telephony/".length()), textData);
        } else if (rel.startsWith("net/")) {
            return dispatchNet(ctx, op, rel.substring("net/".length()), textData);
        } else if (rel.startsWith("bluetooth/")) {
            return dispatchBluetooth(ctx, op, rel.substring("bluetooth/".length()), textData);
        } else if (rel.startsWith("ui/")) {
            return dispatchUi(ctx, op, rel.substring("ui/".length()), textData);
        } else if (rel.startsWith("hw/")) {
            return dispatchHw(ctx, op, rel.substring("hw/".length()), textData);
        } else if (rel.startsWith("security/")) {
            return dispatchSecurity(ctx, op, rel.substring("security/".length()), textData, rawData);
        } else if (rel.startsWith("storage/")) {
            return dispatchStorage(ctx, op, rel.substring("storage/".length()));
        }
        return RpcResult.err(-2, "ENOENT");
    }

    private RpcResult dispatchSystem(Context ctx, String op, String sub, String text) {
        BootOrchestrator boot = BootOrchestrator.getInstance(ctx);
        AdbPrivilegeBridge adb = AdbPrivilegeBridge.getInstance(ctx);
        switch (sub) {
            case "info.json":
                return RpcResult.ok(boot.getSystemInfoJson());
            case "events":
                return RpcResult.ok(drainEvents("system"));
            case "power_ctl": {
                int rc = boot.handlePowerCtl(text);
                return rc == 0 ? RpcResult.ok("OK") : RpcResult.err(rc, "EINVAL");
            }
            case "uid2000/state":
                return RpcResult.ok(adb.getState());
            case "uid2000/start": {
                int rc = adb.handleStartCommand(text);
                return rc == 0 ? RpcResult.ok("OK") : RpcResult.err(rc, "ERR");
            }
            case "uid2000/pair_code": {
                int rc = adb.handlePairCodeCommand(text);
                return rc == 0 ? RpcResult.ok("OK") : RpcResult.err(rc, "EINVAL");
            }
            case "uid2000/stop":
                adb.handleStopCommand();
                return RpcResult.ok("OK");
            case "oem/journal.json":
                return RpcResult.ok(DpmAdmin.getTakeoverJournalJson(ctx));
            case "oem/restore":
                if (!"confirm".equals(text.trim())) return RpcResult.err(-22, "EINVAL");
                boolean restored = DpmAdmin.restoreStockAndroid(ctx);
                return restored ? RpcResult.ok("RESTORED") : RpcResult.err(-5, "EIO");
            default:
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchSettings(Context ctx, String op, String sub, String text, byte[] raw) {
        SettingsSyncEngine eng = SettingsSyncEngine.getInstance(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "locale.json":
                return isWrite
                        ? rcResult(eng.setLocaleJson(text, SettingsSyncEngine.WriteOrigin.GUEST_FUSE))
                        : RpcResult.ok(eng.getLocaleJson());
            case "hostname":
                return isWrite ? rcResult(eng.setHostname(text)) : RpcResult.ok(eng.getHostname());
            case "datetime/timezone":
                return isWrite ? rcResult(eng.setTimezone(text)) : RpcResult.ok(eng.getTimezone());
            case "datetime/auto_time":
                return isWrite ? rcResult(eng.setAutoTime("1".equals(text.trim())))
                        : RpcResult.ok(eng.isAutoTime() ? "1" : "0");
            case "datetime/ntp_server":
                return isWrite ? rcResult(eng.setNtpServer(text)) : RpcResult.ok(eng.getNtpServer());
            case "datetime/format_24h":
                return isWrite ? rcResult(eng.setFormat24h("1".equals(text.trim())))
                        : RpcResult.ok(eng.isFormat24h() ? "1" : "0");
            case "network/proxy.json":
                return isWrite ? rcResult(eng.setProxyJson(text)) : RpcResult.ok(eng.getProxyJson());
            case "security/ca_certs":
            case "security/ca_certs/":
                return RpcResult.ok(eng.listCaCertsJson());
            case "cellular/apns.json":
                return isWrite ? rcResult(eng.setApnsJson(text)) : RpcResult.ok(eng.getApnsJson());
            case "display/cutout_mode":
                return isWrite ? rcResult(eng.setCutoutMode(text)) : RpcResult.ok(eng.getCutoutMode());
            case "display/scale":
                return isWrite ? rcResult(eng.setUiScale(text)) : RpcResult.ok(eng.getUiScale());
            case "storage/sync_policy.json":
                return isWrite ? rcResult(eng.setSyncPolicyJson(text)) : RpcResult.ok(eng.getSyncPolicyJson());
            default:
                if (sub.startsWith("security/ca_certs/")) {
                    String certName = sub.substring("security/ca_certs/".length());
                    if (isWrite) {
                        return rcResult(raw.length == 0 ? eng.uninstallCaCert(certName) : eng.installCaCert(certName, raw));
                    }
                    return RpcResult.ok(eng.listCaCertsJson());
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchNative(Context ctx, String op, String sub, String text) {
        BootOrchestrator boot = BootOrchestrator.getInstance(ctx);
        boolean isWrite = "WRITE".equals(op) || "EXEC_NATIVE".equals(op);
        switch (sub) {
            case "topology.json":
                return RpcResult.ok(boot.getTopologyJson());
            case "policy":
                if (isWrite) {
                    String p = text.trim();
                    if (!"auto".equals(p) && !"tagged".equals(p) && !"manual".equals(p) && !"off".equals(p)) {
                        return RpcResult.err(-22, "EINVAL");
                    }
                    nativePolicy = p;
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(nativePolicy);
            case "promote":
                promotedElfs.put(text.trim(), "baremetal");
                return RpcResult.ok("OK");
            case "demote":
                promotedElfs.remove(text.trim());
                return RpcResult.ok("OK");
            case "exec":
            case "start": {
                if ("off".equals(nativePolicy)) return RpcResult.err(-1, "EPERM");
                IBinder b = uid2000Binder;
                if (b != null) {
                    Parcel d = Parcel.obtain();
                    Parcel r = Parcel.obtain();
                    try {
                        d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                        d.writeString(text);
                        b.transact(Uid2000Server.TX_EXEC_NATIVE, d, r, 0);
                        r.readException();
                        Bundle out = r.readBundle(ControlBus.class.getClassLoader());
                        if (out != null && out.getInt("rc", -1) == 0) {
                            int hpid = out.getInt("host_pid", 0);
                            nativeJobs.put(Integer.toString(hpid), "R");
                            return RpcResult.ok(Integer.toString(hpid));
                        }
                    } catch (Throwable t) {
                        return RpcResult.err(-5, t.getMessage());
                    } finally {
                        d.recycle();
                        r.recycle();
                    }
                }
                String jobId = Integer.toString((int) (System.nanoTime() & 0x7FFF));
                nativeJobs.put(jobId, "R");
                return RpcResult.ok(jobId);
            }
            case "stop":
            case "kill":
                if ("all".equals(text.trim())) nativeJobs.clear();
                else nativeJobs.remove(text.trim());
                return RpcResult.ok("OK");
            case "cache/stats.json":
                if (uid2000Binder != null) {
                    return transactUid2000String(Uid2000Server.TX_CACHE_STATS);
                }
                return RpcResult.ok("{\"hits\":0,\"misses\":0,\"entries\":0,\"bytes\":0}");
            case "cache/purge":
                if (uid2000Binder != null) {
                    transactUid2000Int(Uid2000Server.TX_CACHE_PURGE);
                }
                return RpcResult.ok("OK");
            default:
                if (sub.startsWith("jobs/")) {
                    String[] parts = sub.substring("jobs/".length()).split("/", 2);
                    String pid = parts[0];
                    String leaf = parts.length > 1 ? parts[1] : "state";
                    switch (leaf) {
                        case "state": return RpcResult.ok(nativeJobs.getOrDefault(pid, "Z"));
                        case "host_pid": return RpcResult.ok(pid);
                        case "cores": return RpcResult.ok(isWrite ? "OK" : "0xff");
                        case "stats.json": return RpcResult.ok("{\"pss_bytes\":0,\"cpu_ns\":0,\"io_bytes\":0}");
                        case "stop":
                        case "kill":
                            nativeJobs.remove(pid);
                            return RpcResult.ok("OK");
                        default:
                            return RpcResult.ok("");
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchApk(Context ctx, String op, String sub, String text, byte[] raw) {
        ApkStdioMux mux = ApkStdioMux.getInstance(ctx);
        ResourceGovernor gov = ResourceGovernor.getInstance(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "list.json":
                return RpcResult.ok(mux.listPackagesJson());
            case "events":
                return RpcResult.ok(drainEvents("apk"));
            case "install":
                return rcResult(mux.installApkSilent(text));
            case "governor/enabled":
                if (isWrite) {
                    gov.setGovernorEnabled("1".equals(text.trim()));
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(gov.isGovernorEnabled() ? "1" : "0");
            case "governor/processes.json":
                return RpcResult.ok(gov.getGovernorProcessesJson());
            case "governor/trim_now":
                return RpcResult.ok(Integer.toString(gov.trimPolicedAppsNow()));
            default:
                if (sub.startsWith("packages/")) {
                    String rem = sub.substring("packages/".length());
                    int slash = rem.indexOf('/');
                    if (slash <= 0) return RpcResult.err(-2, "ENOENT");
                    String pkg = rem.substring(0, slash);
                    String leaf = rem.substring(slash + 1);
                    switch (leaf) {
                        case "info.json": {
                            String info = mux.getPackageInfoJson(pkg);
                            return info != null ? RpcResult.ok(info) : RpcResult.err(-2, "ENOENT");
                        }
                        case "icon.png": {
                            byte[] png = mux.getPackageIconPng(pkg);
                            return png != null ? RpcResult.okBytes(png) : RpcResult.err(-2, "ENOENT");
                        }
                        case "state":
                            return RpcResult.ok(mux.getPackageState(pkg));
                        case "tier":
                            return isWrite ? (gov.setPackageTier(pkg, text.trim()) ? RpcResult.ok("OK") : RpcResult.err(-22, "EINVAL"))
                                    : RpcResult.ok(gov.getPackageTier(pkg));
                        case "start": {
                            String startRes = mux.startPackage(pkg, text);
                            if (startRes == null || startRes.trim().isEmpty()) {
                                return RpcResult.err(-5, "EIO");
                            }
                            String trimmed = startRes.trim();
                            if (trimmed.startsWith("-")) {
                                int err = parseIntOr(trimmed, -5);
                                if (err < 0) {
                                    String msg = (err == -2) ? "ENOENT"
                                            : (err == -13) ? "EACCES"
                                            : (err == -22) ? "EINVAL"
                                            : "ERR_" + err;
                                    return RpcResult.err(err, msg);
                                }
                            }
                            return RpcResult.ok(trimmed);
                        }
                        case "resize":
                            return rcResult(mux.resizePackage(pkg, text));
                        case "stop":
                            return rcResult(mux.stopPackage(pkg));
                        case "freeze":
                            return isWrite ? rcResult(mux.setPackageFrozen(pkg, "1".equals(text.trim())))
                                    : RpcResult.ok("hidden".equals(mux.getPackageState(pkg)) ? "1" : "0");
                        case "uninstall":
                            return rcResult(mux.uninstallPackage(pkg));
                        case "io/stdin":
                            return rcResult(mux.writePackageStdin(pkg, raw, null));
                        case "io/stdout":
                            return RpcResult.okBytes(mux.readPackageStdout(pkg));
                        case "io/stderr":
                            return RpcResult.okBytes(mux.readPackageStderr(pkg));
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchTelephony(Context ctx, String op, String sub, String text) {
        TelecomDialerService.TelephonyController tel = TelecomDialerService.getController(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "info.json": return RpcResult.ok(tel.getInfoJson());
            case "events": return RpcResult.ok(drainEvents("telephony"));
            case "default_voice":
                return isWrite ? rcResult(tel.setDefaultSlot("voice", parseIntOr(text, 1)))
                        : RpcResult.ok(Integer.toString(tel.getDefaultSlot("voice")));
            case "default_data":
                return isWrite ? rcResult(tel.setDefaultSlot("data", parseIntOr(text, 1)))
                        : RpcResult.ok(Integer.toString(tel.getDefaultSlot("data")));
            case "default_sms":
                return isWrite ? rcResult(tel.setDefaultSlot("sms", parseIntOr(text, 1)))
                        : RpcResult.ok(Integer.toString(tel.getDefaultSlot("sms")));
            case "calls/list.json": return RpcResult.ok(tel.getCallsListJson());
            case "calls/start": return rcResult(tel.startCall(text));
            case "calls/answer": return rcResult(tel.answerCall(text.trim()));
            case "calls/stop": return rcResult(tel.stopCall(text.trim()));
            case "calls/hold": return rcResult(tel.setHold("1".equals(text.trim())));
            case "calls/mute": return rcResult(tel.setMute("1".equals(text.trim())));
            case "calls/route": return rcResult(tel.setRoute(text.trim()));
            case "calls/dtmf": return rcResult(tel.sendDtmf(text.trim()));
            case "calls/audio_rx.pcm": return RpcResult.okBytes(tel.readVoiceRxPcmChunk());
            default:
                if (sub.startsWith("sims/")) {
                    String[] parts = sub.substring("sims/".length()).split("/", 2);
                    int slot = parseIntOr(parts[0], 1);
                    String leaf = parts.length > 1 ? parts[1] : "";
                    switch (leaf) {
                        case "info.json": return RpcResult.ok(tel.getSimInfoJson(slot));
                        case "sms_inbox.jsonl": return RpcResult.ok(tel.getSmsInboxJsonl(slot));
                        case "sms_send": return rcResult(tel.sendSms(slot, text));
                        case "ussd": return RpcResult.ok(tel.sendUssd(slot, text));
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchNet(Context ctx, String op, String sub, String text) {
        BootOrchestrator boot = BootOrchestrator.getInstance(ctx);
        SettingsSyncEngine eng = SettingsSyncEngine.getInstance(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "info.json": return RpcResult.ok(boot.getNetInfoJson());
            case "events": return RpcResult.ok(drainEvents("net"));
            case "dns.json":
                return isWrite
                        ? rcResult(eng.setDnsJson(text, SettingsSyncEngine.WriteOrigin.GUEST_FUSE))
                        : RpcResult.ok(eng.getDnsJson());
            case "ports/forward.json":
                return isWrite ? rcResult(eng.setPortForwardsJson(text)) : RpcResult.ok(eng.getPortForwardsJson());
            case "wifi/enabled":
                return isWrite ? rcResult(eng.setWifiEnabled("1".equals(text.trim())))
                        : RpcResult.ok(eng.isWifiEnabled() ? "1" : "0");
            case "wifi/state.json": return RpcResult.ok(eng.getWifiStateJson());
            case "wifi/scan": return rcResult(eng.triggerWifiScan());
            case "wifi/networks.json": return RpcResult.ok(eng.getWifiNetworksJson());
            case "wifi/connect": return rcResult(eng.connectWifi(text));
            case "wifi/static_ip.json":
                return isWrite ? rcResult(eng.setWifiStaticIp(text)) : RpcResult.ok(eng.getWifiStaticIp());
            case "wifi/disconnect": return RpcResult.ok("OK");
            case "ethernet/ip.json":
                return isWrite ? rcResult(eng.setEthernetIpJson(text)) : RpcResult.ok(eng.getEthernetIpJson());
            case "cellular/enabled":
                if (isWrite) { cellularEnabled = "1".equals(text.trim()); return RpcResult.ok("OK"); }
                return RpcResult.ok(cellularEnabled ? "1" : "0");
            case "cellular/roaming":
                if (isWrite) { cellularRoaming = "1".equals(text.trim()); return RpcResult.ok("OK"); }
                return RpcResult.ok(cellularRoaming ? "1" : "0");
            case "cellular/usage.json":
                return RpcResult.ok("{\"rx_bytes\":0,\"tx_bytes\":0}");
            case "hotspot/state": return RpcResult.ok(eng.getHotspotState());
            case "hotspot/config.json":
                return isWrite ? rcResult(eng.setHotspotConfig(text)) : RpcResult.ok(eng.getHotspotConfig());
            case "hotspot/start": return rcResult(eng.startHotspot(text.trim()));
            case "hotspot/stop": return rcResult(eng.stopHotspot(text.trim()));
            case "hotspot/clients.json": return RpcResult.ok("[]");
            case "captive_portal/active":
                return RpcResult.ok(boot.isCaptivePortalActive() ? "1" : "0");
            case "captive_portal/info.json":
                return RpcResult.ok(boot.getCaptivePortalInfoJson());
            case "captive_portal/proxy.sock":
                return RpcResult.ok(boot.getCaptivePortalInfoJson());
            case "captive_portal/dismiss":
                boot.dismissCaptivePortal();
                return RpcResult.ok("OK");
            default:
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchBluetooth(Context ctx, String op, String sub, String text) {
        SurfaceInterceptor.HardwareBridge hb = SurfaceInterceptor.getBridge(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "enabled":
                return isWrite ? rcResult(hb.setBtEnabled("1".equals(text.trim())))
                        : RpcResult.ok(hb.isBtEnabled() ? "1" : "0");
            case "discoverable":
                return isWrite ? rcResult(hb.setBtDiscoverable("1".equals(text.trim())))
                        : RpcResult.ok(hb.isBtDiscoverable() ? "1" : "0");
            case "scan":
                return rcResult(hb.setBtScan(text.trim()));
            case "events":
                return RpcResult.ok(drainEvents("bluetooth"));
            case "pairing/pending.json":
                return RpcResult.ok(hb.getPendingPairingJson());
            case "pairing/confirm":
                return rcResult(hb.confirmBtPairing());
            case "pairing/pin":
                return rcResult(hb.submitBtPin(text.trim()));
            case "pairing/reject":
                return rcResult(hb.rejectBtPairing());
            default:
                if (sub.startsWith("devices/")) {
                    String[] parts = sub.substring("devices/".length()).split("/", 2);
                    String mac = parts[0];
                    String leaf = parts.length > 1 ? parts[1] : "info.json";
                    if ("info.json".equals(leaf)) {
                        String info = hb.getBtDeviceInfoJson(mac);
                        return info != null ? RpcResult.ok(info) : RpcResult.err(-2, "ENOENT");
                    }
                    return rcResult(hb.btDeviceAction(mac, leaf));
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchUi(Context ctx, String op, String sub, String text) {
        SurfaceInterceptor.HardwareBridge hb = SurfaceInterceptor.getBridge(ctx);
        BootOrchestrator boot = BootOrchestrator.getInstance(ctx);
        WorkstationActivity act = WorkstationActivity.getActiveInstance();
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "display/info.json": return RpcResult.ok(boot.getDisplayInfoJson());
            case "display/brightness":
                return isWrite ? rcResult(hb.setBrightness(parseIntOr(text, 128)))
                        : RpcResult.ok(Integer.toString(hb.getBrightness()));
            case "display/auto_brightness":
                return isWrite ? rcResult(hb.setAutoBrightness("1".equals(text.trim())))
                        : RpcResult.ok(hb.isAutoBrightness() ? "1" : "0");
            case "display/refresh_rate":
                if (isWrite) {
                    int hz = parseIntOr(text, 60);
                    ResourceGovernor.getInstance(ctx).setActiveRefreshHz(hz);
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(Integer.toString(act != null ? act.getRefreshHz() : 60));
            case "display/dpi":
                return RpcResult.ok(Integer.toString(act != null ? act.getDensityDpi() : 420));
            case "display/external_mode":
                if (isWrite && act != null) { act.setExternalMode(text.trim()); return RpcResult.ok("OK"); }
                return RpcResult.ok(act != null ? act.getExternalMode() : "native_curtain");
            case "display/oled_curtain":
                if (isWrite && act != null) {
                    act.setOledCurtain("1".equals(text.trim()));
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok((act != null && act.isOledCurtainEngaged()) ? "1" : "0");
            case "audio/state.json": {
                SubstrateMediaService sms = SubstrateMediaService.getActiveInstance();
                return RpcResult.ok(sms != null ? sms.getAudioStateJson()
                        : "{\"sample_rate_hz\":48000,\"quantum_frames\":256,\"ring_bytes\":65536,\"xruns\":0,\"route\":\"speaker\"}");
            }
            case "audio/volume_media":
                return isWrite ? rcResult(hb.setVolumePercent(AudioManager.STREAM_MUSIC, parseIntOr(text, 50)))
                        : RpcResult.ok(Integer.toString(hb.getVolumePercent(AudioManager.STREAM_MUSIC)));
            case "audio/volume_call":
                return isWrite ? rcResult(hb.setVolumePercent(AudioManager.STREAM_VOICE_CALL, parseIntOr(text, 50)))
                        : RpcResult.ok(Integer.toString(hb.getVolumePercent(AudioManager.STREAM_VOICE_CALL)));
            case "audio/volume_ring":
                return isWrite ? rcResult(hb.setVolumePercent(AudioManager.STREAM_RING, parseIntOr(text, 50)))
                        : RpcResult.ok(Integer.toString(hb.getVolumePercent(AudioManager.STREAM_RING)));
            case "audio/mute_mic":
                return isWrite ? rcResult(hb.setMicMuted("1".equals(text.trim())))
                        : RpcResult.ok(hb.isMicMuted() ? "1" : "0");
            case "clipboard/text":
                return isWrite ? rcResult(hb.setClipboardText(text)) : RpcResult.ok(hb.getClipboardText());
            case "clipboard/events":
                return RpcResult.ok(drainEvents("ui/clipboard"));
            case "notifications/events":
                return RpcResult.ok(drainEvents("ui/notifications"));
            case "notifications/list.json":
                return RpcResult.ok(hb.listNotificationsJson());
            case "notifications/clear_all":
                hb.clearAllNotifications();
                return RpcResult.ok("OK");
            default:
                if (sub.startsWith("notifications/items/")) {
                    String[] parts = sub.substring("notifications/items/".length()).split("/", 2);
                    String id = parts[0];
                    String leaf = parts.length > 1 ? parts[1] : "info.json";
                    switch (leaf) {
                        case "info.json": {
                            String info = hb.getNotificationInfoJson(id);
                            return info != null ? RpcResult.ok(info) : RpcResult.err(-2, "ENOENT");
                        }
                        case "icon.png": {
                            byte[] png = hb.getNotificationIconPng(id);
                            return png != null ? RpcResult.okBytes(png) : RpcResult.err(-2, "ENOENT");
                        }
                        case "reply": return rcResult(hb.replyNotification(id, text));
                        case "action": return rcResult(hb.triggerNotificationAction(id, parseIntOr(text, 0)));
                        case "dismiss": return rcResult(hb.dismissNotification(id));
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchHw(Context ctx, String op, String sub, String text) {
        SurfaceInterceptor.HardwareBridge hb = SurfaceInterceptor.getBridge(ctx);
        boolean isWrite = "WRITE".equals(op);
        switch (sub) {
            case "battery/info.json": return RpcResult.ok(hb.getBatteryInfoJson());
            case "battery/capacity":
            case "battery/status":
            case "battery/temp_c":
            case "battery/power_uw": {
                try {
                    JSONObject b = new JSONObject(hb.getBatteryInfoJson());
                    String key = sub.substring("battery/".length());
                    return RpcResult.ok(b.opt(key).toString());
                } catch (Throwable t) {
                    return RpcResult.ok("0");
                }
            }
            case "thermal/zones.json": return RpcResult.ok(hb.getThermalZonesJson());
            case "thermal/duty_guard_c":
                if (isWrite) { hb.setDutyGuardC(parseIntOr(text, 45)); return RpcResult.ok("OK"); }
                return RpcResult.ok(Integer.toString(hb.getDutyGuardC()));
            case "feedback/vibrate":
                return rcResult(hb.triggerVibrate(parseIntOr(text, 40)));
            case "feedback/torch":
                return rcResult(hb.setTorch("1".equals(text.trim())));
            case "sensors/list.json": return RpcResult.ok(hb.listSensorsJson());
            case "sensors/shm_ring": return RpcResult.ok("{\"ready\":true}");
            case "sensors/accel": return RpcResult.ok(hb.readSensorSample(Sensor.TYPE_ACCELEROMETER));
            case "sensors/gyro": return RpcResult.ok(hb.readSensorSample(Sensor.TYPE_GYROSCOPE));
            case "sensors/mag": return RpcResult.ok(hb.readSensorSample(Sensor.TYPE_MAGNETIC_FIELD));
            case "sensors/baro": return RpcResult.ok(hb.readSensorSample(Sensor.TYPE_PRESSURE));
            case "sensors/light": return RpcResult.ok(hb.readSensorSample(Sensor.TYPE_LIGHT));
            case "gnss/enabled":
                return isWrite ? rcResult(hb.setGnssEnabled("1".equals(text.trim())))
                        : RpcResult.ok(hb.isGnssEnabled() ? "1" : "0");
            case "gnss/fix.json": return RpcResult.ok(hb.getGnssFixJson());
            case "gnss/nmea": return RpcResult.ok("");
            case "cameras/list.json": return RpcResult.ok(hb.listCamerasJson());
            case "cameras/rear":
            case "cameras/front":
                return RpcResult.ok(hb.listCamerasJson());
            case "usb/events": return RpcResult.ok(drainEvents("hw/usb"));
            case "usb/list.json": return RpcResult.ok(hb.listUsbDevicesJson());
            default:
                if (sub.startsWith("usb/devices/")) {
                    String[] parts = sub.substring("usb/devices/".length()).split("/", 2);
                    String busDev = parts[0];
                    String leaf = parts.length > 1 ? parts[1] : "info.json";
                    if ("info.json".equals(leaf)) {
                        String info = hb.getUsbDeviceInfoJson(busDev);
                        return info != null ? RpcResult.ok(info) : RpcResult.err(-2, "ENOENT");
                    } else if ("claim".equals(leaf)) {
                        int fd = hb.claimUsbDevice(busDev);
                        return fd >= 0 ? RpcResult.ok(Integer.toString(fd)) : RpcResult.err(fd, "ERR");
                    } else if ("release".equals(leaf)) {
                        return rcResult(hb.releaseUsbDevice(busDev));
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchSecurity(Context ctx, String op, String sub, String text, byte[] raw) {
        BootOrchestrator boot = BootOrchestrator.getInstance(ctx);
        WorkstationActivity act = WorkstationActivity.getActiveInstance();
        switch (sub) {
            case "attestation.json":
                return RpcResult.ok(boot.getAttestationJson());
            case "luks_seal": {
                try {
                    JSONObject req = new JSONObject(text);
                    byte[] secret = req.getString("secret").getBytes(StandardCharsets.UTF_8);
                    byte[] salt = Base64.decode(req.getString("salt_b64"), Base64.DEFAULT);
                    return RpcResult.ok(boot.handleLuksSealRequest(secret, salt));
                } catch (Throwable t) {
                    return RpcResult.err(-22, "EINVAL");
                }
            }
            case "ssh-agent.sock":
                return RpcResult.ok("{\"max_keystore_aliases\":16,\"reserved\":2,\"ssh_slots\":14}");
            case "biometric/available": {
                boolean avail = false;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    BiometricManager bm = ctx.getSystemService(BiometricManager.class);
                    avail = bm != null && bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                            == BiometricManager.BIOMETRIC_SUCCESS;
                }
                return RpcResult.ok(avail ? "1" : "0");
            }
            case "biometric/start":
                if (act != null) act.startBiometricPrompt();
                return RpcResult.ok("OK");
            case "biometric/stop":
                if (act != null) act.stopBiometricPrompt();
                return RpcResult.ok("OK");
            case "biometric/events":
                return RpcResult.ok(drainEvents("security/biometric"));
            default:
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchStorage(Context ctx, String op, String sub) {
        switch (sub) {
            case "shared":
                return RpcResult.ok("/storage/emulated/0");
            case "external_sd":
                return RpcResult.ok("/storage");
            case "appdata":
                return RpcResult.ok(uid2000Binder != null ? "/storage/emulated/0/Android/data" : "");
            case "obb":
                return RpcResult.ok(uid2000Binder != null ? "/storage/emulated/0/Android/obb" : "");
            default:
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult transactUid2000String(int code) {
        IBinder b = uid2000Binder;
        if (b == null) return RpcResult.err(-19, "ENODEV");
        Parcel d = Parcel.obtain();
        Parcel r = Parcel.obtain();
        try {
            d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
            b.transact(code, d, r, 0);
            r.readException();
            return RpcResult.ok(r.readString());
        } catch (Throwable t) {
            return RpcResult.err(-5, t.getMessage());
        } finally {
            d.recycle();
            r.recycle();
        }
    }

    private int transactUid2000Int(int code) {
        IBinder b = uid2000Binder;
        if (b == null) return -19;
        Parcel d = Parcel.obtain();
        Parcel r = Parcel.obtain();
        try {
            d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
            b.transact(code, d, r, 0);
            r.readException();
            return r.readInt();
        } catch (Throwable t) {
            return -5;
        } finally {
            d.recycle();
            r.recycle();
        }
    }

    private static RpcResult rcResult(int rc) {
        return rc == 0 ? RpcResult.ok("OK") : RpcResult.err(rc, "ERR_" + rc);
    }

    private static int parseIntOr(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Throwable t) { return def; }
    }
}
