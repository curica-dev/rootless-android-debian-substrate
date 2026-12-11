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
import android.net.LocalSocketAddress;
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
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Unified L2 ControlBus:
 * - ContentProvider receiving Uid2000Server IBinder & ParcelFileDescriptor handles via call()
 *   and serving zero-write RAM ContentProvider stdin URIs via openFile()
 * - 250 ms-bounded AF_UNIX JSON-line RPC server & OPEN_STREAM push multiplexer dispatching all 11 /android/* domains
 */
public class ControlBus extends ContentProvider {
    private static final String TAG = "ControlBus";
    public static final int RPC_DEADLINE_MS = 250;
    public static final int SLOW_RPC_DEADLINE_MS = 5000;
    private static final int RUNNER_MAGIC = 0x534E524E;
    private static final int RUNNER_MSG_BYTES = 2076;

    private static volatile ControlBus instance;
    private static volatile IBinder uid2000Binder;
    private static final ConcurrentHashMap<String, Deque<String>> EVENT_STREAMS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, CopyOnWriteArrayList<BlockingQueue<byte[]>>> STREAM_SUBSCRIBERS =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ByteArrayOutputStream> STDIN_RAM_PIPES = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> STDIN_MIME_TYPES = new ConcurrentHashMap<>();

    private final ExecutorService rpcWorkers = Executors.newCachedThreadPool();
    private final ExecutorService acceptPool = Executors.newSingleThreadExecutor();
    private final ConcurrentHashMap<String, NativeJobRecord> nativeJobs = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> promotedElfs = new ConcurrentHashMap<>();
    private volatile String nativePolicy = "auto";
    private volatile boolean cellularEnabled = true;
    private volatile boolean cellularRoaming = false;
    private volatile int fallbackRefreshHz = 60;
    private volatile int fallbackDensityDpi = 420;
    private volatile String fallbackExternalMode = "native_curtain";
    private volatile boolean fallbackOledCurtain = false;
    private volatile LocalServerSocket serverSocket;
    private volatile boolean running = false;

    private static final class NativeJobRecord {
        final String pid;
        final int osPid;
        final boolean isUid2000;
        final Object ioLock = new Object();
        final ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
        final ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
        volatile OutputStream stdinOs;
        volatile boolean stdoutEof = false;
        volatile boolean stderrEof = false;
        volatile String state = "R";
        volatile String cores = "0xff";

        NativeJobRecord(String pid, int osPid, boolean isUid2000, String cores) {
            this.pid = pid;
            this.osPid = osPid;
            this.isUid2000 = isUid2000;
            if (cores != null && !cores.isEmpty()) this.cores = cores;
        }

        void appendStdout(byte[] data, int len) {
            synchronized (ioLock) {
                if (stdoutBuf.size() > 262144) stdoutBuf.reset();
                stdoutBuf.write(data, 0, len);
                ioLock.notifyAll();
            }
        }

        void appendStderr(byte[] data, int len) {
            synchronized (ioLock) {
                if (stderrBuf.size() > 262144) stderrBuf.reset();
                stderrBuf.write(data, 0, len);
                ioLock.notifyAll();
            }
        }

        byte[] drainOut(boolean isStderr) {
            synchronized (ioLock) {
                ByteArrayOutputStream bos = isStderr ? stderrBuf : stdoutBuf;
                byte[] res = bos.toByteArray();
                bos.reset();
                return res;
            }
        }

        void markEof(boolean isStderr) {
            synchronized (ioLock) {
                if (isStderr) stderrEof = true;
                else stdoutEof = true;
                if (stdoutEof && stderrEof) state = "Z";
                ioLock.notifyAll();
            }
        }

        void closeStdin() {
            OutputStream os = stdinOs;
            stdinOs = null;
            if (os != null) {
                try { os.close(); } catch (IOException ignored) {}
            }
        }
    }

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
        JSONObject ev = new JSONObject();
        try {
            if (payloadJson != null && !payloadJson.trim().isEmpty()) {
                JSONObject p = new JSONObject(payloadJson);
                Iterator<String> keys = p.keys();
                while (keys.hasNext()) {
                    String k = keys.next();
                    ev.put(k, p.get(k));
                }
            }
            ev.put("ts", System.currentTimeMillis());
            ev.put("event", type);
            ev.put("type", type);
        } catch (Throwable t) {
            try {
                ev.put("ts", System.currentTimeMillis());
                ev.put("event", type);
                ev.put("type", type);
            } catch (Throwable ignored) {}
        }
        String line = ev.toString() + "\n";
        if (!"INITD_CMD".equals(type)) {
            Deque<String> q = EVENT_STREAMS.computeIfAbsent(domain, k -> new ArrayDeque<>());
            synchronized (q) {
                while (q.size() >= 256) q.pollFirst();
                q.addLast(line);
            }
        }
        CopyOnWriteArrayList<BlockingQueue<byte[]>> subs = STREAM_SUBSCRIBERS.get(domain);
        if (subs != null && !subs.isEmpty()) {
            byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
            for (BlockingQueue<byte[]> sq : subs) {
                if (!sq.offer(bytes)) {
                    sq.poll();
                    sq.offer(bytes);
                }
            }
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
                @SuppressWarnings("deprecation")
                ParcelFileDescriptor shmFd = extras.getParcelable("shm_fd");
                @SuppressWarnings("deprecation")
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

    // --- 250 ms-Bounded AF_UNIX JSON-Line RPC Server & OPEN_STREAM Multiplexer ---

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
                try {
                    JSONObject req = new JSONObject(line);
                    if ("OPEN_STREAM".equals(req.optString("op", ""))) {
                        handleOpenStream(sock, os, req.optString("path", ""));
                        return;
                    }
                } catch (Throwable ignored) {}
                String respLine = processJsonRpcLine(line);
                os.write((respLine + "\n").getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        } catch (Throwable ignored) {}
    }

    private static String eventDomainForStreamPath(String path) {
        switch (path) {
            case "/android/system/events": return "system";
            case "/android/apk/events": return "apk";
            case "/android/telephony/events": return "telephony";
            case "/android/net/events": return "net";
            case "/android/bluetooth/events": return "bluetooth";
            case "/android/ui/clipboard/events": return "ui/clipboard";
            case "/android/ui/notifications/events": return "ui/notifications";
            case "/android/hw/usb/events": return "hw/usb";
            case "/android/security/biometric/events": return "security/biometric";
            default: return null;
        }
    }

    private void handleOpenStream(LocalSocket sock, OutputStream os, String path) {
        Context ctx = getContext();
        if (ctx == null) ctx = SubstrateApp.getInstance();
        if (ctx == null || path == null) return;
        try { sock.setSoTimeout(0); } catch (Throwable ignored) {}

        String domain = eventDomainForStreamPath(path);
        if (domain != null) {
            streamDomainEvents(os, domain);
            return;
        }
        if (path.startsWith("/android/telephony/sims/") && path.endsWith("/sms_inbox.jsonl")) {
            String rest = path.substring("/android/telephony/sims/".length());
            int slash = rest.indexOf('/');
            int slot = (slash > 0) ? parseIntOr(rest.substring(0, slash), 1) : 1;
            streamSmsInbox(ctx, os, slot);
            return;
        }
        if ("/android/telephony/calls/audio_rx.pcm".equals(path)) {
            TelecomDialerService.TelephonyController tel = TelecomDialerService.getController(ctx);
            while (running) {
                byte[] chunk = tel.readVoiceRxPcmChunk();
                if (chunk.length > 0) {
                    try {
                        os.write(chunk);
                        os.flush();
                    } catch (IOException e) { break; }
                } else {
                    try { Thread.sleep(25L); } catch (InterruptedException e) { break; }
                }
            }
            return;
        }
        if (path.startsWith("/android/apk/packages/")
                && (path.endsWith("/io/stdout") || path.endsWith("/io/stderr"))) {
            String rem = path.substring("/android/apk/packages/".length());
            int slash = rem.indexOf('/');
            if (slash <= 0) return;
            String pkg = rem.substring(0, slash);
            boolean isErr = path.endsWith("/io/stderr");
            ApkStdioMux mux = ApkStdioMux.getInstance(ctx);
            while (running) {
                byte[] chunk = isErr ? mux.readPackageStderr(pkg) : mux.readPackageStdout(pkg);
                if (chunk.length > 0) {
                    try {
                        os.write(chunk);
                        os.flush();
                    } catch (IOException e) { break; }
                } else {
                    try { Thread.sleep(40L); } catch (InterruptedException e) { break; }
                }
            }
            return;
        }
        if (path.startsWith("/android/native/jobs/")
                && (path.endsWith("/io/stdout") || path.endsWith("/io/stderr"))) {
            String rem = path.substring("/android/native/jobs/".length());
            int slash = rem.indexOf('/');
            if (slash <= 0) return;
            String pid = rem.substring(0, slash);
            boolean isErr = path.endsWith("/io/stderr");
            NativeJobRecord job = nativeJobs.get(pid);
            if (job == null) return;
            while (running) {
                byte[] chunk = job.drainOut(isErr);
                if (chunk.length > 0) {
                    try {
                        os.write(chunk);
                        os.flush();
                    } catch (IOException e) { break; }
                } else {
                    synchronized (job.ioLock) {
                        boolean eof = isErr ? job.stderrEof : job.stdoutEof;
                        if (eof) break;
                        try { job.ioLock.wait(200L); } catch (InterruptedException e) { break; }
                    }
                }
            }
            return;
        }
        while (running) {
            try { Thread.sleep(500L); } catch (InterruptedException e) { break; }
        }
    }

    private void streamDomainEvents(OutputStream os, String domain) {
        BlockingQueue<byte[]> sq = new LinkedBlockingQueue<>(512);
        CopyOnWriteArrayList<BlockingQueue<byte[]>> subs =
                STREAM_SUBSCRIBERS.computeIfAbsent(domain, k -> new CopyOnWriteArrayList<>());
        subs.add(sq);
        try {
            Deque<String> hist = EVENT_STREAMS.get(domain);
            if (hist != null) {
                StringBuilder sb = new StringBuilder();
                synchronized (hist) {
                    for (String s : hist) sb.append(s);
                }
                if (sb.length() > 0) {
                    os.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                    os.flush();
                }
            }
            while (running) {
                byte[] chunk = sq.poll(500, TimeUnit.MILLISECONDS);
                if (chunk != null) {
                    os.write(chunk);
                    os.flush();
                }
            }
        } catch (Throwable ignored) {
        } finally {
            subs.remove(sq);
        }
    }

    private void streamSmsInbox(Context ctx, OutputStream os, int slot) {
        TelecomDialerService.TelephonyController tel = TelecomDialerService.getController(ctx);
        BlockingQueue<byte[]> sq = new LinkedBlockingQueue<>(256);
        CopyOnWriteArrayList<BlockingQueue<byte[]>> subs =
                STREAM_SUBSCRIBERS.computeIfAbsent("telephony", k -> new CopyOnWriteArrayList<>());
        subs.add(sq);
        try {
            String existing = tel.getSmsInboxJsonl(slot);
            if (existing != null && !existing.isEmpty()) {
                os.write(existing.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
            while (running) {
                byte[] chunk = sq.poll(500, TimeUnit.MILLISECONDS);
                if (chunk != null) {
                    String s = new String(chunk, StandardCharsets.UTF_8);
                    try {
                        JSONObject ev = new JSONObject(s);
                        if ("SMS_RECEIVED".equals(ev.optString("event")) && ev.optInt("slot", 1) == slot) {
                            os.write(chunk);
                            os.flush();
                        }
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {
        } finally {
            subs.remove(sq);
        }
    }

    public static int deadlineForPath(String path) {
        if (path == null) return RPC_DEADLINE_MS;
        if ("/android/security/luks_seal".equals(path)
                || "/android/native/start".equals(path)
                || "/android/native/exec".equals(path)) {
            return SLOW_RPC_DEADLINE_MS;
        }
        if (path.startsWith("/android/telephony/sims/") && path.endsWith("/ussd")) {
            return SLOW_RPC_DEADLINE_MS;
        }
        if (path.startsWith("/android/apk/packages/") && path.endsWith("/start")) {
            return SLOW_RPC_DEADLINE_MS;
        }
        return RPC_DEADLINE_MS;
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

            int deadlineMs = deadlineForPath(path);
            Future<RpcResult> fut = rpcWorkers.submit(() -> dispatch(op, path, data, b64));
            RpcResult res;
            try {
                res = fut.get(deadlineMs, TimeUnit.MILLISECONDS);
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
            return dispatchNative(ctx, op, rel.substring("native/".length()), textData, rawData);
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
                if (isWrite) {
                    int rc = eng.setCutoutMode(text);
                    if (rc == 0) emitEvent("system", "CUTOUT_CHANGED", "{\"mode\":\"" + text.trim() + "\"}");
                    return rcResult(rc);
                }
                return RpcResult.ok(eng.getCutoutMode());
            case "display/scale":
                return isWrite ? rcResult(eng.setUiScale(text)) : RpcResult.ok(eng.getUiScale());
            case "storage/sync_policy.json":
                return isWrite ? rcResult(eng.setSyncPolicyJson(text)) : RpcResult.ok(eng.getSyncPolicyJson());
            default:
                if (sub.startsWith("security/ca_certs/")) {
                    String certName = sub.substring("security/ca_certs/".length());
                    if (isWrite) {
                        if (raw.length == 0 || "__UNLINK__".equals(text.trim())) {
                            return rcResult(eng.uninstallCaCert(certName));
                        }
                        return rcResult(eng.installCaCert(certName, raw));
                    }
                    byte[] certDer = eng.getCaCertBytes(certName);
                    return certDer != null ? RpcResult.okBytes(certDer) : RpcResult.err(-2, "ENOENT");
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult dispatchNative(Context ctx, String op, String sub, String text, byte[] raw) {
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
            case "promote": {
                String target = text.trim();
                promotedElfs.put(target, "baremetal");
                try { Os.setxattr(target, "user.exec_mode", "baremetal".getBytes(StandardCharsets.UTF_8), 0); }
                catch (Throwable ignored) {}
                return RpcResult.ok("OK");
            }
            case "demote": {
                String target = text.trim();
                promotedElfs.remove(target);
                try { Os.removexattr(target, "user.exec_mode"); }
                catch (Throwable ignored) {}
                return RpcResult.ok("OK");
            }
            case "jobs":
            case "jobs/": {
                JSONArray arr = new JSONArray();
                for (String k : nativeJobs.keySet()) arr.put(k);
                return RpcResult.ok(arr.toString());
            }
            case "exec":
            case "start": {
                if ("off".equals(nativePolicy)) return RpcResult.err(-1, "EPERM");
                return launchNativeJob(ctx, text);
            }
            case "stop":
            case "kill": {
                int sig = "kill".equals(sub) ? 9 : 15;
                String target = text.trim();
                if ("all".equals(target)) {
                    for (NativeJobRecord jr : nativeJobs.values()) {
                        killNativeJobRecord(jr, sig);
                    }
                    nativeJobs.clear();
                } else {
                    NativeJobRecord jr = nativeJobs.remove(target);
                    if (jr != null) killNativeJobRecord(jr, sig);
                }
                return RpcResult.ok("OK");
            }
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
                    NativeJobRecord jr = nativeJobs.get(pid);
                    switch (leaf) {
                        case "state": {
                            if (jr == null) return RpcResult.ok("Z");
                            refreshNativeJobStats(ctx, jr);
                            return RpcResult.ok(jr.state);
                        }
                        case "host_pid": return RpcResult.ok(pid);
                        case "cores": {
                            if (isWrite) {
                                if (jr == null) return RpcResult.err(-2, "ENOENT");
                                jr.cores = text.trim();
                                setNativeJobAffinity(ctx, jr, jr.cores);
                                return RpcResult.ok("OK");
                            }
                            return RpcResult.ok(jr != null ? jr.cores : "0xff");
                        }
                        case "winch": {
                            if (jr == null) return RpcResult.err(-2, "ENOENT");
                            if (isWrite) {
                                String[] rcTok = text.trim().split("\\s+");
                                int cols = rcTok.length > 0 ? parseIntOr(rcTok[0], 80) : 80;
                                int rows = rcTok.length > 1 ? parseIntOr(rcTok[1], 24) : 24;
                                if (!jr.isUid2000) {
                                    sendRunnerWinch(deriveRunnerSockPath(SubstrateApp.resolveControlSocketPath(ctx)),
                                            jr.osPid, cols, rows);
                                }
                                killNativeJobRecord(jr, 28); // SIGWINCH
                            }
                            return RpcResult.ok("OK");
                        }
                        case "stats.json": {
                            if (jr == null) {
                                return RpcResult.ok("{\"pss_bytes\":0,\"cpu_ns\":0,\"io_bytes\":0}");
                            }
                            return RpcResult.ok(refreshNativeJobStats(ctx, jr));
                        }
                        case "stop":
                        case "kill": {
                            int sig = "kill".equals(leaf) ? 9 : 15;
                            if (jr != null) {
                                killNativeJobRecord(jr, sig);
                                jr.closeStdin();
                            }
                            return RpcResult.ok("OK");
                        }
                        case "io/stdin": {
                            if (jr == null) return RpcResult.err(-2, "ENOENT");
                            if ("CLOSE".equals(op)) {
                                jr.closeStdin();
                                return RpcResult.ok("OK");
                            }
                            if (isWrite) {
                                OutputStream sin = jr.stdinOs;
                                if (sin == null) return RpcResult.err(-32, "EPIPE");
                                try {
                                    sin.write(raw);
                                    sin.flush();
                                    return RpcResult.ok("OK");
                                } catch (IOException e) {
                                    jr.closeStdin();
                                    return RpcResult.err(-32, "EPIPE");
                                }
                            }
                            return RpcResult.ok("");
                        }
                        case "io/stdout":
                            return RpcResult.okBytes(jr != null ? jr.drainOut(false) : new byte[0]);
                        case "io/stderr":
                            return RpcResult.okBytes(jr != null ? jr.drainOut(true) : new byte[0]);
                        default:
                            return RpcResult.ok("");
                    }
                }
                return RpcResult.err(-2, "ENOENT");
        }
    }

    private RpcResult launchNativeJob(Context ctx, String specJson) {
        String exe = "";
        String cores = "0xff";
        String sysroot = "";
        JSONArray argvArr = null;
        try {
            JSONObject spec = new JSONObject(specJson);
            exe = spec.optString("exe", "");
            cores = spec.optString("cores", "0xff");
            sysroot = spec.optString("sysroot", "");
            argvArr = spec.optJSONArray("argv");
        } catch (Throwable t) {
            return RpcResult.err(-22, "EINVAL");
        }
        if ("tagged".equals(nativePolicy) && !promotedElfs.containsKey(exe)) {
            return RpcResult.ok("fallback_4k_uml");
        }

        IBinder b = uid2000Binder;
        if (b != null) {
            Parcel d = Parcel.obtain();
            Parcel r = Parcel.obtain();
            try {
                d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                d.writeString(specJson);
                b.transact(Uid2000Server.TX_EXEC_NATIVE, d, r, 0);
                r.readException();
                Bundle out = r.readBundle(ControlBus.class.getClassLoader());
                if (out != null && out.getInt("rc", -1) == 0) {
                    int hpid = out.getInt("host_pid", 0);
                    String pidStr = Integer.toString(hpid);
                    NativeJobRecord jr = new NativeJobRecord(pidStr, hpid, true, cores);
                    @SuppressWarnings("deprecation")
                    ParcelFileDescriptor inFd = out.getParcelable("stdin_fd");
                    @SuppressWarnings("deprecation")
                    ParcelFileDescriptor outFd = out.getParcelable("stdout_fd");
                    @SuppressWarnings("deprecation")
                    ParcelFileDescriptor errFd = out.getParcelable("stderr_fd");
                    if (inFd != null) jr.stdinOs = new ParcelFileDescriptor.AutoCloseOutputStream(inFd);
                    if (outFd != null) rpcWorkers.execute(() -> pumpNativeJobPipe(outFd, jr, false));
                    else jr.markEof(false);
                    if (errFd != null) rpcWorkers.execute(() -> pumpNativeJobPipe(errFd, jr, true));
                    else jr.markEof(true);
                    nativeJobs.put(pidStr, jr);
                    return RpcResult.ok(pidStr);
                }
            } catch (Throwable t) {
                return RpcResult.err(-5, t.getMessage());
            } finally {
                d.recycle();
                r.recycle();
            }
        }

        // Standalone APK daemon via native_runner_hostd.c SCM_RIGHTS socket
        String runnerSock = deriveRunnerSockPath(SubstrateApp.resolveControlSocketPath(ctx));
        ParcelFileDescriptor[] inPipe = null;
        ParcelFileDescriptor[] outPipe = null;
        ParcelFileDescriptor[] errPipe = null;
        try (LocalSocket sock = new LocalSocket()) {
            sock.connect(new LocalSocketAddress(runnerSock, LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setSoTimeout(3000);
            inPipe = ParcelFileDescriptor.createPipe();
            outPipe = ParcelFileDescriptor.createPipe();
            errPipe = ParcelFileDescriptor.createPipe();

            ByteBuffer bb = ByteBuffer.allocate(RUNNER_MSG_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            bb.putInt(RUNNER_MAGIC); // magic
            bb.putInt(4);            // cmd = START_ASYNC
            bb.putInt(0);            // target_pid
            bb.putInt(0);            // sig_or_cols
            bb.putInt(0);            // rows
            bb.putInt(parseCoreMaskInt(cores));
            writeFixedCString(bb, exe, 512);
            writeFixedCString(bb, sysroot, 512);

            ByteArrayOutputStream argBos = new ByteArrayOutputStream();
            if (argvArr != null) {
                for (int i = 1; i < argvArr.length(); i++) {
                    byte[] ab = argvArr.getString(i).getBytes(StandardCharsets.UTF_8);
                    if (argBos.size() + ab.length + 1 >= 1024) break;
                    argBos.write(ab);
                    argBos.write(0);
                }
            }
            byte[] argBytes = argBos.toByteArray();
            byte[] argField = new byte[1024];
            System.arraycopy(argBytes, 0, argField, 0, Math.min(argBytes.length, 1023));
            bb.put(argField);
            bb.putInt(argBytes.length);

            sock.setFileDescriptorsForSend(new FileDescriptor[] {
                    inPipe[0].getFileDescriptor(),
                    outPipe[1].getFileDescriptor(),
                    errPipe[1].getFileDescriptor()
            });
            sock.getOutputStream().write(bb.array());
            sock.getOutputStream().flush();

            try { inPipe[0].close(); } catch (IOException ignored) {}
            try { outPipe[1].close(); } catch (IOException ignored) {}
            try { errPipe[1].close(); } catch (IOException ignored) {}

            byte[] pidReply = new byte[4];
            InputStream is = sock.getInputStream();
            int off = 0;
            while (off < 4) {
                int r = is.read(pidReply, off, 4 - off);
                if (r < 0) break;
                off += r;
            }
            if (off < 4) {
                closePair(inPipe);
                closePair(outPipe);
                closePair(errPipe);
                return RpcResult.err(-5, "EIO");
            }
            int childPid = ByteBuffer.wrap(pidReply).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (childPid <= 0) {
                closePair(inPipe);
                closePair(outPipe);
                closePair(errPipe);
                return RpcResult.err(childPid < 0 ? childPid : -5, "ERR_SPAWN");
            }

            String pidStr = Integer.toString(childPid);
            NativeJobRecord jr = new NativeJobRecord(pidStr, childPid, false, cores);
            jr.stdinOs = new ParcelFileDescriptor.AutoCloseOutputStream(inPipe[1]);
            final ParcelFileDescriptor oRd = outPipe[0];
            final ParcelFileDescriptor eRd = errPipe[0];
            rpcWorkers.execute(() -> pumpNativeJobPipe(oRd, jr, false));
            rpcWorkers.execute(() -> pumpNativeJobPipe(eRd, jr, true));
            nativeJobs.put(pidStr, jr);
            return RpcResult.ok(pidStr);
        } catch (Throwable t) {
            closePair(inPipe);
            closePair(outPipe);
            closePair(errPipe);
            return RpcResult.err(-5, t.getMessage() != null ? t.getMessage() : "EIO");
        }
    }

    private static void pumpNativeJobPipe(ParcelFileDescriptor pfd, NativeJobRecord jr, boolean isStderr) {
        try (InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(pfd)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) {
                if (isStderr) jr.appendStderr(buf, n);
                else jr.appendStdout(buf, n);
            }
        } catch (Throwable ignored) {
        } finally {
            jr.markEof(isStderr);
        }
    }

    private void killNativeJobRecord(NativeJobRecord jr, int sig) {
        if (jr == null) return;
        if (jr.isUid2000 && uid2000Binder != null) {
            Parcel d = Parcel.obtain();
            Parcel r = Parcel.obtain();
            try {
                d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                d.writeInt(jr.osPid);
                d.writeInt(sig);
                uid2000Binder.transact(Uid2000Server.TX_KILL_JOB, d, r, 0);
                r.readException();
            } catch (Throwable ignored) {
            } finally {
                d.recycle();
                r.recycle();
            }
            return;
        }
        try {
            Os.kill(jr.osPid, sig);
        } catch (Throwable t) {
            Context ctx = getContext();
            if (ctx == null) ctx = SubstrateApp.getInstance();
            if (ctx != null) {
                sendRunnerControlCmd(deriveRunnerSockPath(SubstrateApp.resolveControlSocketPath(ctx)),
                        3, jr.osPid, sig, 0);
            }
        }
    }

    private void setNativeJobAffinity(Context ctx, NativeJobRecord jr, String coresHex) {
        if (jr.isUid2000 && uid2000Binder != null) {
            Parcel d = Parcel.obtain();
            Parcel r = Parcel.obtain();
            try {
                d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                d.writeInt(jr.osPid);
                d.writeString(coresHex);
                uid2000Binder.transact(Uid2000Server.TX_SET_AFFINITY, d, r, 0);
                r.readException();
            } catch (Throwable ignored) {
            } finally {
                d.recycle();
                r.recycle();
            }
            return;
        }
        sendRunnerControlCmd(deriveRunnerSockPath(SubstrateApp.resolveControlSocketPath(ctx)),
                6, jr.osPid, 0, parseCoreMaskInt(coresHex));
    }

    private String refreshNativeJobStats(Context ctx, NativeJobRecord jr) {
        if (jr.isUid2000 && uid2000Binder != null) {
            Parcel d = Parcel.obtain();
            Parcel r = Parcel.obtain();
            try {
                d.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                d.writeInt(jr.osPid);
                uid2000Binder.transact(Uid2000Server.TX_JOB_STATS, d, r, 0);
                r.readException();
                String json = r.readString();
                if (json != null && !json.isEmpty()) {
                    JSONObject o = new JSONObject(json);
                    if (!o.optBoolean("running", false)) jr.state = "Z";
                    return json;
                }
            } catch (Throwable ignored) {
            } finally {
                d.recycle();
                r.recycle();
            }
        } else {
            String runnerSock = deriveRunnerSockPath(SubstrateApp.resolveControlSocketPath(ctx));
            try (LocalSocket sock = new LocalSocket()) {
                sock.connect(new LocalSocketAddress(runnerSock, LocalSocketAddress.Namespace.FILESYSTEM));
                sock.setSoTimeout(200);
                ByteBuffer bb = ByteBuffer.allocate(RUNNER_MSG_BYTES).order(ByteOrder.LITTLE_ENDIAN);
                bb.putInt(RUNNER_MAGIC);
                bb.putInt(5); // JOB_INFO
                bb.putInt(jr.osPid);
                sock.getOutputStream().write(bb.array());
                sock.getOutputStream().flush();
                BufferedReader br = new BufferedReader(
                        new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                String line = br.readLine();
                if (line != null && !line.isEmpty()) {
                    JSONObject o = new JSONObject(line);
                    if (!o.optBoolean("running", false)) jr.state = "Z";
                    return line;
                }
            } catch (Throwable ignored) {}
        }
        return "{\"pss_bytes\":0,\"cpu_ns\":0,\"io_bytes\":0}";
    }

    private static void sendRunnerControlCmd(
            String runnerSock, int cmd, int targetPid, int sigOrCols, int affinityMask) {
        try (LocalSocket sock = new LocalSocket()) {
            sock.connect(new LocalSocketAddress(runnerSock, LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setSoTimeout(200);
            ByteBuffer bb = ByteBuffer.allocate(RUNNER_MSG_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            bb.putInt(RUNNER_MAGIC);
            bb.putInt(cmd);
            bb.putInt(targetPid);
            bb.putInt(sigOrCols);
            bb.putInt(0);
            bb.putInt(affinityMask);
            sock.getOutputStream().write(bb.array());
            sock.getOutputStream().flush();
            byte[] ack = new byte[4];
            sock.getInputStream().read(ack);
        } catch (Throwable ignored) {}
    }

    private static void sendRunnerWinch(String runnerSock, int targetPid, int cols, int rows) {
        try (LocalSocket sock = new LocalSocket()) {
            sock.connect(new LocalSocketAddress(runnerSock, LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setSoTimeout(200);
            ByteBuffer bb = ByteBuffer.allocate(RUNNER_MSG_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            bb.putInt(RUNNER_MAGIC);
            bb.putInt(2); // WINCH
            bb.putInt(targetPid);
            bb.putInt(cols);
            bb.putInt(rows);
            bb.putInt(0);
            sock.getOutputStream().write(bb.array());
            sock.getOutputStream().flush();
            byte[] ack = new byte[4];
            sock.getInputStream().read(ack);
        } catch (Throwable ignored) {}
    }

    private static String deriveRunnerSockPath(String controlSock) {
        if (controlSock == null || controlSock.isEmpty()) return "/run/substrate-native-runner.sock";
        int slash = controlSock.lastIndexOf('/');
        String base = (slash >= 0) ? controlSock.substring(slash + 1) : controlSock;
        if (base.contains("native")) return controlSock;
        if (slash >= 0) return controlSock.substring(0, slash) + "/substrate-native-runner.sock";
        return "substrate-native-runner.sock";
    }

    private static void writeFixedCString(ByteBuffer bb, String s, int cap) {
        byte[] dst = new byte[cap];
        if (s != null && !s.isEmpty()) {
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            System.arraycopy(b, 0, dst, 0, Math.min(b.length, cap - 1));
        }
        bb.put(dst);
    }

    private static int parseCoreMaskInt(String cores) {
        if (cores == null || cores.trim().isEmpty()) return 0xFF;
        String clean = cores.trim().replaceFirst("^0[xX]", "");
        try { return (int) Long.parseLong(clean, 16); } catch (Throwable t) { return 0xFF; }
    }

    private static void closePair(ParcelFileDescriptor[] pair) {
        if (pair == null) return;
        for (ParcelFileDescriptor pfd : pair) {
            if (pfd != null) {
                try { pfd.close(); } catch (IOException ignored) {}
            }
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
                        case "fb":
                            return RpcResult.okBytes(mux.getPackageFramebufferSvdf(pkg));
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
            case "devices":
            case "devices/":
                return RpcResult.ok(hb.listBtDevicesJson());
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
                if (isWrite) {
                    int val = parseIntOr(text, 128);
                    int rc = hb.setBrightness(val);
                    if (rc == 0) emitEvent("system", "BRIGHTNESS_CHANGED", "{\"value\":" + val + "}");
                    return rcResult(rc);
                }
                return RpcResult.ok(Integer.toString(hb.getBrightness()));
            case "display/auto_brightness":
                return isWrite ? rcResult(hb.setAutoBrightness("1".equals(text.trim())))
                        : RpcResult.ok(hb.isAutoBrightness() ? "1" : "0");
            case "display/refresh_rate":
                if (isWrite) {
                    int hz = parseIntOr(text, -1);
                    if (hz != 60 && hz != 90 && hz != 120) return RpcResult.err(-22, "EINVAL");
                    fallbackRefreshHz = hz;
                    if (act != null) act.setRefreshHz(hz);
                    else ResourceGovernor.getInstance(ctx).setActiveRefreshHz(hz);
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(Integer.toString(act != null ? act.getRefreshHz() : fallbackRefreshHz));
            case "display/dpi":
                if (isWrite) {
                    int dpi = parseIntOr(text, -1);
                    if (dpi < 120 || dpi > 960) return RpcResult.err(-22, "EINVAL");
                    fallbackDensityDpi = dpi;
                    if (act != null) act.setDensityDpi(dpi);
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(Integer.toString(act != null ? act.getDensityDpi() : fallbackDensityDpi));
            case "display/external_mode":
                if (isWrite) {
                    String m = text.trim();
                    if (!"mirror".equals(m) && !"native_curtain".equals(m)) return RpcResult.err(-22, "EINVAL");
                    fallbackExternalMode = m;
                    if (act != null) act.setExternalMode(m);
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok(act != null ? act.getExternalMode() : fallbackExternalMode);
            case "display/oled_curtain":
                if (isWrite) {
                    boolean eng = "1".equals(text.trim());
                    fallbackOledCurtain = eng;
                    if (act != null) act.setOledCurtain(eng);
                    return RpcResult.ok("OK");
                }
                return RpcResult.ok((act != null ? act.isOledCurtainEngaged() : fallbackOledCurtain) ? "1" : "0");
            case "audio/state.json": {
                SubstrateMediaService sms = SubstrateMediaService.getActiveInstance();
                return RpcResult.ok(sms != null ? sms.getAudioStateJson()
                        : "{\"sample_rate_hz\":48000,\"quantum_frames\":256,\"ring_bytes\":65536,\"xruns\":0,\"route\":\"speaker\"}");
            }
            case "audio/volume_media":
                if (isWrite) {
                    int pct = parseIntOr(text, 50);
                    int rc = hb.setVolumePercent(AudioManager.STREAM_MUSIC, pct);
                    if (rc == 0) emitEvent("system", "VOLUME_CHANGED", "{\"value\":" + pct + "}");
                    return rcResult(rc);
                }
                return RpcResult.ok(Integer.toString(hb.getVolumePercent(AudioManager.STREAM_MUSIC)));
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
                    String action = req.optString("action", "unseal");
                    if ("verify_failed".equals(action)) {
                        return RpcResult.ok(boot.recordLuksVerifyResult(false));
                    }
                    if ("verify_succeeded".equals(action)) {
                        return RpcResult.ok(boot.recordLuksVerifyResult(true));
                    }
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
