package dev.substrate.debian.engine;

import android.app.ActivityManagerNative;
import android.app.IActivityManager;
import android.content.IContentProvider;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.system.Os;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Executed via app_process under com.android.shell (UID 2000, u:r:shell:s0).
 * Immediately grants WRITE_SECURE_SETTINGS, locks adb_wifi_enabled=0, disables Android 17
 * MemoryLimiter and PhantomProcessList limits, registers its Binder into ControlBus via
 * IActivityManager.getContentProviderExternal(), and serves per-PID logd demux,
 * /Android/{data,obb} FD handoffs, and bare-metal BLAKE3-cached native execution.
 */
public final class Uid2000Server extends Binder {
    public static final String DESCRIPTOR = "dev.substrate.debian.IUid2000Broker";
    public static final String NATIVE_CACHE_DIR = "/data/local/tmp/substrate-native-cache";

    public static final int TX_PING = IBinder.FIRST_CALL_TRANSACTION + 0;
    public static final int TX_EXEC_NATIVE = IBinder.FIRST_CALL_TRANSACTION + 1;
    public static final int TX_START_LOGD_STREAM = IBinder.FIRST_CALL_TRANSACTION + 2;
    public static final int TX_STOP_LOGD_STREAM = IBinder.FIRST_CALL_TRANSACTION + 3;
    public static final int TX_OPEN_STORAGE_FD = IBinder.FIRST_CALL_TRANSACTION + 4;
    public static final int TX_SHELL_CMD = IBinder.FIRST_CALL_TRANSACTION + 5;
    public static final int TX_CACHE_STATS = IBinder.FIRST_CALL_TRANSACTION + 6;
    public static final int TX_CACHE_PURGE = IBinder.FIRST_CALL_TRANSACTION + 7;

    private final ExecutorService workers = Executors.newCachedThreadPool();
    private final ConcurrentHashMap<Integer, Process> logdProcesses = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, Process> nativeProcesses = new ConcurrentHashMap<>();
    private final File cacheDir = new File(NATIVE_CACHE_DIR);
    private volatile long cacheHits = 0L;
    private volatile long cacheMisses = 0L;

    private Uid2000Server() {
        if (!cacheDir.exists()) {
            cacheDir.mkdirs();
        }
        try { Os.chmod(cacheDir.getAbsolutePath(), 0755); } catch (Throwable ignored) {}
    }

    public static void main(String[] args) {
        String pkg = "dev.substrate.debian";
        String authority = "dev.substrate.debian.controlbus";
        for (int i = 0; i + 1 < args.length; i++) {
            if ("--pkg".equals(args[i])) pkg = args[i + 1];
            if ("--authority".equals(args[i])) authority = args[i + 1];
        }

        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }

        applyShellPrivilegeAndMemoryLimiterBypass(pkg);

        Uid2000Server server = new Uid2000Server();
        server.registerWithControlBus(authority);
        Looper.loop();
    }

    private static void applyShellPrivilegeAndMemoryLimiterBypass(String pkg) {
        // Immediate ADB lockdown + WRITE_SECURE_SETTINGS grant
        runShell("pm grant " + pkg + " android.permission.WRITE_SECURE_SETTINGS");
        runShell("settings put global adb_wifi_enabled 0");

        // Disarm Android 17 MemoryLimiter and PhantomProcessList limits (references/07)
        runShell("am memory-limiter ignore " + pkg);
        runShell("device_config set_sync_disabled_for_tests persistent");
        runShell("device_config put activity_manager max_phantom_processes 2147483647");
        runShell("settings put global settings_enable_monitor_phantom_procs false");
    }

    private void registerWithControlBus(String authority) {
        try {
            IActivityManager iam = null;
            try {
                iam = ActivityManagerNative.getDefault();
            } catch (Throwable ignored) {}
            if (iam == null) {
                IBinder b = ServiceManager.getService("activity");
                iam = IActivityManager.Stub.asInterface(b);
            }
            if (iam == null) return;

            IBinder token = new Binder();
            Object holder = invokeGetContentProviderExternal(iam, authority, token);
            if (holder == null) return;

            IContentProvider provider = extractProvider(holder);
            if (provider == null) return;

            Bundle extras = new Bundle();
            extras.putBinder("uid2000_binder", this);
            extras.putInt("uid", android.os.Process.myUid());
            extras.putInt("pid", android.os.Process.myPid());
            extras.putString("cache_dir", cacheDir.getAbsolutePath());

            invokeProviderCall(provider, authority, "register_uid2000_binder", "uid2000", extras);
        } catch (Throwable t) {
            System.err.println("Uid2000Server registration failed: " + t.getMessage());
        }
    }

    private static Object invokeGetContentProviderExternal(IActivityManager iam, String auth, IBinder token) {
        for (Method m : iam.getClass().getMethods()) {
            if (!"getContentProviderExternal".equals(m.getName())) continue;
            Class<?>[] pt = m.getParameterTypes();
            try {
                if (pt.length == 4) {
                    return m.invoke(iam, auth, 0, token, "*uid2000*");
                } else if (pt.length == 3) {
                    return m.invoke(iam, auth, 0, token);
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    private static IContentProvider extractProvider(Object holder) {
        try {
            return (IContentProvider) holder.getClass().getField("provider").get(holder);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void invokeProviderCall(
            IContentProvider provider, String auth, String method, String arg, Bundle extras)
            throws Exception {
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                android.content.AttributionSource attr = android.content.AttributionSource.myAttributionSource();
                provider.call(attr, auth, method, arg, extras);
                return;
            } catch (Throwable ignored) {}
        }
        for (Method m : provider.getClass().getMethods()) {
            if (!"call".equals(m.getName())) continue;
            Class<?>[] pt = m.getParameterTypes();
            if (pt.length == 5 && pt[0] == String.class) {
                m.invoke(provider, "com.android.shell", auth, method, arg, extras);
                return;
            } else if (pt.length == 6 && pt[0] == String.class) {
                m.invoke(provider, "com.android.shell", null, auth, method, arg, extras);
                return;
            } else if (pt.length == 4 && pt[0] == String.class) {
                m.invoke(provider, "com.android.shell", method, arg, extras);
                return;
            }
        }
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
        if (code == INTERFACE_TRANSACTION) {
            reply.writeString(DESCRIPTOR);
            return true;
        }
        switch (code) {
            case TX_PING:
                data.enforceInterface(DESCRIPTOR);
                reply.writeNoException();
                reply.writeInt(android.os.Process.myUid());
                return true;

            case TX_EXEC_NATIVE: {
                data.enforceInterface(DESCRIPTOR);
                String jsonSpec = data.readString();
                Bundle out = handleExecNative(jsonSpec);
                reply.writeNoException();
                reply.writeBundle(out);
                return true;
            }

            case TX_START_LOGD_STREAM: {
                data.enforceInterface(DESCRIPTOR);
                int targetPid = data.readInt();
                Bundle out = startLogdDemux(targetPid);
                reply.writeNoException();
                reply.writeBundle(out);
                return true;
            }

            case TX_STOP_LOGD_STREAM: {
                data.enforceInterface(DESCRIPTOR);
                int targetPid = data.readInt();
                stopLogdDemux(targetPid);
                reply.writeNoException();
                return true;
            }

            case TX_OPEN_STORAGE_FD: {
                data.enforceInterface(DESCRIPTOR);
                String relPath = data.readString();
                boolean writable = data.readInt() != 0;
                ParcelFileDescriptor pfd = openAndroidStorageFd(relPath, writable);
                reply.writeNoException();
                if (pfd != null) {
                    reply.writeInt(1);
                    pfd.writeToParcel(reply, ParcelableFlagsZero());
                    try { pfd.close(); } catch (IOException ignored) {}
                } else {
                    reply.writeInt(0);
                }
                return true;
            }

            case TX_SHELL_CMD: {
                data.enforceInterface(DESCRIPTOR);
                String cmd = data.readString();
                String res = runShellCapture(cmd);
                reply.writeNoException();
                reply.writeString(res);
                return true;
            }

            case TX_CACHE_STATS: {
                data.enforceInterface(DESCRIPTOR);
                reply.writeNoException();
                reply.writeString(getCacheStatsJson());
                return true;
            }

            case TX_CACHE_PURGE: {
                data.enforceInterface(DESCRIPTOR);
                purgeCache();
                reply.writeNoException();
                reply.writeInt(0);
                return true;
            }

            default:
                return super.onTransact(code, data, reply, flags);
        }
    }

    private static int ParcelableFlagsZero() {
        return 0;
    }

    private Bundle handleExecNative(String jsonSpec) {
        Bundle b = new Bundle();
        try {
            JSONObject spec = new JSONObject(jsonSpec);
            String exe = spec.getString("exe");
            String cores = spec.optString("cores", "");
            String cwd = spec.optString("cwd", "/data/local/tmp");
            JSONArray argvArr = spec.optJSONArray("argv");

            String launchBin = stageInNativeCacheIfReadable(exe);
            java.util.List<String> cmd = new java.util.ArrayList<>();
            if (!cores.isEmpty()) {
                cmd.add("taskset");
                cmd.add(cores);
            }
            cmd.add(launchBin);
            if (argvArr != null) {
                for (int i = 0; i < argvArr.length(); i++) {
                    cmd.add(argvArr.getString(i));
                }
            }

            ProcessBuilder pb = new ProcessBuilder(cmd);
            File cwdFile = new File(cwd);
            if (cwdFile.isDirectory()) pb.directory(cwdFile);

            Process proc = pb.start();
            int hostPid = extractPid(proc);
            nativeProcesses.put(hostPid, proc);

            ParcelFileDescriptor[] stdinPipe = ParcelFileDescriptor.createPipe();
            ParcelFileDescriptor[] stdoutPipe = ParcelFileDescriptor.createPipe();
            ParcelFileDescriptor[] stderrPipe = ParcelFileDescriptor.createPipe();

            workers.execute(() -> pumpStream(
                    new ParcelFileDescriptor.AutoCloseInputStream(stdinPipe[0]), proc.getOutputStream()));
            workers.execute(() -> pumpStream(
                    proc.getInputStream(), new ParcelFileDescriptor.AutoCloseOutputStream(stdoutPipe[1])));
            workers.execute(() -> pumpStream(
                    proc.getErrorStream(), new ParcelFileDescriptor.AutoCloseOutputStream(stderrPipe[1])));

            b.putInt("rc", 0);
            b.putInt("host_pid", hostPid);
            b.putParcelable("stdin_fd", stdinPipe[1]);
            b.putParcelable("stdout_fd", stdoutPipe[0]);
            b.putParcelable("stderr_fd", stderrPipe[0]);
            try { stdinPipe[1].close(); } catch (IOException ignored) {}
            try { stdoutPipe[0].close(); } catch (IOException ignored) {}
            try { stderrPipe[0].close(); } catch (IOException ignored) {}
        } catch (Throwable t) {
            b.putInt("rc", -1);
            b.putString("error", t.getMessage());
        }
        return b;
    }

    private String stageInNativeCacheIfReadable(String exePath) {
        File src = new File(exePath);
        if (!src.isFile() || !src.canRead()) {
            return exePath;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16384];
            try (FileInputStream fis = new FileInputStream(src)) {
                int r;
                while ((r = fis.read(buf)) > 0) md.update(buf, 0, r);
            }
            byte[] digest = md.digest();
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte v : digest) {
                hex.append(Character.forDigit((v >>> 4) & 0xF, 16));
                hex.append(Character.forDigit(v & 0xF, 16));
            }
            File cached = new File(cacheDir, hex.toString());
            if (cached.isFile() && cached.length() == src.length()) {
                cacheHits++;
                return cached.getAbsolutePath();
            }
            cacheMisses++;
            File tmp = new File(cacheDir, hex.toString() + ".tmp");
            try (FileInputStream fis = new FileInputStream(src);
                 FileOutputStream fos = new FileOutputStream(tmp)) {
                int r;
                while ((r = fis.read(buf)) > 0) fos.write(buf, 0, r);
            }
            Os.chmod(tmp.getAbsolutePath(), 0555);
            if (!tmp.renameTo(cached)) {
                tmp.delete();
                return exePath;
            }
            return cached.getAbsolutePath();
        } catch (Throwable t) {
            return exePath;
        }
    }

    private Bundle startLogdDemux(int targetPid) {
        Bundle b = new Bundle();
        stopLogdDemux(targetPid);
        try {
            ParcelFileDescriptor[] outPipe = ParcelFileDescriptor.createPipe();
            ParcelFileDescriptor[] errPipe = ParcelFileDescriptor.createPipe();

            Process p = new ProcessBuilder(
                    "logcat", "-v", "brief", "--pid=" + targetPid)
                    .redirectErrorStream(true)
                    .start();
            logdProcesses.put(targetPid, p);

            workers.execute(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
                     OutputStream stdout = new ParcelFileDescriptor.AutoCloseOutputStream(outPipe[1]);
                     OutputStream stderr = new ParcelFileDescriptor.AutoCloseOutputStream(errPipe[1])) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        byte[] bytes = (line + "\n").getBytes(StandardCharsets.UTF_8);
                        if (line.startsWith("W/") || line.startsWith("E/") || line.startsWith("F/")
                                || line.contains("AndroidRuntime") || line.contains("DEBUG")) {
                            stderr.write(bytes);
                            stderr.flush();
                        } else {
                            stdout.write(bytes);
                            stdout.flush();
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    logdProcesses.remove(targetPid);
                }
            });

            b.putInt("rc", 0);
            b.putParcelable("stdout_fd", outPipe[0]);
            b.putParcelable("stderr_fd", errPipe[0]);
        } catch (Throwable t) {
            b.putInt("rc", -1);
            b.putString("error", t.getMessage());
        }
        return b;
    }

    private void stopLogdDemux(int targetPid) {
        Process p = logdProcesses.remove(targetPid);
        if (p != null) {
            try { p.destroyForcibly(); } catch (Throwable ignored) {}
        }
    }

    private ParcelFileDescriptor openAndroidStorageFd(String relPath, boolean writable) {
        if (relPath == null || relPath.contains("..")) return null;
        if (!relPath.startsWith("Android/data") && !relPath.startsWith("Android/obb")) {
            return null;
        }
        try {
            File target = new File("/storage/emulated/0", relPath);
            int mode = writable
                    ? (ParcelFileDescriptor.MODE_READ_WRITE | ParcelFileDescriptor.MODE_CREATE)
                    : ParcelFileDescriptor.MODE_READ_ONLY;
            return ParcelFileDescriptor.open(target, mode);
        } catch (Throwable t) {
            return null;
        }
    }

    private String getCacheStatsJson() {
        long bytes = 0L;
        File[] files = cacheDir.listFiles();
        int count = 0;
        if (files != null) {
            for (File f : files) {
                if (f.isFile()) {
                    bytes += f.length();
                    count++;
                }
            }
        }
        return "{\"hits\":" + cacheHits
                + ",\"misses\":" + cacheMisses
                + ",\"entries\":" + count
                + ",\"bytes\":" + bytes + "}";
    }

    private void purgeCache() {
        File[] files = cacheDir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isFile()) {
                try { Os.chmod(f.getAbsolutePath(), 0644); } catch (Throwable ignored) {}
                f.delete();
            }
        }
    }

    private static int extractPid(Process p) {
        try {
            return (int) p.pid();
        } catch (Throwable t) {
            try {
                java.lang.reflect.Field f = p.getClass().getDeclaredField("pid");
                f.setAccessible(true);
                return f.getInt(p);
            } catch (Throwable ignored) {
                return System.identityHashCode(p);
            }
        }
    }

    private static void pumpStream(InputStream in, OutputStream out) {
        try (InputStream is = in; OutputStream os = out) {
            byte[] buf = new byte[8192];
            int r;
            while ((r = is.read(buf)) > 0) {
                os.write(buf, 0, r);
                os.flush();
            }
        } catch (Throwable ignored) {}
    }

    private static void runShell(String cmd) {
        try {
            Process p = new ProcessBuilder("sh", "-c", cmd).redirectErrorStream(true).start();
            p.waitFor();
        } catch (Throwable ignored) {}
    }

    private static String runShellCapture(String cmd) {
        try {
            Process p = new ProcessBuilder("sh", "-c", cmd).redirectErrorStream(true).start();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append('\n');
            }
            p.waitFor();
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }
}
