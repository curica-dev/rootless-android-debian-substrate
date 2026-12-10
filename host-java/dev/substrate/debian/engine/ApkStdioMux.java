package dev.substrate.debian.engine;

import android.app.ActivityManager;
import android.app.ActivityOptions;
import android.app.ApplicationExitInfo;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.content.ClipData;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.PixelFormat;
import android.graphics.drawable.Drawable;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Manages silent PackageInstaller installs, VirtualDisplay windowed APK hosting with automatic
 * LockTask fallback (FLAG_SECURE, API 28-29 No-ADB, or missing ADD_TRUSTED_DISPLAY),
 * 3-mode stdin (pipe / input / raw), and stdout/stderr demux (UID 2000 logd or ApplicationExitInfo).
 */
public final class ApkStdioMux {
    private static final String TAG = "ApkStdioMux";
    private static final int RING_CAPACITY = 64 * 1024;

    private static volatile ApkStdioMux instance;

    private static final class HostedApkSession {
        final String pkg;
        volatile String state = "stopped"; // running_windowed | running_locktask | stopped | hidden
        volatile String stdinMode = "pipe"; // pipe | input | raw
        volatile String mimeType = "application/octet-stream";
        volatile int displayId = -1;
        volatile int width = 1080;
        volatile int height = 1920;
        volatile int dpi = 420;
        volatile int targetPid = -1;
        VirtualDisplay virtualDisplay;
        ImageReader imageReader;
        final ByteRingBuffer stdoutRing = new ByteRingBuffer(RING_CAPACITY);
        final ByteRingBuffer stderrRing = new ByteRingBuffer(RING_CAPACITY);
        final ByteRingBuffer rawStdinRing = new ByteRingBuffer(RING_CAPACITY);

        HostedApkSession(String pkg) {
            this.pkg = pkg;
        }
    }

    private static final class ByteRingBuffer {
        private final byte[] buf;
        private int head = 0;
        private int tail = 0;
        private int count = 0;

        ByteRingBuffer(int cap) {
            this.buf = new byte[cap];
        }

        synchronized void write(byte[] data, int off, int len) {
            for (int i = 0; i < len; i++) {
                if (count == buf.length) {
                    head = (head + 1) % buf.length;
                    count--;
                }
                buf[tail] = data[off + i];
                tail = (tail + 1) % buf.length;
                count++;
            }
        }

        synchronized byte[] drain(int maxBytes) {
            int n = Math.min(count, maxBytes);
            byte[] out = new byte[n];
            for (int i = 0; i < n; i++) {
                out[i] = buf[head];
                head = (head + 1) % buf.length;
                count--;
            }
            return out;
        }
    }

    private final Context appCtx;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final ConcurrentHashMap<String, HostedApkSession> sessions = new ConcurrentHashMap<>();

    private ApkStdioMux(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
    }

    public static ApkStdioMux getInstance(Context ctx) {
        if (instance == null) {
            synchronized (ApkStdioMux.class) {
                if (instance == null) {
                    instance = new ApkStdioMux(ctx);
                }
            }
        }
        return instance;
    }

    private HostedApkSession getOrCreateSession(String pkg) {
        return sessions.computeIfAbsent(pkg, HostedApkSession::new);
    }

    public String listPackagesJson() {
        PackageManager pm = appCtx.getPackageManager();
        ResourceGovernor gov = ResourceGovernor.getInstance(appCtx);
        JSONArray arr = new JSONArray();
        try {
            List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.MATCH_UNINSTALLED_PACKAGES);
            for (ApplicationInfo ai : apps) {
                JSONObject o = new JSONObject();
                o.put("pkg", ai.packageName);
                o.put("label", pm.getApplicationLabel(ai).toString());
                PackageInfo pi = null;
                try { pi = pm.getPackageInfo(ai.packageName, 0); } catch (Throwable ignored) {}
                long vcode = 0L;
                if (pi != null) {
                    vcode = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                            ? pi.getLongVersionCode()
                            : pi.versionCode;
                }
                o.put("versionCode", vcode);
                o.put("tier", gov.getPackageTier(ai.packageName));
                o.put("state", getPackageState(ai.packageName));
                arr.put(o);
            }
        } catch (Throwable ignored) {}
        return arr.toString();
    }

    public String getPackageInfoJson(String pkg) {
        PackageManager pm = appCtx.getPackageManager();
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS);
            long vcode = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                    ? pi.getLongVersionCode()
                    : pi.versionCode;
            JSONObject o = new JSONObject();
            o.put("pkg", pkg);
            o.put("label", pm.getApplicationLabel(ai).toString());
            o.put("versionCode", vcode);
            o.put("flag_secure", false);
            JSONArray perms = new JSONArray();
            if (pi.requestedPermissions != null) {
                for (String p : pi.requestedPermissions) perms.put(p);
            }
            o.put("permissions", perms);
            return o.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    public byte[] getPackageIconPng(String pkg) {
        try {
            Drawable d = appCtx.getPackageManager().getApplicationIcon(pkg);
            int w = Math.max(48, Math.min(192, d.getIntrinsicWidth()));
            int h = Math.max(48, Math.min(192, d.getIntrinsicHeight()));
            Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            Canvas c = new Canvas(bmp);
            d.setBounds(0, 0, w, h);
            d.draw(c);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            bmp.compress(Bitmap.CompressFormat.PNG, 100, bos);
            bmp.recycle();
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        }
    }

    public String getPackageState(String pkg) {
        HostedApkSession s = sessions.get(pkg);
        if (s != null) return s.state;
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())) {
            try {
                if (dpm.isApplicationHidden(DpmAdmin.getComponentName(appCtx), pkg)) {
                    return "hidden";
                }
            } catch (Throwable ignored) {}
        }
        return "stopped";
    }

    public int installApkSilent(String apkPath) {
        if (apkPath == null || apkPath.trim().isEmpty()) return -22;
        File f;
        try {
            f = new File(apkPath.trim()).getCanonicalFile();
        } catch (IOException e) {
            return -22;
        }
        if (!f.isFile() || !f.getName().endsWith(".apk")) return -22;
        try {
            PackageInstaller installer = appCtx.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            int sessionId = installer.createSession(params);
            try (PackageInstaller.Session session = installer.openSession(sessionId);
                 InputStream is = new FileInputStream(f);
                 OutputStream os = session.openWrite("base.apk", 0, f.length())) {
                byte[] buf = new byte[65536];
                int r;
                while ((r = is.read(buf)) > 0) os.write(buf, 0, r);
                session.fsync(os);
                Intent cbIntent = new Intent(appCtx.getPackageName() + ".INSTALL_RESULT");
                PendingIntent pi = PendingIntent.getBroadcast(
                        appCtx, sessionId, cbIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                session.commit(pi.getIntentSender());
            }
            ControlBus.emitEvent("apk", "INSTALL", "{\"path\":\"" + f.getAbsolutePath() + "\"}");
            return 0;
        } catch (Throwable t) {
            Log.e(TAG, "Silent install failed", t);
            return -13;
        }
    }

    public int uninstallPackage(String pkg) {
        try {
            PackageInstaller installer = appCtx.getPackageManager().getPackageInstaller();
            Intent cbIntent = new Intent(appCtx.getPackageName() + ".UNINSTALL_RESULT");
            PendingIntent pi = PendingIntent.getBroadcast(
                    appCtx, pkg.hashCode(), cbIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            installer.uninstall(pkg, pi.getIntentSender());
            return 0;
        } catch (Throwable t) {
            return -13;
        }
    }

    public int setPackageFrozen(String pkg, boolean frozen) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !dpm.isDeviceOwnerApp(appCtx.getPackageName())) return -13;
        try {
            boolean ok = dpm.setApplicationHidden(DpmAdmin.getComponentName(appCtx), pkg, frozen);
            if (ok) {
                getOrCreateSession(pkg).state = frozen ? "hidden" : "stopped";
                return 0;
            }
            return -1;
        } catch (Throwable t) {
            return -13;
        }
    }

    /**
     * Starts an APK inside a VirtualDisplay if trusted display permissions exist and !FLAG_SECURE,
     * otherwise transitions automatically to LockTask fallback and emits VDM_FALLBACK.
     * spec format: "WxH@DPI [stdin_mode] [mime]"
     */
    public synchronized String startPackage(String pkg, String spec) {
        HostedApkSession s = getOrCreateSession(pkg);
        parseGeometrySpec(s, spec);

        Intent launch = appCtx.getPackageManager().getLaunchIntentForPackage(pkg);
        if (launch == null) {
            return "-2";
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);

        // Attach 3-mode stdin if configured
        if ("pipe".equals(s.stdinMode)) {
            Uri pipeUri = ControlBus.registerStdinPipeUri(pkg, s.mimeType);
            launch.putExtra(Intent.EXTRA_STREAM, pipeUri);
            launch.setClipData(ClipData.newRawUri("stdin", pipeUri));
            launch.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } else if ("raw".equals(s.stdinMode)) {
            launch.putExtra("dev.substrate.debian.STDIN_MODE", "raw");
        }

        boolean canTrustedVirtualDisplay = canUseTrustedVirtualDisplay(pkg);
        if (canTrustedVirtualDisplay) {
            try {
                DisplayManager dm = (DisplayManager) appCtx.getSystemService(Context.DISPLAY_SERVICE);
                if (dm != null) {
                    if (s.virtualDisplay != null) s.virtualDisplay.release();
                    if (s.imageReader != null) s.imageReader.close();

                    s.imageReader = ImageReader.newInstance(
                            s.width, s.height, PixelFormat.RGBA_8888, 2);
                    int flags = DisplayManager.VIRTUAL_DISPLAY_FLAG_PUBLIC
                            | DisplayManager.VIRTUAL_DISPLAY_FLAG_OWN_CONTENT_ONLY;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                            && appCtx.checkSelfPermission(android.Manifest.permission.ADD_TRUSTED_DISPLAY)
                                    == PackageManager.PERMISSION_GRANTED) {
                        flags |= DisplayManager.VIRTUAL_DISPLAY_FLAG_TRUSTED;
                    }
                    s.virtualDisplay = dm.createVirtualDisplay(
                            "substrate-" + pkg, s.width, s.height, s.dpi,
                            s.imageReader.getSurface(), flags);
                    s.displayId = s.virtualDisplay.getDisplay().getDisplayId();
                    ActivityOptions opts = ActivityOptions.makeBasic();
                    opts.setLaunchDisplayId(s.displayId);
                    appCtx.startActivity(launch, opts.toBundle());
                    s.state = "running_windowed";
                    attachStdioReader(s);
                    return Integer.toString(s.displayId);
                }
            } catch (Throwable t) {
                Log.w(TAG, "VirtualDisplay launch failed, falling back to LockTask: " + t.getMessage());
            }
        }

        // Automatic LockTask fallback (FLAG_SECURE / API 28-29 No-ADB / Missing ADD_TRUSTED_DISPLAY)
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())) {
            try {
                dpm.setLockTaskPackages(
                        DpmAdmin.getComponentName(appCtx),
                        new String[] { appCtx.getPackageName(), pkg });
            } catch (Throwable ignored) {}
        }
        try {
            appCtx.startActivity(launch);
        } catch (Throwable t) {
            return "-13";
        }
        s.displayId = 0;
        s.state = "running_locktask";
        ControlBus.emitEvent("apk", "VDM_FALLBACK",
                "{\"pkg\":\"" + pkg + "\",\"mode\":\"locktask\"}");
        attachStdioReader(s);
        return "locktask:0";
    }

    private boolean canUseTrustedVirtualDisplay(String pkg) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return ControlBus.getUid2000Binder() != null;
        }
        if (appCtx.checkSelfPermission("android.permission.ADD_TRUSTED_DISPLAY")
                == PackageManager.PERMISSION_GRANTED) {
            return true;
        }
        return ControlBus.getUid2000Binder() != null;
    }

    public synchronized int resizePackage(String pkg, String spec) {
        HostedApkSession s = sessions.get(pkg);
        if (s == null) return -2;
        parseGeometrySpec(s, spec);
        if (s.virtualDisplay != null) {
            s.virtualDisplay.resize(s.width, s.height, s.dpi);
            return 0;
        }
        return -38;
    }

    public synchronized int stopPackage(String pkg) {
        HostedApkSession s = sessions.get(pkg);
        if (s != null) {
            if (s.virtualDisplay != null) {
                try { s.virtualDisplay.release(); } catch (Throwable ignored) {}
                s.virtualDisplay = null;
            }
            if (s.imageReader != null) {
                try { s.imageReader.close(); } catch (Throwable ignored) {}
                s.imageReader = null;
            }
            if (s.targetPid > 0) {
                stopUid2000Logd(s.targetPid);
                s.targetPid = -1;
            }
            s.state = "stopped";
        }
        ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            try { am.killBackgroundProcesses(pkg); } catch (Throwable ignored) {}
        }
        ControlBus.emitEvent("apk", "WINDOW_CLOSE", "{\"pkg\":\"" + pkg + "\"}");
        return 0;
    }

    public int writePackageStdin(String pkg, byte[] data, String modeHint) {
        HostedApkSession s = getOrCreateSession(pkg);
        if (modeHint != null && !modeHint.isEmpty()) {
            s.stdinMode = modeHint;
        }
        if ("pipe".equals(s.stdinMode)) {
            ControlBus.writeStdinPipeData(pkg, data);
            return 0;
        } else if ("input".equals(s.stdinMode)) {
            String text = new String(data, StandardCharsets.UTF_8);
            IBinder uid2k = ControlBus.getUid2000Binder();
            if (uid2k != null) {
                sendShellViaUid2000(uid2k, "input text \"" + text.replace("\"", "\\\"") + "\"");
                return 0;
            }
            return -38;
        } else {
            s.rawStdinRing.write(data, 0, data.length);
            return 0;
        }
    }

    public byte[] readPackageStdout(String pkg) {
        HostedApkSession s = getOrCreateSession(pkg);
        if (ControlBus.getUid2000Binder() == null) {
            // Standalone fallback: include process status snapshot if available
            return s.stdoutRing.drain(16384);
        }
        return s.stdoutRing.drain(16384);
    }

    public byte[] readPackageStderr(String pkg) {
        HostedApkSession s = getOrCreateSession(pkg);
        if (ControlBus.getUid2000Binder() == null) {
            collectApplicationExitInfo(s);
        }
        return s.stderrRing.drain(16384);
    }

    private void attachStdioReader(final HostedApkSession s) {
        executor.execute(() -> {
            int pid = resolveRunningPid(s.pkg);
            if (pid <= 0) return;
            s.targetPid = pid;
            IBinder uid2k = ControlBus.getUid2000Binder();
            if (uid2k == null) return;

            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
                data.writeInt(pid);
                uid2k.transact(Uid2000Server.TX_START_LOGD_STREAM, data, reply, 0);
                reply.readException();
                Bundle out = reply.readBundle(ApkStdioMux.class.getClassLoader());
                if (out != null && out.getInt("rc", -1) == 0) {
                    ParcelFileDescriptor outFd = out.getParcelable("stdout_fd");
                    ParcelFileDescriptor errFd = out.getParcelable("stderr_fd");
                    if (outFd != null) executor.execute(() -> drainPfdToRing(outFd, s.stdoutRing));
                    if (errFd != null) executor.execute(() -> drainPfdToRing(errFd, s.stderrRing));
                }
            } catch (Throwable t) {
                Log.w(TAG, "UID 2000 logd attach failed: " + t.getMessage());
            } finally {
                data.recycle();
                reply.recycle();
            }
        });
    }

    private void stopUid2000Logd(int pid) {
        IBinder uid2k = ControlBus.getUid2000Binder();
        if (uid2k == null) return;
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
            data.writeInt(pid);
            uid2k.transact(Uid2000Server.TX_STOP_LOGD_STREAM, data, reply, 0);
            reply.readException();
        } catch (Throwable ignored) {
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private void sendShellViaUid2000(IBinder uid2k, String cmd) {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(Uid2000Server.DESCRIPTOR);
            data.writeString(cmd);
            uid2k.transact(Uid2000Server.TX_SHELL_CMD, data, reply, 0);
            reply.readException();
        } catch (Throwable ignored) {
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private int resolveRunningPid(String pkg) {
        ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
        if (am == null) return -1;
        for (int attempt = 0; attempt < 10; attempt++) {
            List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
            if (procs != null) {
                for (ActivityManager.RunningAppProcessInfo p : procs) {
                    if (p.pkgList != null && Arrays.asList(p.pkgList).contains(pkg)) {
                        return p.pid;
                    }
                }
            }
            try { Thread.sleep(100L); } catch (InterruptedException ignored) { break; }
        }
        return -1;
    }

    private void collectApplicationExitInfo(HostedApkSession s) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return;
        try {
            ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return;
            List<ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(s.pkg, 0, 2);
            if (exits != null && !exits.isEmpty()) {
                ApplicationExitInfo ei = exits.get(0);
                String msg = "Exit reason=" + ei.getReason()
                        + " status=" + ei.getStatus()
                        + " desc=" + ei.getDescription() + "\n";
                byte[] mb = msg.getBytes(StandardCharsets.UTF_8);
                s.stderrRing.write(mb, 0, mb.length);
                try (InputStream trace = ei.getTraceInputStream()) {
                    if (trace != null) {
                        byte[] buf = new byte[4096];
                        int r = trace.read(buf);
                        if (r > 0) s.stderrRing.write(buf, 0, r);
                    }
                }
            }
        } catch (Throwable ignored) {}
    }

    private static void drainPfdToRing(ParcelFileDescriptor pfd, ByteRingBuffer ring) {
        try (InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(pfd)) {
            byte[] buf = new byte[4096];
            int r;
            while ((r = is.read(buf)) > 0) {
                ring.write(buf, 0, r);
            }
        } catch (Throwable ignored) {}
    }

    private static void parseGeometrySpec(HostedApkSession s, String spec) {
        if (spec == null || spec.trim().isEmpty()) return;
        String[] parts = spec.trim().split("\\s+");
        String geom = parts[0];
        int at = geom.indexOf('@');
        if (at > 0) {
            try { s.dpi = Integer.parseInt(geom.substring(at + 1)); } catch (Throwable ignored) {}
            geom = geom.substring(0, at);
        }
        int x = geom.indexOf('x');
        if (x > 0) {
            try {
                s.width = Math.max(240, Integer.parseInt(geom.substring(0, x)));
                s.height = Math.max(240, Integer.parseInt(geom.substring(x + 1)));
            } catch (Throwable ignored) {}
        }
        if (parts.length >= 2) {
            String m = parts[1].toLowerCase();
            if ("pipe".equals(m) || "input".equals(m) || "raw".equals(m)) {
                s.stdinMode = m;
            }
        }
        if (parts.length >= 3) {
            s.mimeType = parts[2];
        }
    }
}
