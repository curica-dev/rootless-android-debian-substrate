package dev.substrate.debian;

import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.system.Os;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Application entrypoint: enforces 0444 read-only permissions on native DSOs prior to loading,
 * activates pure-Java HiddenApiBypass for API 28..37, installs the native/JVM crash watchdog,
 * and declares the 13 JNI entrypoints backed by libsubstrate_jni.so.
 */
public class SubstrateApp extends Application {
    private static final String TAG = "SubstrateApp";
    public static final String PACKAGE_ID = "dev.substrate.debian";
    public static final String CONTROLBUS_AUTHORITY = "dev.substrate.debian.controlbus";
    public static final String DEFAULT_CONTROL_SOCK = "/run/substrate-control.sock";

    private static volatile SubstrateApp instance;
    private static final AtomicBoolean NATIVE_LOADED = new AtomicBoolean(false);
    private static final AtomicBoolean HIDDEN_API_BYPASSED = new AtomicBoolean(false);

    // --- Shared JNI Contract (dev.substrate.debian.SubstrateApp <-> libsubstrate_jni.so) ---
    public static native int nativeVerifyBootManifest(
            byte[] manifestBytes,
            byte[] measuredInitramfsSha3,
            long minStrongboxEpochUtc,
            byte[] mldsaPk,
            byte[] slhdsaPk);

    public static native byte[] nativeUnsealLuks2MasterKey(
            byte[] greeterSecret,
            byte[] salt32,
            byte[] strongboxHmac32,
            int deviceRamMb);

    public static native byte[] nativeBlake3Hash(byte[] data);

    public static native byte[] nativeSha3_512(byte[] data);

    public static native long nativeSplashAttachSurface(
            Object surface,
            int width,
            int height,
            int refreshHz,
            int tier);

    public static native void nativeSplashSetStage(long handle, int stage, String logLine);

    public static native void nativeSplashToggleConsole(long handle);

    public static native int nativeSplashGetRenderTid(long handle);

    public static native void nativeSplashDetachSurface(long handle);

    public static native long nativeAudioStartBridge(
            int shmFd,
            int eventFd,
            int sampleRateHz,
            int initialQuantumFrames);

    public static native int nativeAudioGetCallbackTid(long handle);

    public static native void nativeAudioStopBridge(long handle);

    public static native int nativeRunnerStartDaemon(
            String controlSockPath,
            String cacheDirPath,
            int maxConcurrencyNoAdb);

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        instance = this;
        enableHiddenApiBypass();
        installCrashWatchdog(base);
        ensureNativeLoaded(base);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        enableHiddenApiBypass();
        ensureNativeLoaded(this);
    }

    public static SubstrateApp getInstance() {
        return instance;
    }

    public static Context getDeviceProtectedContext(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            return ctx.createDeviceProtectedStorageContext();
        }
        return ctx;
    }

    public static boolean isNativeLoaded() {
        return NATIVE_LOADED.get();
    }

    public static String resolveControlSocketPath(Context ctx) {
        String env = System.getenv("SUBSTRATE_CONTROL_SOCK");
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        File runDir = new File("/run");
        if (runDir.isDirectory() && runDir.canWrite()) {
            return DEFAULT_CONTROL_SOCK;
        }
        if (ctx != null) {
            File appRun = new File(getDeviceProtectedContext(ctx).getFilesDir(), "run");
            if (!appRun.exists()) {
                appRun.mkdirs();
            }
            return new File(appRun, "substrate-control.sock").getAbsolutePath();
        }
        return DEFAULT_CONTROL_SOCK;
    }

    /**
     * Pure-Java HiddenApiBypass: exempts all platform signatures ("L") via VMRuntime
     * using Unsafe + MethodHandles.Lookup (API 30..37) with meta-reflection fallback (API 28..29).
     */
    public static boolean enableHiddenApiBypass() {
        if (HIDDEN_API_BYPASSED.get()) {
            return true;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            HIDDEN_API_BYPASSED.set(true);
            return true;
        }
        if (tryUnsafeHiddenApiBypass()) {
            HIDDEN_API_BYPASSED.set(true);
            return true;
        }
        if (tryMetaReflectionHiddenApiBypass()) {
            HIDDEN_API_BYPASSED.set(true);
            return true;
        }
        return false;
    }

    private static boolean tryUnsafeHiddenApiBypass() {
        try {
            Class<?> unsafeCls = Class.forName("sun.misc.Unsafe");
            Field fUnsafe = unsafeCls.getDeclaredField("theUnsafe");
            fUnsafe.setAccessible(true);
            Object unsafe = fUnsafe.get(null);

            MethodHandles.Lookup lookup = MethodHandles.lookup();
            Field implLookupField = MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");
            Method objectFieldOffset = unsafeCls.getMethod("objectFieldOffset", Field.class);
            Method staticFieldBase = unsafeCls.getMethod("staticFieldBase", Field.class);
            Method staticFieldOffset = unsafeCls.getMethod("staticFieldOffset", Field.class);
            Method getObject = unsafeCls.getMethod("getObject", Object.class, long.class);
            Method putInt = unsafeCls.getMethod("putInt", Object.class, long.class, int.class);
            Method getInt = unsafeCls.getMethod("getInt", Object.class, long.class);

            Object base = staticFieldBase.invoke(unsafe, implLookupField);
            long offset = (Long) staticFieldOffset.invoke(unsafe, implLookupField);
            MethodHandles.Lookup trusted = (MethodHandles.Lookup) getObject.invoke(unsafe, base, offset);
            if (trusted == null) {
                // Fallback: clear allowedModes mask on MethodHandles.Lookup if IMPL_LOOKUP unavailable
                Field modesField = MethodHandles.Lookup.class.getDeclaredField("allowedModes");
                long modesOff = (Long) objectFieldOffset.invoke(unsafe, modesField);
                int cur = (Integer) getInt.invoke(unsafe, lookup, modesOff);
                putInt.invoke(unsafe, lookup, modesOff, cur | 0x0F | 0x10);
                trusted = lookup;
            }

            Class<?> vmRuntimeCls = Class.forName("dalvik.system.VMRuntime");
            MethodHandle getRt = trusted.findStatic(
                    vmRuntimeCls,
                    "getRuntime",
                    java.lang.invoke.MethodType.methodType(vmRuntimeCls));
            Object runtime = getRt.invoke();
            MethodHandle setExemptions = trusted.findVirtual(
                    vmRuntimeCls,
                    "setHiddenApiExemptions",
                    java.lang.invoke.MethodType.methodType(void.class, String[].class));
            setExemptions.invoke(runtime, new String[]{"L"});
            return true;
        } catch (Throwable t) {
            Log.d(TAG, "Unsafe hidden API bypass path unavailable: " + t.getMessage());
            return false;
        }
    }

    private static boolean tryMetaReflectionHiddenApiBypass() {
        try {
            Method forName = Class.class.getDeclaredMethod("forName", String.class);
            Method getDeclaredMethod = Class.class.getDeclaredMethod(
                    "getDeclaredMethod", String.class, Class[].class);
            Class<?> vmRuntimeCls = (Class<?>) forName.invoke(null, "dalvik.system.VMRuntime");
            Method getRuntime = (Method) getDeclaredMethod.invoke(vmRuntimeCls, "getRuntime", null);
            Method setExemptions = (Method) getDeclaredMethod.invoke(
                    vmRuntimeCls, "setHiddenApiExemptions", new Class[]{String[].class});
            Object runtime = getRuntime.invoke(null);
            setExemptions.invoke(runtime, new Object[]{new String[]{"L"}});
            return true;
        } catch (Throwable t) {
            Log.d(TAG, "Meta-reflection hidden API bypass unavailable: " + t.getMessage());
            return false;
        }
    }

    /**
     * Marks staged .so artifacts 0444 (read-only) prior to System.load() to satisfy
     * Android 17 (API 37) dynamic linker W^X / immutable DSO enforcement.
     */
    public static boolean ensureNativeLoaded(Context ctx) {
        if (NATIVE_LOADED.get()) {
            return true;
        }
        synchronized (NATIVE_LOADED) {
            if (NATIVE_LOADED.get()) {
                return true;
            }
            String nativeLibDir = (ctx != null && ctx.getApplicationInfo() != null)
                    ? ctx.getApplicationInfo().nativeLibraryDir
                    : null;
            if (nativeLibDir != null) {
                hardenDirectoryReadOnly(new File(nativeLibDir));
            }
            if (ctx != null) {
                hardenDirectoryReadOnly(new File(ctx.getFilesDir(), "lib"));
                hardenDirectoryReadOnly(new File(ctx.getCodeCacheDir(), "lib"));
            }

            File jniSo = (nativeLibDir != null)
                    ? new File(nativeLibDir, "libsubstrate_jni.so")
                    : null;
            try {
                if (jniSo != null && jniSo.isFile()) {
                    chmodReadOnly0444(jniSo);
                    System.load(jniSo.getAbsolutePath());
                } else {
                    System.loadLibrary("substrate_jni");
                }
                NATIVE_LOADED.set(true);
                return true;
            } catch (UnsatisfiedLinkError | SecurityException e) {
                Log.w(TAG, "Native substrate_jni load deferred/unavailable: " + e.getMessage());
                return false;
            }
        }
    }

    public static void hardenDirectoryReadOnly(File dir) {
        if (dir == null || !dir.isDirectory()) {
            return;
        }
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".so")) {
                String name = f.getName();
                if ("libuml_kernel.so".equals(name) || "libpasst.so".equals(name)) {
                    chmodReadExec0555(f);
                } else {
                    chmodReadOnly0444(f);
                }
            }
        }
    }

    public static void chmodReadOnly0444(File soFile) {
        if (soFile == null || !soFile.exists()) {
            return;
        }
        try {
            Os.chmod(soFile.getAbsolutePath(), 0444);
        } catch (Throwable ignored) {
            // System-owned nativeLibraryDir entries may return EPERM; still enforce Java File flags.
        }
        try {
            soFile.setWritable(false, false);
            soFile.setExecutable(false, false);
            soFile.setReadOnly();
        } catch (Throwable ignored) {
        }
    }

    public static void chmodReadExec0555(File binFile) {
        if (binFile == null || !binFile.exists()) {
            return;
        }
        try {
            Os.chmod(binFile.getAbsolutePath(), 0555);
        } catch (Throwable ignored) {
            // System-owned nativeLibraryDir entries may return EPERM; still enforce Java File flags.
        }
        try {
            binFile.setWritable(false, false);
            binFile.setReadable(true, false);
            binFile.setExecutable(true, false);
        } catch (Throwable ignored) {
        }
    }

    private static void installCrashWatchdog(final Context ctx) {
        final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            try {
                Context deCtx = getDeviceProtectedContext(ctx);
                File logFile = new File(deCtx.getFilesDir(), "crash_watchdog.log");
                StringWriter sw = new StringWriter();
                PrintWriter pw = new PrintWriter(sw);
                pw.println("=== SUBSTRATE CRASH WATCHDOG ts=" + System.currentTimeMillis()
                        + " thread=" + thread.getName() + " ===");
                throwable.printStackTrace(pw);
                pw.flush();
                try (FileOutputStream fos = new FileOutputStream(logFile, true)) {
                    fos.write(sw.toString().getBytes(StandardCharsets.UTF_8));
                }
                Log.e(TAG, "Crash captured by watchdog", throwable);
            } catch (Throwable ignored) {
            } finally {
                if (previous != null) {
                    previous.uncaughtException(thread, throwable);
                }
            }
        });
    }
}
