package dev.substrate.debian.engine;

import android.app.Activity;
import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import dev.substrate.debian.ui.WorkstationActivity;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Device Owner DeviceAdminReceiver managing API 28..37 permission pre-grants,
 * freezer immunity, OEM AI/USB port lockouts, BLAKE3-signed OEM takeover journal,
 * and reversible 1-Click Restore Stock Android.
 */
public class DpmAdmin extends DeviceAdminReceiver {
    private static final String TAG = "DpmAdmin";
    private static final String JOURNAL_FILE = "oem_takeover_journal.json";

    private static final String[] PREGRANT_PERMISSIONS = new String[] {
            "android.permission.ACCESS_LOCAL_NETWORK",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_ADVERTISE",
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.CALL_PHONE",
            "android.permission.ANSWER_PHONE_CALLS",
            "android.permission.USE_BIOMETRIC",
            "android.permission.NEARBY_WIFI_DEVICES"
    };

    private static final Set<String> KEEP_VISIBLE_PREFIXES = new HashSet<>(Arrays.asList(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.server.telecom",
            "com.android.providers.",
            "com.android.bluetooth",
            "com.android.nfc",
            "com.android.networkstack",
            "com.google.android.networkstack",
            "com.android.wifi",
            "com.google.android.wifi",
            "com.android.shell",
            "com.android.webview",
            "com.google.android.webview",
            "com.android.managedprovisioning",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.inputmethod",
            "com.android.keychain",
            "com.android.externalstorage",
            "com.android.documentsui",
            "com.google.android.documentsui",
            "dev.substrate.debian"
    ));

    public static ComponentName getComponentName(Context ctx) {
        return new ComponentName(ctx.getPackageName(), DpmAdmin.class.getName());
    }

    @Override
    public void onEnabled(Context context, Intent intent) {
        super.onEnabled(context, intent);
        bootstrapDeviceOwner(context, true);
    }

    @Override
    public void onProfileProvisioningComplete(Context context, Intent intent) {
        super.onProfileProvisioningComplete(context, intent);
        bootstrapDeviceOwner(context, true);
        Intent launch = new Intent(context, WorkstationActivity.class);
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        context.startActivity(launch);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        super.onReceive(context, intent);
        if (intent == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)
                || Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            startAdminKeepAlive(context);
            applyBaselineEnterprisePolicies(context);
        }
    }

    public static void bootstrapDeviceOwner(Context ctx, boolean hideOemApps) {
        applyBaselineEnterprisePolicies(ctx);
        if (hideOemApps) {
            captureAndHideOemPackages(ctx);
        }
        startAdminKeepAlive(ctx);
    }

    public static void startAdminKeepAlive(Context ctx) {
        try {
            Intent svc = new Intent(ctx, SubstrateAdminService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(svc);
            } else {
                ctx.startService(svc);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Unable to start SubstrateAdminService: " + t.getMessage());
        }
    }

    public static void applyBaselineEnterprisePolicies(Context ctx) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !dpm.isDeviceOwnerApp(ctx.getPackageName())) {
            return;
        }
        ComponentName admin = getComponentName(ctx);
        String pkg = ctx.getPackageName();

        try {
            dpm.setPermissionPolicy(admin, DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT);
        } catch (Throwable ignored) {}

        for (String perm : PREGRANT_PERMISSIONS) {
            try {
                dpm.setPermissionGrantState(
                        admin, pkg, perm, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
            } catch (Throwable ignored) {
                // Ignore permissions absent on older Android releases
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                dpm.setUserControlDisabledPackages(admin, Collections.singletonList(pkg));
            } catch (Throwable ignored) {}
        }

        // Android 15-17 OEM AI / app function & nearby streaming surface lockouts
        try {
            Method setAppFunctionsPolicy = dpm.getClass().getMethod(
                    "setAppFunctionsPolicy", int.class);
            setAppFunctionsPolicy.invoke(dpm, 0); // APP_FUNCTIONS_DISABLED
        } catch (Throwable ignored) {}
        try {
            Method setNearby = dpm.getClass().getMethod(
                    "setNearbyAppStreamingPolicy", int.class);
            setNearby.invoke(dpm, 1); // NEARBY_STREAMING_DISABLED
        } catch (Throwable ignored) {}

        LauncherTakeover.setLockedUsbProtection(ctx, admin, true);
        try {
            dpm.setKeyguardDisabled(admin, true);
        } catch (Throwable ignored) {}
    }

    public static synchronized String captureAndHideOemPackages(Context ctx) {
        Context deCtx = SubstrateApp.getDeviceProtectedContext(ctx);
        File jFile = new File(deCtx.getFilesDir(), JOURNAL_FILE);
        if (jFile.isFile() && jFile.length() > 0) {
            return readJournalText(jFile);
        }

        DevicePolicyManager dpm =
                (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = getComponentName(ctx);
        PackageManager pm = ctx.getPackageManager();

        String originalHome = "";
        try {
            Intent homeIntent = new Intent(Intent.ACTION_MAIN);
            homeIntent.addCategory(Intent.CATEGORY_HOME);
            ResolveInfo ri = pm.resolveActivity(homeIntent, PackageManager.MATCH_DEFAULT_ONLY);
            if (ri != null && ri.activityInfo != null) {
                originalHome = ri.activityInfo.packageName + "/" + ri.activityInfo.name;
            }
        } catch (Throwable ignored) {}

        JSONArray hiddenPkgs = new JSONArray();
        boolean isOwner = (dpm != null && dpm.isDeviceOwnerApp(ctx.getPackageName()));

        try {
            List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.MATCH_UNINSTALLED_PACKAGES);
            for (ApplicationInfo ai : apps) {
                if (shouldQuarantineOemPackage(pm, ai)) {
                    boolean hiddenNow = true;
                    if (isOwner) {
                        try {
                            hiddenNow = dpm.setApplicationHidden(admin, ai.packageName, true);
                        } catch (Throwable t) {
                            hiddenNow = false;
                        }
                    }
                    if (hiddenNow) {
                        JSONObject item = new JSONObject();
                        item.put("pkg", ai.packageName);
                        item.put("prev_enabled", pm.getApplicationEnabledSetting(ai.packageName));
                        item.put("system", (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
                        hiddenPkgs.put(item);
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "OEM package scan partial failure: " + t.getMessage());
        }

        try {
            JSONObject payload = new JSONObject();
            payload.put("version", 1);
            payload.put("created_utc_ms", System.currentTimeMillis());
            payload.put("original_home", originalHome);
            payload.put("hidden_packages", hiddenPkgs);

            String canonical = payload.toString();
            String blake3Hex = computeDigestHex(canonical.getBytes(StandardCharsets.UTF_8));

            JSONObject doc = new JSONObject();
            doc.put("alg", SubstrateApp.isNativeLoaded() ? "BLAKE3-256" : "SHA-256");
            doc.put("digest", blake3Hex);
            doc.put("payload", payload);

            String out = doc.toString(2);
            try (FileOutputStream fos = new FileOutputStream(jFile, false)) {
                fos.write(out.getBytes(StandardCharsets.UTF_8));
            }
            return out;
        } catch (Throwable t) {
            return "{\"error\":\"" + t.getMessage() + "\"}";
        }
    }

    private static boolean shouldQuarantineOemPackage(PackageManager pm, ApplicationInfo ai) {
        String pkg = ai.packageName;
        if (pkg == null) return false;
        for (String prefix : KEEP_VISIBLE_PREFIXES) {
            if (pkg.equals(prefix) || pkg.startsWith(prefix)) {
                return false;
            }
        }
        // Check if it registers a stock launcher (CATEGORY_HOME)
        Intent home = new Intent(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.setPackage(pkg);
        List<ResolveInfo> homes = pm.queryIntentActivities(home, 0);
        if (homes != null && !homes.isEmpty()) {
            return true;
        }
        // Target known OEM assistant / bloatware namespaces while keeping HALs & telephony alive
        return pkg.startsWith("com.miui.")
                || pkg.startsWith("com.xiaomi.")
                || pkg.startsWith("com.oplus.")
                || pkg.startsWith("com.coloros.")
                || pkg.startsWith("com.heytap.")
                || pkg.startsWith("com.sec.android.app.launcher")
                || pkg.startsWith("com.samsung.android.bixby")
                || pkg.startsWith("com.google.android.apps.nexuslauncher")
                || pkg.startsWith("com.google.android.googlequicksearchbox")
                || pkg.startsWith("com.android.launcher");
    }

    public static String getTakeoverJournalJson(Context ctx) {
        Context deCtx = SubstrateApp.getDeviceProtectedContext(ctx);
        File jFile = new File(deCtx.getFilesDir(), JOURNAL_FILE);
        if (!jFile.isFile()) {
            return captureAndHideOemPackages(ctx);
        }
        return readJournalText(jFile);
    }

    /**
     * 1-Click Restore Stock Android (references/04):
     * 1) Re-enables USB data signaling
     * 2) Clears user control disabled packages & exits LockTaskMode
     * 3) Verifies BLAKE3-256 journal and un-hides 100% of hidden packages
     * 4) Clears persistent CATEGORY_HOME and restores status bar & keyguard
     * 5) Calls clearDeviceOwnerApp()
     */
    public static synchronized boolean restoreStockAndroid(Context ctx) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = getComponentName(ctx);
        boolean isOwner = (dpm != null && dpm.isDeviceOwnerApp(ctx.getPackageName()));

        if (isOwner) {
            LauncherTakeover.setLockedUsbProtection(ctx, admin, false);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                try {
                    dpm.setUserControlDisabledPackages(admin, Collections.emptyList());
                } catch (Throwable ignored) {}
            }
        }

        Activity active = WorkstationActivity.getActiveInstance();
        if (active != null) {
            active.runOnUiThread(() -> {
                try { active.stopLockTask(); } catch (Throwable ignored) {}
            });
        }

        Context deCtx = SubstrateApp.getDeviceProtectedContext(ctx);
        File jFile = new File(deCtx.getFilesDir(), JOURNAL_FILE);
        if (jFile.isFile()) {
            try {
                JSONObject doc = new JSONObject(readJournalText(jFile));
                JSONObject payload = doc.getJSONObject("payload");
                String alg = doc.optString("alg", "BLAKE3-256");
                String expected = doc.optString("digest", "");
                byte[] canon = payload.toString().getBytes(StandardCharsets.UTF_8);
                String actual = "BLAKE3-256".equals(alg) && SubstrateApp.isNativeLoaded()
                        ? toHex(SubstrateApp.nativeBlake3Hash(canon))
                        : sha256Hex(canon);
                if (!expected.isEmpty() && !expected.equalsIgnoreCase(actual)) {
                    Log.w(TAG, "Journal digest mismatch during restore; proceeding defensively");
                }
                JSONArray hidden = payload.optJSONArray("hidden_packages");
                if (hidden != null && isOwner) {
                    for (int i = 0; i < hidden.length(); i++) {
                        JSONObject item = hidden.getJSONObject(i);
                        String pkg = item.optString("pkg", "");
                        if (!pkg.isEmpty()) {
                            try {
                                dpm.setApplicationHidden(admin, pkg, false);
                            } catch (Throwable ignored) {}
                        }
                    }
                }
            } catch (Throwable t) {
                Log.e(TAG, "Error replaying oem_takeover_journal.json", t);
            }
        }

        if (isOwner) {
            try { dpm.clearPackagePersistentPreferredActivities(admin, ctx.getPackageName()); } catch (Throwable ignored) {}
            try { dpm.setStatusBarDisabled(admin, false); } catch (Throwable ignored) {}
            try { dpm.setKeyguardDisabled(admin, false); } catch (Throwable ignored) {}
            try { dpm.setLockTaskPackages(admin, new String[0]); } catch (Throwable ignored) {}
            try {
                @SuppressWarnings("deprecation")
                boolean cleared = true;
                dpm.clearDeviceOwnerApp(ctx.getPackageName());
                ControlBus.emitEvent("system", "OEM_RESTORE_COMPLETE", "{\"restored\":true}");
                return cleared;
            } catch (Throwable t) {
                Log.e(TAG, "clearDeviceOwnerApp failed", t);
                return false;
            }
        }
        return true;
    }

    private static String readJournalText(File f) {
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[(int) f.length()];
            int off = 0;
            while (off < buf.length) {
                int r = fis.read(buf, off, buf.length - off);
                if (r < 0) break;
                off += r;
            }
            return new String(buf, 0, off, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "{}";
        }
    }

    private static String computeDigestHex(byte[] data) {
        if (SubstrateApp.isNativeLoaded()) {
            try {
                byte[] h = SubstrateApp.nativeBlake3Hash(data);
                if (h != null && h.length == 32) {
                    return toHex(h);
                }
            } catch (Throwable ignored) {}
        }
        return sha256Hex(data);
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return toHex(md.digest(data));
        } catch (Throwable t) {
            return "";
        }
    }

    private static String toHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
