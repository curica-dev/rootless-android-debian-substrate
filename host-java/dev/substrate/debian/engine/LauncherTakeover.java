package dev.substrate.debian.engine;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.app.role.RoleManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.telecom.TelecomManager;
import android.view.KeyEvent;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import java.util.Collections;

public final class LauncherTakeover {
    private static long recoveryChordStartMs = 0L;
    private static long killChordStartMs = 0L;
    private static boolean volUpHeld = false;
    private static boolean volDownHeld = false;
    private static boolean powerHeld = false;

    private LauncherTakeover() {}

    public static void engageTakeover(Activity activity, ComponentName admin) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) activity.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !dpm.isDeviceOwnerApp(activity.getPackageName())) return;

        dpm.setPermissionPolicy(admin, DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            dpm.setUserControlDisabledPackages(
                    admin, Collections.singletonList(activity.getPackageName()));
        }

        IntentFilter home = new IntentFilter(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.addCategory(Intent.CATEGORY_DEFAULT);
        ComponentName launcher = new ComponentName(
                activity.getPackageName(), "dev.substrate.debian.ui.WorkstationActivity");
        dpm.addPersistentPreferredActivity(admin, home, launcher);

        dpm.setKeyguardDisabled(admin, true);
        dpm.setStatusBarDisabled(admin, true);
        setLockedUsbProtection(activity, admin, true);

        dpm.setLockTaskPackages(admin, new String[] { activity.getPackageName() });
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
            WindowManager.LayoutParams lp = activity.getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                    ? WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                    : WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            activity.getWindow().setAttributes(lp);
        }

        activity.startLockTask();
        hideSystemChrome(activity);
    }

    public static void setLockedUsbProtection(Context ctx, ComponentName admin, boolean locked) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            DevicePolicyManager dpm =
                    (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null && dpm.isDeviceOwnerApp(ctx.getPackageName())) {
                try { dpm.setUsbDataSignalingEnabled(!locked); } catch (Exception ignored) {}
            }
        }
    }

    public static void hideSystemChrome(Activity activity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController ic = activity.getWindow().getInsetsController();
            if (ic != null) {
                ic.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                ic.setSystemBarsBehavior(
                        WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            @SuppressWarnings("deprecation")
            int flags = View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                    | View.SYSTEM_UI_FLAG_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
            activity.getWindow().getDecorView().setSystemUiVisibility(flags);
        }
    }

    public static Intent buildDefaultDialerIntent(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            RoleManager rm = (RoleManager) ctx.getSystemService(Context.ROLE_SERVICE);
            if (rm != null && !rm.isRoleHeld(RoleManager.ROLE_DIALER))
                return rm.createRequestRoleIntent(RoleManager.ROLE_DIALER);
            return null;
        } else {
            TelecomManager tm = (TelecomManager) ctx.getSystemService(Context.TELECOM_SERVICE);
            if (tm != null && !ctx.getPackageName().equals(tm.getDefaultDialerPackage())) {
                Intent i = new Intent(TelecomManager.ACTION_CHANGE_DEFAULT_DIALER);
                i.putExtra(TelecomManager.EXTRA_CHANGE_DEFAULT_DIALER_PACKAGE_NAME,
                        ctx.getPackageName());
                return i;
            }
            return null;
        }
    }

    /* Armed inside WorkstationActivity.dispatchKeyEvent() BEFORE Wayland input forwarding */
    public static boolean interceptHardwareChord(Activity activity, ComponentName admin,
                                                 KeyEvent ev, Runnable onOpenRecovery,
                                                 Runnable onForceKillFocusedApp,
                                                 Runnable onBootVolDownToggle) {
        int code = ev.getKeyCode();
        boolean down = (ev.getAction() == KeyEvent.ACTION_DOWN);
        if (code == KeyEvent.KEYCODE_VOLUME_UP)   volUpHeld = down;
        if (code == KeyEvent.KEYCODE_POWER)       powerHeld = down;
        if (code == KeyEvent.KEYCODE_VOLUME_DOWN) {
            volDownHeld = down;
            if (down && !volUpHeld && ev.getRepeatCount() == 0 && onBootVolDownToggle != null) {
                onBootVolDownToggle.run();
            }
        }

        // 1.5s Power + VolUp hardware chord -> instant zero-fault cgroup.kill on focused app
        if (powerHeld && volUpHeld && !volDownHeld) {
            if (killChordStartMs == 0L) killChordStartMs = System.currentTimeMillis();
            if (System.currentTimeMillis() - killChordStartMs >= 1500L) {
                killChordStartMs = 0L;
                if (onForceKillFocusedApp != null) onForceKillFocusedApp.run();
                return true;
            }
        } else {
            killChordStartMs = 0L;
        }

        // 4.0s VolUp + VolDown hardware chord -> Host Emergency Recovery Overlay
        if (volUpHeld && volDownHeld) {
            if (recoveryChordStartMs == 0L) recoveryChordStartMs = System.currentTimeMillis();
            if (System.currentTimeMillis() - recoveryChordStartMs >= 4000L) {
                recoveryChordStartMs = 0L;
                releaseToRecovery(activity, admin);
                if (onOpenRecovery != null) onOpenRecovery.run();
                return true;
            }
        } else {
            recoveryChordStartMs = 0L;
        }
        return (code == KeyEvent.KEYCODE_VOLUME_UP || code == KeyEvent.KEYCODE_VOLUME_DOWN);
    }

    public static void releaseToRecovery(Activity activity, ComponentName admin) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) activity.getSystemService(Context.DEVICE_POLICY_SERVICE);
        try { activity.stopLockTask(); } catch (Exception ignored) {}
        if (dpm != null && dpm.isDeviceOwnerApp(activity.getPackageName())) {
            dpm.setStatusBarDisabled(admin, false);
            setLockedUsbProtection(activity, admin, false);
        }
    }
}
