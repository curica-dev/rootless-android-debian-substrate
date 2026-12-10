# 04 — Offline-Capable QR Takeover, Android 17 Compliance & Reboot-Resilient `UID 2000`

> **Navigation:** [Index](./README.md) | **Previous:** [03 — Zero-Bloat Userspace Build System](./03-zero-bloat-userspace-build-system.md) | **Next:** [05 — Boot Splash, Two-Tier Graphics & Lock-Free Audio](./05-boot-splash-graphics-and-audio.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)

---

## Zero-PC Factory-Reset Onboarding Flow

`SUBSTRATE-MD-1.0` enrolls `dev.substrate.debian` as persistent **Device Owner** on a clean, factory-reset smartphone across **Android 9 through Android 17 (`API 28`–`37.2`)** without requiring a PC, ADB cable, Google account, or internet access.

```mermaid
sequenceDiagram
    participant User as "User (Freshly Reset Phone)"
    participant Setup as "Android SetupWizard / ManagedProvisioning"
    participant QR as "tools/gen_qr.sh (Local AP / HTTP)"
    participant DPM as "DpmAdmin + Compliance Activities"
    participant Home as "WorkstationActivity (LockTaskMode)"

    User->>Setup: Tap Welcome screen 6 times
    Setup->>User: Launch QR provisioning scanner
    User->>Setup: Scan Device Owner QR code
    Setup->>QR: Associate local Wi-Fi AP & download mobile-debian.apk
    Setup->>Setup: Verify URL-safe Base64 SHA-256 checksum
    Setup->>DPM: Launch GetProvisioningModeActivity (API 31-37)
    DPM-->>Setup: PROVISIONING_MODE_FULLY_MANAGED_DEVICE
    Setup->>DPM: Launch AdminPolicyComplianceActivity (API 31-37)
    DPM-->>Setup: RESULT_OK (offline compliance)
    Setup->>DPM: DpmAdmin.onEnabled() (Device Owner User 0)
    DPM->>DPM: Pre-grant permissions, disable OEM AI/USB, record & hide OEM apps
    DPM->>Home: Start WorkstationActivity (CATEGORY_HOME + LockTask NONE)
```

### 6-Tap QR Payload (`tools/gen_qr.sh`)

Running `tools/gen_qr.sh` hashes the signed `mobile-debian.apk` (`SHA-256` encoded as URL-safe Base64 without padding), binds the hosting LAN URL (for example a local Wi-Fi hotspot at `192.168.43.1:8080`), and outputs both the raw JSON payload and a scannable PNG QR matrix:

```json
{
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "dev.substrate.debian/.engine.DpmAdmin",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": "http://192.168.43.1:8080/mobile-debian.apk",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM": "<URL_SAFE_BASE64_SHA256>",
  "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": true,
  "android.app.extra.PROVISIONING_ALLOW_OFFLINE": true,
  "android.app.extra.PROVISIONING_SKIP_ENCRYPTION": false
}
```

### Key Provisioning Flags Explained

| Provisioning Extra | Value | Effect |
| :--- | :--- | :--- |
| `PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME` | `dev.substrate.debian/.engine.DpmAdmin` | Binds the `DeviceAdminReceiver` subclass inside `dev.substrate.debian`. |
| `PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED` | `true` | Prevents Android from permanently disabling system packages before `DpmAdmin` records them in `oem_takeover_journal.json`, guaranteeing 100% reversible **1-Click Restore Stock Android**. |
| `PROVISIONING_ALLOW_OFFLINE` | `true` | Enables completely air-gapped local Wi-Fi enrollment without Google Play Services or WAN connectivity. |
| `PROVISIONING_SKIP_ENCRYPTION` | `false` | Keeps stock Android file-based encryption (FBE) enforced beneath `/data`. |

### Mandatory Android 12–17 Compliance Activities

* **`GetProvisioningModeActivity.java`:** Handles `android.app.action.GET_PROVISIONING_MODE` (required on Android 12+ / `API 31–37`), returns `EXTRA_PROVISIONING_MODE = PROVISIONING_MODE_FULLY_MANAGED_DEVICE`, and finishes immediately with `RESULT_OK`.
* **`AdminPolicyComplianceActivity.java`:** Handles `android.app.action.ADMIN_POLICY_COMPLIANCE` after package installation, registers offline enterprise compliance without network roundtrips, and completes provisioning cleanly.

---

## Android 17 (`API 37`) Enterprise & Runtime Hardening (`DpmAdmin.java`)

When `DpmAdmin.onEnabled()` executes inside headless User 0, it establishes an immutable enterprise keep-alive and permission envelope across the host OS:

1. **Zero-Prompt Runtime Permission Pre-Grants (`API 37` Ready):**
   * Configures `dpm.setPermissionPolicy(admin, PERMISSION_POLICY_AUTO_GRANT)`.
   * Explicitly calls `dpm.setPermissionGrantState(..., PERMISSION_GRANT_STATE_GRANTED)` for:
     * `ACCESS_LOCAL_NETWORK` (mandatory on `targetSdkVersion = 37` for `127.0.0.1` loopback, LAN sockets, and mDNS)
     * `CAMERA`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION`, `READ_SMS`, `BLUETOOTH_CONNECT`, `POST_NOTIFICATIONS`
2. **Process & Freezer Immunity (`7+ Hour` Zero-Timeout Soak):**
   * Calls `dpm.setUserControlDisabledPackages(admin, List.of("dev.substrate.debian"))` so Android's `cached_apps_freezer`, force-stop UI, and aggressive OEM battery killers cannot suspend or terminate the substrate.
   * Binds **`SubstrateAdminService`** via `ACTION_DEVICE_ADMIN_SERVICE` for permanent system-bound process priority.
   * Runs a timeout-free **`systemExempted`** foreground service for baseline bridge orchestration (`BootOrchestrator`, `ControlBus`).
   * Promotes **`SubstrateMediaService`** (While-In-Use FGS declaring `mediaPlayback|phoneCall|connectedDevice` + active `MediaSession`) whenever PipeWire audio playback or cellular calls are active.
3. **OEM AI Scraping & Physical Port Lockout:**
   * Suppresses OEM screen-scraping assistant frameworks via `dpm.setAppFunctionsPolicy(APP_FUNCTIONS_DISABLED)` and `dpm.setNearbyAppStreamingPolicy()`.
   * Locks physical USB data signaling via `dpm.setUsbDataSignalingEnabled(false)` until `debian-greeter` authenticates the user.

---

## Headless Credential-Free User 0 & Two-Tier Reversibility

Because Android User 0 is enrolled **without** an Android PIN, pattern, or password, `dpm.setKeyguardDisabled(admin, true)` executes legally at boot (`LauncherTakeover.engageTakeover`). Android never renders an OEM lockscreen; instead, authentication occurs exclusively inside `debian-greeter` within `Phoc`.

### Reversible OEM Takeover Journal (`oem_takeover_journal.json`)

Before suppressing stock launchers and preinstalled OEM bloatware via `dpm.setApplicationHidden(admin, pkg, true)`, `DpmAdmin` persists a **`BLAKE3-256`-signed** ledger recording:
* The original default `CATEGORY_HOME` launcher component name.
* Every system or preinstalled package transitioned to `hidden = true`, along with its pre-takeover `ApplicationEnabledSetting`.
* Any modified global/secure settings keys restored on rollback.

### 1-Click Restore Stock Android Workflow

Triggered by writing `"confirm"` to `/android/system/oem/restore`, clicking **Restore Stock Android** in `workstation-settings`, or selecting restore from the `4.0 s VolUp + VolDown` Host Emergency Recovery Overlay:

1. Re-enables physical USB data signaling (`setUsbDataSignalingEnabled(true)`).
2. Clears `setUserControlDisabledPackages(admin, Collections.emptyList())` and exits `LockTaskMode` (`stopLockTask()`).
3. Verifies `oem_takeover_journal.json` (`BLAKE3-256`) and calls `dpm.setApplicationHidden(admin, pkg, false)` for 100% of recorded packages.
4. Clears `WorkstationActivity` as persistent preferred `CATEGORY_HOME` activity and restores status bar (`setStatusBarDisabled(admin, false)`).
5. Calls `dpm.clearDeviceOwnerApp("dev.substrate.debian")`, returning the smartphone to stock Android with zero residual Device Owner locks.

---

## Reference Implementation: `LauncherTakeover.java`

```java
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
            if (down && !volUpHeld && ev.getRepeatCount() == 0) onBootVolDownToggle.run();
        }

        // 1.5s Power + VolUp hardware chord -> instant zero-fault cgroup.kill on focused app
        if (powerHeld && volUpHeld && !volDownHeld) {
            if (killChordStartMs == 0L) killChordStartMs = System.currentTimeMillis();
            if (System.currentTimeMillis() - killChordStartMs >= 1500L) {
                killChordStartMs = 0L;
                onForceKillFocusedApp.run();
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
                onOpenRecovery.run();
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
```

### Hardware Chord & LockTask Engineering Notes

* **Full-Bleed Cutout & `LOCK_TASK_FEATURE_NONE`:** `engageTakeover()` disables all Android LockTask UI affordances (`LOCK_TASK_FEATURE_NONE`), activates `LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS` (on API 30+, `SHORT_EDGES` on API 28–29), and hides bars across both `WindowInsetsController` (API 30+) and legacy `SYSTEM_UI_FLAG_*` (API 28–29).
* **Chord Priority Before Wayland:** `interceptHardwareChord()` runs inside `WorkstationActivity.dispatchKeyEvent()` **before** key events pass into `Phoc`, guaranteeing two hardware escapes even if the guest desktop hangs:
  1. **`Power + Volume Up` (`1.5 s`):** Immediately fires `onForceKillFocusedApp`, sending `KILL_FOCUSED` to `substrate-initd` (`< 5 ms` zero-fault `cgroup.kill`).
  2. **`Volume Up + Volume Down` (`4.0 s`):** Calls `releaseToRecovery()` (stopping `LockTask`, re-enabling status bar and USB signaling) and opens the Host Emergency Recovery Overlay.
  3. **`Volume Down` (Single Press):** Toggles the `[  OK  ]` kernel/init diagnostic console during boot splash (`onBootVolDownToggle`) and suppresses stock Android Volume HUD (`return true` for `KEYCODE_VOLUME_UP`/`DOWN`).

---

## Optional `UID 2000` (`com.android.shell`) Elevation & `< 3 s` Reboot Auto-Restore

While `SUBSTRATE-MD-1.0` operates 100% standalone without ADB, pairing `UID 2000` once unlocks Android 17 `am memory-limiter ignore`, removes the 32-process `PhantomProcessList` limit, exposes `/Android/{data,obb}` via `FUSE_PASSTHROUGH`, activates the `BLAKE3` shared `.text` host ELF cache, and enables zero-dialog per-PID `logd` `stdout`/`stderr` streaming.

```mermaid
sequenceDiagram
    participant UI as "workstation-settings (GTK4)"
    participant ADB as "AdbPrivilegeBridge.java"
    participant AD as "Android adbd (TLSv1.3/SPAKE2)"
    participant Srv as "Uid2000Server (u:r:shell:s0)"
    participant Bus as "ControlBus.java"

    Note over UI,AD: Step 1 — One-Time On-Device Pairing (API 30-37)
    UI->>ADB: User enters 6-digit Wireless Debugging code + port
    ADB->>AD: Discover _adb-tls-pairing._tcp via NsdManager & SPAKE2 pair
    ADB->>AD: Connect & launch app_process Uid2000Server
    Srv->>AD: pm grant dev.substrate.debian WRITE_SECURE_SETTINGS
    Srv->>AD: Settings.Global adb_wifi_enabled = 0 (Immediately locked!)

    Note over UI,Bus: Step 2 — Autonomous < 3 s Post-Reboot Restore
    ADB->>ADB: Detect reboot + trusted Wi-Fi association
    ADB->>AD: Write Settings.Global adb_wifi_enabled = 1
    ADB->>AD: Loopback TLSv1.3 reconnect using persisted cert
    ADB->>Srv: Respawn Uid2000Server via app_process
    Srv->>Bus: Attach IBinder via getContentProviderExternal -> ContentProvider.call()
    ADB->>AD: Reset adb_wifi_enabled = 0 (< 3 s total window)
```

### Ephemeral Wireless ADB Security & Binder IPC Mechanics

1. **One-Time Pairing (`AdbPrivilegeBridge.java`):**
   * On **Android 11–17 (`API 30–37`)**, `workstation-settings` guides a zero-PC 6-digit Wireless Debugging pairing inside GTK4 (`NsdManager` discovery + TLSv1.3/SPAKE2 authentication). On first launch, `Uid2000Server` runs `pm grant dev.substrate.debian android.permission.WRITE_SECURE_SETTINGS` and immediately sets `adb_wifi_enabled = 0`.
   * On **Android 9–10 (`API 28–29`)**, `AdbPrivilegeBridge` attaches to `127.0.0.1:5555` if TCP ADB was enabled once over USB.
2. **Ephemeral Reboot Auto-Restore (`< 3 s` Window):**
   * Android resets `adb_wifi_enabled = 0` at every reboot, and leaving Wireless ADB exposed continuously on pre-`2026-05-01` firmware poses a local `adbd` attack surface.
   * After a reboot, as soon as a trusted Wi-Fi network associates, `AdbPrivilegeBridge` uses its granted `WRITE_SECURE_SETTINGS` permission to set `adb_wifi_enabled = 1`, reconnects over loopback using its persisted TLS certificate, launches `Uid2000Server` via `app_process`, and immediately restores `adb_wifi_enabled = 0`—all within **`< 3 s`** (`<= 10 s` from Wi-Fi association).
3. **SELinux-Clean Binder & `ParcelFileDescriptor` IPC (`ControlBus.java` + `Uid2000Server.java`):**
   * Because `u:r:shell:s0` (`UID 2000`) and `u:r:untrusted_app` (`dev.substrate.debian`) are isolated by SELinux, `Uid2000Server` never opens arbitrary world-writable sockets in `/data`. Instead, it looks up the APK's exported provider via `IActivityManager.getContentProviderExternal()` and calls `ContentProvider.call()` to hand over its live `IBinder` interface.
   * All guest `ASharedMemory` framebuffers, `64 KB` audio rings, `native-run` PTY/pipe descriptors, `VirtualDisplay` surfaces, and `stdout`/`stderr` pipes cross between `Uid2000Server`, the APK, and `ControlBus` safely as Binder **`ParcelFileDescriptor`** handles, multiplexed inside the `250 ms`-bounded `AF_UNIX` `ControlBus` serving `android-bridge-fs`.

---

> **Navigation:** [Index](./README.md) | **Previous:** [03 — Zero-Bloat Userspace Build System](./03-zero-bloat-userspace-build-system.md) | **Next:** [05 — Boot Splash, Two-Tier Graphics & Lock-Free Audio](./05-boot-splash-graphics-and-audio.md) | [Canonical Master Spec](./SUBSTRATE-MD-1.0%3A%20Rootless%20Android%20to%20Debian%20Substrate%20Master%20Specification.md)
