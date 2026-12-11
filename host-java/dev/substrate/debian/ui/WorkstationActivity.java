package dev.substrate.debian.ui;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Presentation;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.util.DisplayMetrics;
import android.view.Display;
import android.view.KeyEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import dev.substrate.debian.engine.AdbPrivilegeBridge;
import dev.substrate.debian.engine.BootOrchestrator;
import dev.substrate.debian.engine.DpmAdmin;
import dev.substrate.debian.engine.LauncherTakeover;
import dev.substrate.debian.engine.ResourceGovernor;
import java.util.Arrays;
import java.util.List;

/**
 * Primary persistent CATEGORY_HOME Workstation Activity:
 * - Frame-0 pure #000000 OLED theme (@style/Theme.MobileDebian.Boot)
 * - Display cutout full-bleed & SystemGestureExclusionRects edge protection
 * - ANativeWindow handover to splash_wayland_bridge.c + ADPF render TID registration
 * - Hardware chord interception BEFORE Wayland forwarding (1.5s Kill / 4.0s Recovery / VolDown console)
 * - External USB-C/HDMI DisplayListener + native_curtain / mirror / OLED Curtain
 * - Hardware BiometricPrompt bridge for debian-greeter
 */
public class WorkstationActivity extends Activity
        implements SurfaceHolder.Callback, DisplayManager.DisplayListener {

    private static volatile WorkstationActivity activeInstance;

    private FrameLayout rootContainer;
    private SurfaceView surfaceView;
    private View oledCurtainOverlay;
    private Presentation externalPresentation;
    private CancellationSignal biometricCancel;

    private volatile long splashHandle = 0L;
    private volatile int panelWidth = 1080;
    private volatile int panelHeight = 2400;
    private volatile int refreshHz = 60;
    private volatile int densityDpi = 420;
    private volatile boolean externalConnected = false;
    private volatile String externalMode = "native_curtain";
    private volatile boolean oledCurtainEngaged = false;

    public static WorkstationActivity getActiveInstance() {
        return activeInstance;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        activeInstance = this;
        SubstrateApp.ensureNativeLoaded(this);

        rootContainer = new FrameLayout(this);
        rootContainer.setBackgroundColor(Color.BLACK);

        surfaceView = new SurfaceView(this);
        surfaceView.getHolder().setFormat(PixelFormat.RGBA_8888);
        surfaceView.getHolder().addCallback(this);
        rootContainer.addView(surfaceView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        oledCurtainOverlay = new View(this);
        oledCurtainOverlay.setBackgroundColor(Color.BLACK);
        oledCurtainOverlay.setVisibility(View.GONE);
        rootContainer.addView(oledCurtainOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(rootContainer);

        ComponentName admin = DpmAdmin.getComponentName(this);
        LauncherTakeover.engageTakeover(this, admin);
        applyEdgeGestureExclusion();
        queryDisplayMetrics();

        DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
        if (dm != null) {
            dm.registerDisplayListener(this, null);
            checkExternalDisplays(dm);
        }

        DpmAdmin.startAdminKeepAlive(this);
        requestDefaultDialerIfNeeded();
    }

    @Override
    protected void onResume() {
        super.onResume();
        activeInstance = this;
        LauncherTakeover.hideSystemChrome(this);
        applyEdgeGestureExclusion();
    }

    @Override
    protected void onDestroy() {
        DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
        if (dm != null) {
            try { dm.unregisterDisplayListener(this); } catch (Throwable ignored) {}
        }
        dismissExternalPresentation();
        if (activeInstance == this) {
            activeInstance = null;
        }
        super.onDestroy();
    }

    private void queryDisplayMetrics() {
        DisplayMetrics dm = new DisplayMetrics();
        Display disp = getWindowManager().getDefaultDisplay();
        disp.getRealMetrics(dm);
        panelWidth = dm.widthPixels;
        panelHeight = dm.heightPixels;
        densityDpi = dm.densityDpi;
        refreshHz = Math.round(disp.getRefreshRate());
        ResourceGovernor.getInstance(this).setActiveRefreshHz(refreshHz);
    }

    private void applyEdgeGestureExclusion() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            rootContainer.post(() -> {
                int w = rootContainer.getWidth();
                int h = rootContainer.getHeight();
                if (w <= 0 || h <= 0) return;
                int margin = Math.max(48, Math.round(24f * getResources().getDisplayMetrics().density));
                List<Rect> rects = Arrays.asList(
                        new Rect(0, 0, margin, h),
                        new Rect(w - margin, 0, w, h),
                        new Rect(0, 0, w, margin),
                        new Rect(0, h - margin, w, h));
                rootContainer.setSystemGestureExclusionRects(rects);
            });
        }
    }

    private void requestDefaultDialerIfNeeded() {
        DevicePolicyManager dpm = (DevicePolicyManager) getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null && dpm.isDeviceOwnerApp(getPackageName())) {
            Intent roleIntent = LauncherTakeover.buildDefaultDialerIntent(this);
            if (roleIntent != null) {
                try { startActivityForResult(roleIntent, 4001); } catch (Throwable ignored) {}
            }
        }
    }

    // --- SurfaceHolder.Callback -> host-c/splash_wayland_bridge.c ---

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        queryDisplayMetrics();
        attachNativeSurface(holder);
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        panelWidth = width;
        panelHeight = height;
        if (splashHandle == 0L) {
            attachNativeSurface(holder);
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        if (splashHandle != 0L && SubstrateApp.isNativeLoaded()) {
            try {
                SubstrateApp.nativeSplashDetachSurface(splashHandle);
            } catch (Throwable ignored) {}
            splashHandle = 0L;
            BootOrchestrator.getInstance(this).attachSplashHandle(0L);
            ResourceGovernor.getInstance(this).setSplashRenderTid(0);
        }
    }

    private void attachNativeSurface(SurfaceHolder holder) {
        if (!SubstrateApp.isNativeLoaded() || splashHandle != 0L) return;
        BootOrchestrator boot = BootOrchestrator.getInstance(this);
        int tier = boot.getActiveTier();
        try {
            long h = SubstrateApp.nativeSplashAttachSurface(
                    holder.getSurface(), panelWidth, panelHeight, refreshHz, tier);
            if (h != 0L) {
                splashHandle = h;
                boot.attachSplashHandle(h);
                int renderTid = SubstrateApp.nativeSplashGetRenderTid(h);
                if (renderTid > 0) {
                    ResourceGovernor.getInstance(this).setSplashRenderTid(renderTid);
                }
            }
        } catch (Throwable ignored) {}
    }

    // --- Hardware Chords (Intercepted BEFORE Wayland Input Forwarding) ---

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        ComponentName admin = DpmAdmin.getComponentName(this);
        boolean consumed = LauncherTakeover.interceptHardwareChord(
                this,
                admin,
                event,
                this::openRecoveryOverlay,
                () -> BootOrchestrator.getInstance(this).sendInitdCommand("KILL_FOCUSED"),
                () -> {
                    if (splashHandle != 0L && SubstrateApp.isNativeLoaded()) {
                        try { SubstrateApp.nativeSplashToggleConsole(splashHandle); } catch (Throwable ignored) {}
                    }
                });
        if (consumed) {
            return true;
        }
        return super.dispatchKeyEvent(event);
    }

    public void openRecoveryOverlay() {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            new AlertDialog.Builder(this)
                    .setTitle("Substrate Host Emergency Recovery")
                    .setItems(new CharSequence[] {
                            "Resume Workstation LockTask",
                            "Force Reboot Mobile Debian",
                            "Reconnect UID 2000 Bridge",
                            "1-Click Restore Stock Android"
                    }, (dlg, which) -> {
                        if (which == 0) {
                            LauncherTakeover.engageTakeover(this, DpmAdmin.getComponentName(this));
                        } else if (which == 1) {
                            BootOrchestrator.getInstance(this).rebootDebian();
                            LauncherTakeover.engageTakeover(this, DpmAdmin.getComponentName(this));
                        } else if (which == 2) {
                            AdbPrivilegeBridge.getInstance(this).handleStartCommand("reconnect");
                        } else if (which == 3) {
                            DpmAdmin.restoreStockAndroid(this);
                            finish();
                        }
                    })
                    .setCancelable(true)
                    .show();
        });
    }

    // --- External USB-C/HDMI DisplayListener & OLED Curtain ---

    @Override
    public void onDisplayAdded(int displayId) {
        DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
        if (dm != null) checkExternalDisplays(dm);
    }

    @Override
    public void onDisplayRemoved(int displayId) {
        DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
        if (dm != null) checkExternalDisplays(dm);
    }

    @Override
    public void onDisplayChanged(int displayId) {
        queryDisplayMetrics();
    }

    private void checkExternalDisplays(DisplayManager dm) {
        Display ext = null;
        for (Display d : dm.getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION)) {
            if (d.getDisplayId() != Display.DEFAULT_DISPLAY) {
                ext = d;
                break;
            }
        }
        if (ext != null) {
            externalConnected = true;
            if ("native_curtain".equals(externalMode)) {
                setOledCurtain(true);
            }
            showExternalPresentation(ext);
        } else {
            externalConnected = false;
            dismissExternalPresentation();
            setOledCurtain(false);
        }
        ControlBus.emitEvent("system", "EXTERNAL_DISPLAY",
                BootOrchestrator.getInstance(this).getDisplayInfoJson());
    }

    private void showExternalPresentation(Display ext) {
        runOnUiThread(() -> {
            dismissExternalPresentation();
            try {
                externalPresentation = new Presentation(this, ext);
                View v = new View(this);
                v.setBackgroundColor(Color.BLACK);
                externalPresentation.setContentView(v);
                externalPresentation.show();
            } catch (Throwable ignored) {}
        });
    }

    private void dismissExternalPresentation() {
        if (externalPresentation != null) {
            try { externalPresentation.dismiss(); } catch (Throwable ignored) {}
            externalPresentation = null;
        }
    }

    public void setOledCurtain(final boolean engaged) {
        this.oledCurtainEngaged = engaged;
        runOnUiThread(() -> {
            if (oledCurtainOverlay != null) {
                oledCurtainOverlay.setVisibility(engaged ? View.VISIBLE : View.GONE);
            }
        });
    }

    public void setExternalMode(String mode) {
        if (!"mirror".equals(mode) && !"native_curtain".equals(mode)) return;
        this.externalMode = mode;
        if (externalConnected) {
            setOledCurtain("native_curtain".equals(mode));
        }
    }

    public void setRefreshHz(final int hz) {
        if (hz != 60 && hz != 90 && hz != 120) return;
        this.refreshHz = hz;
        ResourceGovernor.getInstance(this).setActiveRefreshHz(hz);
        runOnUiThread(() -> {
            try {
                android.view.WindowManager.LayoutParams lp = getWindow().getAttributes();
                lp.preferredRefreshRate = (float) hz;
                getWindow().setAttributes(lp);
            } catch (Throwable ignored) {}
        });
        ControlBus.emitEvent("system", "DISPLAY_CHANGED",
                BootOrchestrator.getInstance(this).getDisplayInfoJson());
    }

    public void setDensityDpi(int dpi) {
        if (dpi < 120 || dpi > 960) return;
        this.densityDpi = dpi;
        ControlBus.emitEvent("system", "DISPLAY_CHANGED",
                BootOrchestrator.getInstance(this).getDisplayInfoJson());
    }

    public int getPanelWidth() { return panelWidth; }
    public int getPanelHeight() { return panelHeight; }
    public int getRefreshHz() { return refreshHz; }
    public int getDensityDpi() { return densityDpi; }
    public boolean isExternalConnected() { return externalConnected; }
    public String getExternalMode() { return externalMode; }
    public boolean isOledCurtainEngaged() { return oledCurtainEngaged; }

    // --- Biometric Prompt (/android/security/biometric/*) ---

    public void startBiometricPrompt() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            ControlBus.emitEvent("security/biometric", "UNAVAILABLE", "{}");
            return;
        }
        runOnUiThread(() -> {
            try {
                biometricCancel = new CancellationSignal();
                BiometricPrompt bp = new BiometricPrompt.Builder(this)
                        .setTitle("Unlock Mobile Debian")
                        .setSubtitle("Verify hardware biometric")
                        .setNegativeButton("Use Passphrase", getMainExecutor(),
                                (d, w) -> ControlBus.emitEvent("security/biometric", "CANCELLED", "{}"))
                        .build();
                bp.authenticate(biometricCancel, getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                                ControlBus.emitEvent("security/biometric", "SUCCEEDED", "{}");
                            }
                            @Override
                            public void onAuthenticationFailed() {
                                ControlBus.emitEvent("security/biometric", "FAILED", "{}");
                            }
                            @Override
                            public void onAuthenticationError(int errorCode, CharSequence errString) {
                                ControlBus.emitEvent("security/biometric", "ERROR",
                                        "{\"code\":" + errorCode + "}");
                            }
                        });
            } catch (Throwable t) {
                ControlBus.emitEvent("security/biometric", "ERROR", "{}");
            }
        });
    }

    public void stopBiometricPrompt() {
        if (biometricCancel != null) {
            try { biometricCancel.cancel(); } catch (Throwable ignored) {}
            biometricCancel = null;
        }
    }
}
