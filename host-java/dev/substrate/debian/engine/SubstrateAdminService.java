package dev.substrate.debian.engine;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.admin.DeviceAdminService;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import dev.substrate.debian.SubstrateApp;

/**
 * System-bound ACTION_DEVICE_ADMIN_SERVICE coupled with a systemExempted foreground service
 * so Android 14-17 never freezes or reaps the Substrate bridge during 7+ hour sessions.
 */
public class SubstrateAdminService extends DeviceAdminService {
    private static final String CHANNEL_ID = "substrate_system_bridge";
    private static final int NOTIFICATION_ID = 1001;

    @Override
    public void onCreate() {
        super.onCreate();
        SubstrateApp.ensureNativeLoaded(this);
        promoteForeground();
        ResourceGovernor.getInstance(this);
        SettingsSyncEngine.getInstance(this);
        AdbPrivilegeBridge.getInstance(this).onBootOrNetworkCheck();
        BootOrchestrator.getInstance(this).ensureBootStartedAsync();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        promoteForeground();
        BootOrchestrator.getInstance(this).ensureBootStartedAsync();
        return START_STICKY;
    }

    private void promoteForeground() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Mobile Debian Hypervisor", NotificationManager.IMPORTANCE_MIN);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }

        Notification.Builder nb = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notif = nb
                .setContentTitle("Mobile Debian Substrate")
                .setContentText("Bridge active")
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setOngoing(true)
                .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        } else {
            startForeground(NOTIFICATION_ID, notif);
        }
    }
}
