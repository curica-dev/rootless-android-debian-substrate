package dev.substrate.debian.engine;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.media.MediaMetadata;
import android.media.session.MediaSession;
import android.media.session.PlaybackState;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import java.io.IOException;

/**
 * While-In-Use Foreground Service (mediaPlayback | phoneCall | connectedDevice)
 * hosting an active MediaSession and bridging PipeWire 48 kHz ASharedMemory + eventfd
 * directly into host AAudio LOW_LATENCY streams.
 */
public class SubstrateMediaService extends Service {
    private static final String TAG = "SubstrateMediaService";
    private static final String CHANNEL_ID = "substrate_media_bridge";
    private static final int NOTIFICATION_ID = 1002;

    public static final String ACTION_START_MEDIA = "dev.substrate.debian.ACTION_START_MEDIA";
    public static final String ACTION_START_CALL = "dev.substrate.debian.ACTION_START_CALL";
    public static final String ACTION_STOP_BRIDGE = "dev.substrate.debian.ACTION_STOP_BRIDGE";

    private static volatile SubstrateMediaService activeInstance;

    private final IBinder localBinder = new LocalBinder();
    private MediaSession mediaSession;
    private long audioBridgeHandle = 0L;
    private volatile int sampleRateHz = 48000;
    private volatile int quantumFrames = 256;
    private volatile String activeRoute = "speaker";
    private volatile long xruns = 0L;

    public class LocalBinder extends Binder {
        public SubstrateMediaService getService() {
            return SubstrateMediaService.this;
        }
    }

    public static SubstrateMediaService getActiveInstance() {
        return activeInstance;
    }

    public static void ensureStarted(Context ctx, String action) {
        Intent i = new Intent(ctx, SubstrateMediaService.class);
        i.setAction(action);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(i);
            } else {
                ctx.startService(i);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to start SubstrateMediaService: " + t.getMessage());
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        activeInstance = this;
        SubstrateApp.ensureNativeLoaded(this);
        initMediaSession();
        promoteForeground();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        promoteForeground();
        if (intent != null && ACTION_STOP_BRIDGE.equals(intent.getAction())) {
            stopAudioBridge();
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return localBinder;
    }

    @Override
    public void onDestroy() {
        stopAudioBridge();
        if (mediaSession != null) {
            try {
                mediaSession.setActive(false);
                mediaSession.release();
            } catch (Throwable ignored) {}
            mediaSession = null;
        }
        if (activeInstance == this) {
            activeInstance = null;
        }
        super.onDestroy();
    }

    private void initMediaSession() {
        mediaSession = new MediaSession(this, "SubstrateAudioSession");
        PlaybackState state = new PlaybackState.Builder()
                .setActions(PlaybackState.ACTION_PLAY | PlaybackState.ACTION_PAUSE
                        | PlaybackState.ACTION_STOP)
                .setState(PlaybackState.STATE_PLAYING, 0L, 1.0f)
                .build();
        mediaSession.setPlaybackState(state);
        mediaSession.setMetadata(new MediaMetadata.Builder()
                .putString(MediaMetadata.METADATA_KEY_TITLE, "Mobile Debian Audio")
                .putString(MediaMetadata.METADATA_KEY_ARTIST, "PipeWire AAudio Bridge")
                .build());
        mediaSession.setActive(true);
    }

    private void promoteForeground() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Audio & Telephony Bridge", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Notification.Builder nb = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notif = nb
                .setContentTitle("Mobile Debian Audio & Calls")
                .setContentText("48 kHz low-latency bridge")
                .setSmallIcon(android.R.drawable.stat_sys_headset)
                .setOngoing(true)
                .build();

        if (Build.VERSION.SDK_INT >= 29) {
            int types = ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL
                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE;
            startForeground(NOTIFICATION_ID, notif, types);
        } else {
            startForeground(NOTIFICATION_ID, notif);
        }
    }

    private final java.util.concurrent.ScheduledExecutorService adpfTidMonitor =
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
    private volatile int enrolledAudioTid = 0;

    public synchronized boolean startAudioBridge(
            ParcelFileDescriptor shmPfd,
            ParcelFileDescriptor eventPfd,
            int rateHz,
            int initialQuantum) {
        stopAudioBridge();
        if (shmPfd == null || eventPfd == null || !SubstrateApp.isNativeLoaded()) {
            return false;
        }
        this.sampleRateHz = (rateHz > 0) ? rateHz : 48000;
        this.quantumFrames = (initialQuantum > 0) ? initialQuantum : 256;
        try {
            int shmFd = shmPfd.detachFd();
            int evFd = eventPfd.detachFd();
            final long h = SubstrateApp.nativeAudioStartBridge(shmFd, evFd, this.sampleRateHz, this.quantumFrames);
            if (h != 0L) {
                audioBridgeHandle = h;
                int cbTid = SubstrateApp.nativeAudioGetCallbackTid(h);
                if (cbTid > 0) {
                    enrolledAudioTid = cbTid;
                    ResourceGovernor.getInstance(this).setAudioCallbackTid(cbTid);
                }
                for (long delayMs : new long[] { 50L, 200L, 500L, 1500L }) {
                    adpfTidMonitor.schedule(() -> {
                        if (audioBridgeHandle != h || !SubstrateApp.isNativeLoaded()) return;
                        int liveTid = SubstrateApp.nativeAudioGetCallbackTid(h);
                        if (liveTid > 0 && liveTid != enrolledAudioTid) {
                            enrolledAudioTid = liveTid;
                            ResourceGovernor.getInstance(SubstrateMediaService.this).setAudioCallbackTid(liveTid);
                        }
                    }, delayMs, java.util.concurrent.TimeUnit.MILLISECONDS);
                }
                return true;
            }
        } catch (Throwable t) {
            Log.e(TAG, "Failed to start native AAudio bridge", t);
        } finally {
            closeQuietly(shmPfd);
            closeQuietly(eventPfd);
        }
        return false;
    }

    public synchronized void stopAudioBridge() {
        if (audioBridgeHandle != 0L) {
            try {
                SubstrateApp.nativeAudioStopBridge(audioBridgeHandle);
            } catch (Throwable ignored) {}
            audioBridgeHandle = 0L;
            enrolledAudioTid = 0;
            ResourceGovernor.getInstance(this).setAudioCallbackTid(0);
        }
    }

    public void setQuantumFrames(int quantum) {
        if (quantum == 256 || quantum == 1024) {
            this.quantumFrames = quantum;
        }
    }

    public void setActiveRoute(String route) {
        if (route != null && !route.isEmpty()) {
            this.activeRoute = route;
        }
    }

    public String getAudioStateJson() {
        return "{\"sample_rate_hz\":" + sampleRateHz
                + ",\"quantum_frames\":" + quantumFrames
                + ",\"ring_bytes\":65536"
                + ",\"xruns\":" + xruns
                + ",\"route\":\"" + activeRoute + "\"}";
    }

    private static void closeQuietly(ParcelFileDescriptor pfd) {
        if (pfd != null) {
            try { pfd.close(); } catch (IOException ignored) {}
        }
    }
}
