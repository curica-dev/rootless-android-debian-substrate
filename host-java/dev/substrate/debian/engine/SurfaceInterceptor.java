package dev.substrate.debian.engine;

import android.app.Notification;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.Icon;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbManager;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.media.AudioManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.provider.Settings;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;
import android.util.Log;
import dev.substrate.debian.bus.ControlBus;
import dev.substrate.debian.ui.WorkstationActivity;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Captures Android system surfaces at Layer 1/2 and forwards them cleanly into /android/*:
 * - Notifications + inline RemoteInput replies (/android/ui/notifications/*)
 * - Zero-HUD Volume & Display Brightness (/android/ui/{audio,display}/*)
 * - Bidirectional Clipboard (/android/ui/clipboard/*)
 * - Bluetooth Classic/BLE pairing & devices (/android/bluetooth/*)
 * - USB OTG attachment & UsbDeviceConnection FD handoff (/android/hw/usb/*)
 * - Battery, Thermal, Vibrator/Torch, Sensors, GNSS & Cameras (/android/hw/*)
 */
public class SurfaceInterceptor extends NotificationListenerService {
    private static final String TAG = "SurfaceInterceptor";
    private static volatile SurfaceInterceptor activeService;
    private static volatile HardwareBridge bridge;

    private static final class CapturedNotification {
        String id;
        String key;
        String pkg;
        String title;
        String text;
        long postTime;
        byte[] iconPng;
        Notification.Action[] actions;
    }

    public static final class HardwareBridge {
        private final Context appCtx;
        private final ConcurrentHashMap<String, CapturedNotification> notifications = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, UsbDeviceConnection> claimedUsb = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<Integer, float[]> lastSensorValues = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<Integer, SensorEventListener> activeSensorListeners = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<Integer, Long> lastSensorReadMs = new ConcurrentHashMap<>();
        private final java.util.concurrent.ScheduledExecutorService sensorSweep =
                java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
        private volatile BluetoothDevice pendingPairingDevice;
        private volatile int pendingPairingVariant = -1;
        private volatile int pendingPairingPasskey = -1;
        private volatile boolean gnssEnabled = false;
        private volatile Location lastLocation;
        private volatile int dutyGuardC = 45;
        private volatile boolean receiversRegistered = false;

        HardwareBridge(Context ctx) {
            this.appCtx = ctx.getApplicationContext();
            registerSystemReceivers();
        }

        private synchronized void registerSystemReceivers() {
            if (receiversRegistered) return;
            receiversRegistered = true;

            // Clipboard listener
            try {
                ClipboardManager cm = (ClipboardManager) appCtx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.addPrimaryClipChangedListener(() -> {
                        String text = getClipboardText();
                        ControlBus.emitEvent("ui/clipboard", "CLIPBOARD_CHANGED",
                                "{\"len\":" + text.length() + "}");
                    });
                }
            } catch (Throwable ignored) {}

            // Bluetooth & USB OTG broadcast receivers
            IntentFilter f = new IntentFilter();
            f.addAction(BluetoothDevice.ACTION_PAIRING_REQUEST);
            f.addAction(BluetoothDevice.ACTION_FOUND);
            f.addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED);
            f.addAction(BluetoothAdapter.ACTION_STATE_CHANGED);
            f.addAction(BluetoothAdapter.ACTION_DISCOVERY_STARTED);
            f.addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED);
            f.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
            f.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);
            BroadcastReceiver rx = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null || intent.getAction() == null) return;
                    String act = intent.getAction();
                    if (BluetoothDevice.ACTION_PAIRING_REQUEST.equals(act)) {
                        BluetoothDevice dev = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
                        int variant = intent.getIntExtra(BluetoothDevice.EXTRA_PAIRING_VARIANT, -1);
                        int key = intent.getIntExtra(BluetoothDevice.EXTRA_PAIRING_KEY, -1);
                        pendingPairingDevice = dev;
                        pendingPairingVariant = variant;
                        pendingPairingPasskey = key;
                        if (isOrderedBroadcast()) {
                            try { abortBroadcast(); } catch (Throwable ignored) {}
                        }
                        ControlBus.emitEvent("bluetooth", "PAIRING_REQUEST", getPendingPairingJson());
                    } else if (BluetoothDevice.ACTION_FOUND.equals(act)) {
                        BluetoothDevice dev = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
                        if (dev != null) {
                            ControlBus.emitEvent("bluetooth", "DEVICE_FOUND",
                                    "{\"mac\":\"" + dev.getAddress() + "\"}");
                        }
                    } else if (BluetoothDevice.ACTION_BOND_STATE_CHANGED.equals(act)) {
                        BluetoothDevice dev = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
                        int state = intent.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE, -1);
                        if (state == BluetoothDevice.BOND_BONDED || state == BluetoothDevice.BOND_NONE) {
                            pendingPairingDevice = null;
                        }
                        if (dev != null) {
                            ControlBus.emitEvent("bluetooth", "BOND_STATE",
                                    "{\"mac\":\"" + dev.getAddress() + "\",\"state\":" + state + "}");
                        }
                    } else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(act)) {
                        UsbDevice dev = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                        if (dev != null) {
                            ControlBus.emitEvent("hw/usb", "USB_ATTACHED",
                                    "{\"bus_dev\":\"" + busDevKey(dev) + "\",\"vid\":"
                                            + dev.getVendorId() + ",\"pid\":" + dev.getProductId() + "}");
                        }
                    } else if (UsbManager.ACTION_USB_DEVICE_DETACHED.equals(act)) {
                        UsbDevice dev = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                        if (dev != null) {
                            String k = busDevKey(dev);
                            UsbDeviceConnection conn = claimedUsb.remove(k);
                            if (conn != null) {
                                try { conn.close(); } catch (Throwable ignored) {}
                            }
                            ControlBus.emitEvent("hw/usb", "USB_DETACHED", "{\"bus_dev\":\"" + k + "\"}");
                        }
                    }
                }
            };
            try {
                if (Build.VERSION.SDK_INT >= 33) {
                    appCtx.registerReceiver(rx, f, Context.RECEIVER_EXPORTED);
                } else {
                    appCtx.registerReceiver(rx, f);
                }
            } catch (Throwable t) {
                Log.w(TAG, "Receiver registration warning: " + t.getMessage());
            }
        }

        // --- Notifications + RemoteInput ---

        void onNotificationPosted(StatusBarNotification sbn) {
            if (sbn == null || sbn.getNotification() == null) return;
            Notification n = sbn.getNotification();
            Bundle extras = n.extras;
            String id = Integer.toHexString(sbn.getKey().hashCode());
            CapturedNotification cn = new CapturedNotification();
            cn.id = id;
            cn.key = sbn.getKey();
            cn.pkg = sbn.getPackageName();
            cn.postTime = sbn.getPostTime();
            cn.title = (extras != null && extras.getCharSequence(Notification.EXTRA_TITLE) != null)
                    ? extras.getCharSequence(Notification.EXTRA_TITLE).toString() : "";
            cn.text = (extras != null && extras.getCharSequence(Notification.EXTRA_TEXT) != null)
                    ? extras.getCharSequence(Notification.EXTRA_TEXT).toString() : "";
            cn.actions = n.actions;
            cn.iconPng = extractIconPng(n);
            notifications.put(id, cn);
            ControlBus.emitEvent("ui/notifications", "POSTED", getNotificationInfoJson(id));
        }

        void onNotificationRemoved(StatusBarNotification sbn) {
            if (sbn == null) return;
            String id = Integer.toHexString(sbn.getKey().hashCode());
            notifications.remove(id);
            ControlBus.emitEvent("ui/notifications", "REMOVED", "{\"id\":\"" + id + "\"}");
        }

        public String listNotificationsJson() {
            JSONArray arr = new JSONArray();
            for (String id : notifications.keySet()) {
                try {
                    arr.put(new JSONObject(getNotificationInfoJson(id)));
                } catch (Throwable ignored) {}
            }
            return arr.toString();
        }

        public String getNotificationInfoJson(String id) {
            CapturedNotification cn = notifications.get(id);
            if (cn == null) return null;
            try {
                JSONObject o = new JSONObject();
                o.put("id", cn.id);
                o.put("pkg", cn.pkg);
                o.put("title", cn.title);
                o.put("text", cn.text);
                o.put("post_time", cn.postTime);
                boolean hasReply = false;
                JSONArray acts = new JSONArray();
                if (cn.actions != null) {
                    for (int i = 0; i < cn.actions.length; i++) {
                        Notification.Action a = cn.actions[i];
                        JSONObject ao = new JSONObject();
                        ao.put("index", i);
                        ao.put("title", a.title != null ? a.title.toString() : "");
                        boolean ri = a.getRemoteInputs() != null && a.getRemoteInputs().length > 0;
                        if (ri) hasReply = true;
                        ao.put("remote_input", ri);
                        acts.put(ao);
                    }
                }
                o.put("has_remote_input", hasReply);
                o.put("actions", acts);
                return o.toString();
            } catch (Throwable t) {
                return "{}";
            }
        }

        public byte[] getNotificationIconPng(String id) {
            CapturedNotification cn = notifications.get(id);
            return (cn != null) ? cn.iconPng : null;
        }

        public int replyNotification(String id, String replyText) {
            CapturedNotification cn = notifications.get(id);
            if (cn == null || cn.actions == null) return -2;
            for (Notification.Action a : cn.actions) {
                RemoteInput[] inputs = a.getRemoteInputs();
                if (inputs == null || inputs.length == 0 || a.actionIntent == null) continue;
                try {
                    Intent fill = new Intent();
                    Bundle results = new Bundle();
                    for (RemoteInput ri : inputs) {
                        results.putCharSequence(ri.getResultKey(), replyText);
                    }
                    RemoteInput.addResultsToIntent(inputs, fill, results);
                    a.actionIntent.send(appCtx, 0, fill);
                    return 0;
                } catch (PendingIntent.CanceledException e) {
                    return -5;
                }
            }
            return -22;
        }

        public int triggerNotificationAction(String id, int index) {
            CapturedNotification cn = notifications.get(id);
            if (cn == null || cn.actions == null || index < 0 || index >= cn.actions.length) return -22;
            Notification.Action a = cn.actions[index];
            if (a.actionIntent == null) return -22;
            try {
                a.actionIntent.send();
                return 0;
            } catch (PendingIntent.CanceledException e) {
                return -5;
            }
        }

        public int dismissNotification(String id) {
            CapturedNotification cn = notifications.remove(id);
            if (cn == null) return -2;
            if (activeService != null) {
                try { activeService.cancelNotification(cn.key); } catch (Throwable ignored) {}
            }
            return 0;
        }

        public void clearAllNotifications() {
            notifications.clear();
            if (activeService != null) {
                try { activeService.cancelAllNotifications(); } catch (Throwable ignored) {}
            }
        }

        private byte[] extractIconPng(Notification n) {
            try {
                Icon ic = n.getSmallIcon();
                if (ic == null) return new byte[0];
                Drawable d = ic.loadDrawable(appCtx);
                if (d == null) return new byte[0];
                Bitmap bmp = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888);
                Canvas c = new Canvas(bmp);
                d.setBounds(0, 0, 48, 48);
                d.draw(c);
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                bmp.compress(Bitmap.CompressFormat.PNG, 100, bos);
                bmp.recycle();
                return bos.toByteArray();
            } catch (Throwable t) {
                return new byte[0];
            }
        }

        // --- Zero-HUD Audio Volumes & Brightness ---

        public int getVolumePercent(int streamType) {
            AudioManager am = (AudioManager) appCtx.getSystemService(Context.AUDIO_SERVICE);
            if (am == null) return 50;
            int max = Math.max(1, am.getStreamMaxVolume(streamType));
            int cur = am.getStreamVolume(streamType);
            return Math.round((cur * 100.0f) / max);
        }

        public int setVolumePercent(int streamType, int pct) {
            if (pct < 0 || pct > 100) return -22;
            AudioManager am = (AudioManager) appCtx.getSystemService(Context.AUDIO_SERVICE);
            if (am == null) return -19;
            int max = Math.max(1, am.getStreamMaxVolume(streamType));
            int idx = Math.round((pct * max) / 100.0f);
            try {
                // Flag 0 suppresses Android OEM Volume OSD completely
                am.setStreamVolume(streamType, idx, 0);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public boolean isMicMuted() {
            AudioManager am = (AudioManager) appCtx.getSystemService(Context.AUDIO_SERVICE);
            return am != null && am.isMicrophoneMute();
        }

        public int setMicMuted(boolean muted) {
            AudioManager am = (AudioManager) appCtx.getSystemService(Context.AUDIO_SERVICE);
            if (am == null) return -19;
            try {
                am.setMicrophoneMute(muted);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public int getBrightness() {
            return Settings.System.getInt(appCtx.getContentResolver(), Settings.System.SCREEN_BRIGHTNESS, 128);
        }

        public int setBrightness(int val) {
            if (val < 0 || val > 255) return -22;
            try {
                Settings.System.putInt(appCtx.getContentResolver(), Settings.System.SCREEN_BRIGHTNESS, val);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public boolean isAutoBrightness() {
            return Settings.System.getInt(
                    appCtx.getContentResolver(),
                    Settings.System.SCREEN_BRIGHTNESS_MODE,
                    Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL)
                    == Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC;
        }

        public int setAutoBrightness(boolean auto) {
            try {
                Settings.System.putInt(
                        appCtx.getContentResolver(),
                        Settings.System.SCREEN_BRIGHTNESS_MODE,
                        auto ? Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC
                                : Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        // --- Clipboard ---

        public String getClipboardText() {
            ClipboardManager cm = (ClipboardManager) appCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null || !cm.hasPrimaryClip()) return "";
            ClipData clip = cm.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) return "";
            CharSequence cs = clip.getItemAt(0).coerceToText(appCtx);
            return cs != null ? cs.toString() : "";
        }

        public int setClipboardText(String text) {
            ClipboardManager cm = (ClipboardManager) appCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) return -19;
            try {
                cm.setPrimaryClip(ClipData.newPlainText("substrate", text == null ? "" : text));
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        // --- Bluetooth Classic & BLE ---

        private BluetoothAdapter getBtAdapter() {
            BluetoothManager bm = (BluetoothManager) appCtx.getSystemService(Context.BLUETOOTH_SERVICE);
            return bm != null ? bm.getAdapter() : BluetoothAdapter.getDefaultAdapter();
        }

        public boolean isBtEnabled() {
            BluetoothAdapter ba = getBtAdapter();
            return ba != null && ba.isEnabled();
        }

        @SuppressWarnings("deprecation")
        public int setBtEnabled(boolean enabled) {
            BluetoothAdapter ba = getBtAdapter();
            if (ba == null) return -19;
            try {
                boolean ok = enabled ? ba.enable() : ba.disable();
                return ok ? 0 : -13;
            } catch (Throwable t) {
                return -13;
            }
        }

        public boolean isBtDiscoverable() {
            BluetoothAdapter ba = getBtAdapter();
            return ba != null && ba.getScanMode() == BluetoothAdapter.SCAN_MODE_CONNECTABLE_DISCOVERABLE;
        }

        public int setBtDiscoverable(boolean discoverable) {
            BluetoothAdapter ba = getBtAdapter();
            if (ba == null) return -19;
            try {
                Method m = ba.getClass().getMethod("setScanMode", int.class);
                m.invoke(ba, discoverable
                        ? BluetoothAdapter.SCAN_MODE_CONNECTABLE_DISCOVERABLE
                        : BluetoothAdapter.SCAN_MODE_CONNECTABLE);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public int setBtScan(String cmd) {
            BluetoothAdapter ba = getBtAdapter();
            if (ba == null) return -19;
            try {
                if ("start".equals(cmd)) {
                    ba.startDiscovery();
                } else if ("stop".equals(cmd)) {
                    ba.cancelDiscovery();
                } else {
                    return -22;
                }
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public String getPendingPairingJson() {
            BluetoothDevice dev = pendingPairingDevice;
            if (dev == null) return "{\"pending\":false}";
            try {
                JSONObject o = new JSONObject();
                o.put("pending", true);
                o.put("mac", dev.getAddress());
                String name = "";
                try { name = dev.getName(); } catch (Throwable ignored) {}
                o.put("name", name != null ? name : "");
                o.put("variant", pendingPairingVariant);
                o.put("passkey", pendingPairingPasskey);
                return o.toString();
            } catch (Throwable t) {
                return "{\"pending\":false}";
            }
        }

        public int confirmBtPairing() {
            BluetoothDevice dev = pendingPairingDevice;
            if (dev == null) return -2;
            try {
                dev.setPairingConfirmation(true);
                pendingPairingDevice = null;
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public int submitBtPin(String pin) {
            BluetoothDevice dev = pendingPairingDevice;
            if (dev == null || pin == null) return -22;
            try {
                dev.setPin(pin.getBytes(StandardCharsets.UTF_8));
                pendingPairingDevice = null;
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public int rejectBtPairing() {
            BluetoothDevice dev = pendingPairingDevice;
            if (dev == null) return -2;
            try {
                Method m = dev.getClass().getMethod("cancelBondProcess");
                m.invoke(dev);
                pendingPairingDevice = null;
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public String listBtDevicesJson() {
            JSONArray arr = new JSONArray();
            BluetoothAdapter ba = getBtAdapter();
            if (ba != null) {
                try {
                    Set<BluetoothDevice> bonded = ba.getBondedDevices();
                    if (bonded != null) {
                        for (BluetoothDevice d : bonded) {
                            arr.put(d.getAddress());
                        }
                    }
                } catch (Throwable ignored) {}
            }
            return arr.toString();
        }

        public String getBtDeviceInfoJson(String mac) {
            BluetoothAdapter ba = getBtAdapter();
            if (ba == null) return null;
            try {
                BluetoothDevice dev = ba.getRemoteDevice(mac);
                JSONObject o = new JSONObject();
                o.put("mac", dev.getAddress());
                o.put("name", dev.getName());
                o.put("bond_state", dev.getBondState());
                o.put("type", dev.getType());
                return o.toString();
            } catch (Throwable t) {
                return null;
            }
        }

        public int btDeviceAction(String mac, String action) {
            BluetoothAdapter ba = getBtAdapter();
            if (ba == null) return -19;
            try {
                BluetoothDevice dev = ba.getRemoteDevice(mac);
                switch (action) {
                    case "connect":
                        Method mc = dev.getClass().getMethod("connect");
                        mc.invoke(dev);
                        return 0;
                    case "disconnect":
                        Method md = dev.getClass().getMethod("disconnect");
                        md.invoke(dev);
                        return 0;
                    case "unpair":
                        Method mr = dev.getClass().getMethod("removeBond");
                        mr.invoke(dev);
                        return 0;
                    default:
                        return -22;
                }
            } catch (Throwable t) {
                return -13;
            }
        }

        // --- USB OTG ---

        private static String busDevKey(UsbDevice dev) {
            return dev.getDeviceName().replace('/', '_');
        }

        public String listUsbDevicesJson() {
            UsbManager um = (UsbManager) appCtx.getSystemService(Context.USB_SERVICE);
            JSONArray arr = new JSONArray();
            if (um != null) {
                HashMap<String, UsbDevice> map = um.getDeviceList();
                for (UsbDevice d : map.values()) {
                    try {
                        JSONObject o = new JSONObject();
                        o.put("bus_dev", busDevKey(d));
                        o.put("device_name", d.getDeviceName());
                        o.put("vid", d.getVendorId());
                        o.put("pid", d.getProductId());
                        o.put("product", d.getProductName());
                        o.put("claimed", claimedUsb.containsKey(busDevKey(d)));
                        arr.put(o);
                    } catch (Throwable ignored) {}
                }
            }
            return arr.toString();
        }

        public String getUsbDeviceInfoJson(String busDev) {
            UsbManager um = (UsbManager) appCtx.getSystemService(Context.USB_SERVICE);
            if (um == null) return null;
            for (UsbDevice d : um.getDeviceList().values()) {
                if (busDevKey(d).equals(busDev)) {
                    try {
                        return new JSONObject()
                                .put("bus_dev", busDev)
                                .put("vid", d.getVendorId())
                                .put("pid", d.getProductId())
                                .put("class", d.getDeviceClass())
                                .put("interfaces", d.getInterfaceCount())
                                .put("claimed", claimedUsb.containsKey(busDev))
                                .toString();
                    } catch (Throwable ignored) {}
                }
            }
            return null;
        }

        public int claimUsbDevice(String busDev) {
            UsbManager um = (UsbManager) appCtx.getSystemService(Context.USB_SERVICE);
            if (um == null) return -19;
            for (UsbDevice d : um.getDeviceList().values()) {
                if (busDevKey(d).equals(busDev)) {
                    if (!um.hasPermission(d)) return -13;
                    UsbDeviceConnection conn = um.openDevice(d);
                    if (conn == null) return -5;
                    claimedUsb.put(busDev, conn);
                    return conn.getFileDescriptor();
                }
            }
            return -2;
        }

        public int releaseUsbDevice(String busDev) {
            UsbDeviceConnection conn = claimedUsb.remove(busDev);
            if (conn == null) return -2;
            try { conn.close(); } catch (Throwable ignored) {}
            return 0;
        }

        // --- Hardware: Battery, Thermal, Feedback, Sensors, GNSS, Cameras ---

        public String getBatteryInfoJson() {
            BatteryManager bm = (BatteryManager) appCtx.getSystemService(Context.BATTERY_SERVICE);
            Intent batt = appCtx.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            int cap = bm != null ? bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) : 100;
            long powerUw = bm != null ? bm.getLongProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) : 0L;
            int statusInt = batt != null ? batt.getIntExtra(BatteryManager.EXTRA_STATUS, 0) : 0;
            int tempTenths = batt != null ? batt.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 250) : 250;
            String status = (statusInt == BatteryManager.BATTERY_STATUS_CHARGING) ? "Charging"
                    : (statusInt == BatteryManager.BATTERY_STATUS_FULL ? "Full" : "Discharging");
            try {
                return new JSONObject()
                        .put("capacity", cap)
                        .put("status", status)
                        .put("temp_c", tempTenths / 10.0)
                        .put("power_uw", powerUw)
                        .toString();
            } catch (Throwable t) {
                return "{}";
            }
        }

        public String getThermalZonesJson() {
            PowerManager pm = (PowerManager) appCtx.getSystemService(Context.POWER_SERVICE);
            int status = (pm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    ? pm.getCurrentThermalStatus() : 0;
            try {
                return new JSONObject()
                        .put("thermal_status", status)
                        .put("duty_guard_c", dutyGuardC)
                        .toString();
            } catch (Throwable t) {
                return "{}";
            }
        }

        public void setDutyGuardC(int degC) {
            this.dutyGuardC = Math.max(30, Math.min(60, degC));
        }

        public int getDutyGuardC() {
            return dutyGuardC;
        }

        public int triggerVibrate(long ms) {
            Vibrator v = (Vibrator) appCtx.getSystemService(Context.VIBRATOR_SERVICE);
            if (v == null || !v.hasVibrator()) return -19;
            long dur = Math.max(10L, Math.min(5000L, ms));
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                v.vibrate(VibrationEffect.createOneShot(dur, VibrationEffect.DEFAULT_AMPLITUDE));
            } else {
                @SuppressWarnings("deprecation")
                long unused = dur;
                v.vibrate(dur);
            }
            return 0;
        }

        public int setTorch(boolean on) {
            CameraManager cm = (CameraManager) appCtx.getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) return -19;
            try {
                for (String id : cm.getCameraIdList()) {
                    Boolean flash = cm.getCameraCharacteristics(id)
                            .get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                    if (Boolean.TRUE.equals(flash)) {
                        cm.setTorchMode(id, on);
                        return 0;
                    }
                }
                return -19;
            } catch (Throwable t) {
                return -13;
            }
        }

        public String listSensorsJson() {
            SensorManager sm = (SensorManager) appCtx.getSystemService(Context.SENSOR_SERVICE);
            JSONArray arr = new JSONArray();
            if (sm != null) {
                for (Sensor s : sm.getSensorList(Sensor.TYPE_ALL)) {
                    try {
                        arr.put(new JSONObject()
                                .put("name", s.getName())
                                .put("type", s.getType())
                                .put("max_range", s.getMaximumRange()));
                    } catch (Throwable ignored) {}
                }
            }
            return arr.toString();
        }

        public String readSensorSample(int sensorType) {
            long now = System.currentTimeMillis();
            lastSensorReadMs.put(sensorType, now);
            final SensorManager sm = (SensorManager) appCtx.getSystemService(Context.SENSOR_SERVICE);
            if (sm != null && !activeSensorListeners.containsKey(sensorType)) {
                Sensor s = sm.getDefaultSensor(sensorType);
                if (s != null) {
                    SensorEventListener listener = new SensorEventListener() {
                        @Override public void onSensorChanged(SensorEvent event) {
                            lastSensorValues.put(sensorType, event.values.clone());
                            Long lastRead = lastSensorReadMs.get(sensorType);
                            if (lastRead != null && System.currentTimeMillis() - lastRead > 5000L) {
                                SensorEventListener removed = activeSensorListeners.remove(sensorType);
                                if (removed != null) {
                                    try { sm.unregisterListener(removed); } catch (Throwable ignored) {}
                                }
                            }
                        }
                        @Override public void onAccuracyChanged(Sensor sensor, int accuracy) {}
                    };
                    if (activeSensorListeners.putIfAbsent(sensorType, listener) == null) {
                        if (sm.registerListener(listener, s, SensorManager.SENSOR_DELAY_UI)) {
                            sensorSweep.schedule(() -> {
                                Long lr = lastSensorReadMs.get(sensorType);
                                if (lr != null && System.currentTimeMillis() - lr >= 5000L) {
                                    SensorEventListener removed = activeSensorListeners.remove(sensorType);
                                    if (removed != null) {
                                        try { sm.unregisterListener(removed); } catch (Throwable ignored) {}
                                    }
                                }
                            }, 5500L, java.util.concurrent.TimeUnit.MILLISECONDS);
                        } else {
                            activeSensorListeners.remove(sensorType, listener);
                        }
                    }
                }
            }
            float[] vals = lastSensorValues.get(sensorType);
            if (vals == null) {
                return "[0,0,0]";
            }
            JSONArray a = new JSONArray();
            for (float v : vals) {
                try { a.put(v); } catch (Throwable ignored) {}
            }
            return a.toString();
        }

        public boolean isGnssEnabled() {
            return gnssEnabled;
        }

        public int setGnssEnabled(boolean enabled) {
            LocationManager lm = (LocationManager) appCtx.getSystemService(Context.LOCATION_SERVICE);
            if (lm == null) return -19;
            gnssEnabled = enabled;
            if (enabled) {
                try {
                    lm.requestLocationUpdates(
                            LocationManager.GPS_PROVIDER, 1000L, 0f,
                            new LocationListener() {
                                @Override public void onLocationChanged(Location loc) { lastLocation = loc; }
                                @Override public void onStatusChanged(String p, int s, Bundle e) {}
                                @Override public void onProviderEnabled(String p) {}
                                @Override public void onProviderDisabled(String p) {}
                            },
                            appCtx.getMainLooper());
                    lastLocation = lm.getLastKnownLocation(LocationManager.GPS_PROVIDER);
                } catch (Throwable t) {
                    return -13;
                }
            }
            return 0;
        }

        public String getGnssFixJson() {
            Location loc = lastLocation;
            if (loc == null) return "{\"fix\":false}";
            try {
                return new JSONObject()
                        .put("fix", true)
                        .put("lat", loc.getLatitude())
                        .put("lon", loc.getLongitude())
                        .put("alt", loc.getAltitude())
                        .put("accuracy_m", loc.getAccuracy())
                        .put("time_utc_ms", loc.getTime())
                        .toString();
            } catch (Throwable t) {
                return "{\"fix\":false}";
            }
        }

        public String listCamerasJson() {
            CameraManager cm = (CameraManager) appCtx.getSystemService(Context.CAMERA_SERVICE);
            JSONArray arr = new JSONArray();
            if (cm != null) {
                try {
                    for (String id : cm.getCameraIdList()) {
                        CameraCharacteristics cc = cm.getCameraCharacteristics(id);
                        Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
                        arr.put(new JSONObject()
                                .put("id", id)
                                .put("facing", facing != null && facing == CameraCharacteristics.LENS_FACING_FRONT
                                        ? "front" : "rear"));
                    }
                } catch (Throwable ignored) {}
            }
            return arr.toString();
        }
    }

    public static synchronized HardwareBridge getBridge(Context ctx) {
        if (bridge == null) {
            bridge = new HardwareBridge(ctx);
        }
        return bridge;
    }

    @Override
    public void onListenerConnected() {
        super.onListenerConnected();
        activeService = this;
        HardwareBridge b = getBridge(this);
        try {
            StatusBarNotification[] active = getActiveNotifications();
            if (active != null) {
                for (StatusBarNotification sbn : active) {
                    b.onNotificationPosted(sbn);
                }
            }
        } catch (Throwable ignored) {}
    }

    @Override
    public void onListenerDisconnected() {
        if (activeService == this) activeService = null;
        super.onListenerDisconnected();
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        getBridge(this).onNotificationPosted(sbn);
    }

    @Override
    public void onNotificationRemoved(StatusBarNotification sbn) {
        getBridge(this).onNotificationRemoved(sbn);
    }
}
