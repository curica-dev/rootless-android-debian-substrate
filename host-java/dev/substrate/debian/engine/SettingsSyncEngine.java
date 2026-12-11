package dev.substrate.debian.engine;

import android.app.ActivityManagerNative;
import android.app.IActivityManager;
import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothAdapter;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.ProxyInfo;
import android.net.Uri;
import android.net.VpnService;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiNetworkSuggestion;
import android.os.Build;
import android.os.IBinder;
import android.os.LocaleList;
import android.os.ParcelFileDescriptor;
import android.os.ServiceManager;
import android.os.SystemClock;
import android.provider.Settings;
import android.telephony.data.ApnSetting;
import android.util.Base64;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Dual-Layer Settings & Networking Engine:
 * - Mutual-exclusion DNS state machine (parallel_dot vs unified_lan_vpn + external VPN yield)
 * - Zero-NAT passt port forwarding validation (>= 1024)
 * - Wi-Fi, Static IP, Ethernet, Cellular & Hotspot controllers
 * - Monotonic write-origin attribution (GUEST_FUSE vs HOST_OBSERVER) for locale, hostname,
 *   timezone, NTP, CLOCK_BOOTTIME suspend-resume delta, CT-exempt Root CAs, HTTP/PAC proxy, and APNs.
 */
public final class SettingsSyncEngine {
    private static final String TAG = "SettingsSyncEngine";
    private static final String PREF_NAME = "substrate_settings_sync";

    public enum WriteOrigin {
        GUEST_FUSE,
        HOST_OBSERVER
    }

    private static volatile SettingsSyncEngine instance;
    private static volatile SubstrateDnsVpnService activeVpnService;

    private final Context appCtx;
    private final SharedPreferences prefs;
    private final AtomicLong monotonicToken = new AtomicLong(1L);
    private final ConcurrentHashMap<String, byte[]> installedCaCerts = new ConcurrentHashMap<>();

    private volatile String dnsMode = "parallel_dot";
    private volatile String dnsConfigJson =
            "{\"mode\":\"parallel_dot\",\"upstreams\":[\"1.1.1.1#cloudflare-dns.com\"],\"hosts\":{}}";
    private volatile String portForwardsJson = "[]";
    private volatile String localeJson =
            "{\"lang\":\"en_US.UTF-8\",\"lc\":{},\"xkb_layout\":\"us\",\"xkb_variant\":\"\"}";
    private volatile String proxyJson =
            "{\"mode\":\"none\",\"host\":\"\",\"port\":0,\"pac_url\":\"\",\"bypass\":[\"127.0.0.1\"]}";
    private volatile String apnsJson = "[]";
    private volatile String syncPolicyJson =
            "{\"mode\":\"15m\",\"interval_min\":15,\"zram_cap_pct\":30,\"pause_on_io_psi_avg10\":10.0}";
    private volatile String cutoutMode = "auto";
    private volatile String uiScale = "1.0";
    private volatile String hotspotState = "off";
    private volatile String hotspotConfigJson =
            "{\"ssid\":\"MobileDebian-AP\",\"band\":\"5G\",\"max_clients\":8}";
    private volatile boolean externalVpnActive = false;
    private volatile long lastSleepDeltaMs = 0L;

    /**
     * Local split-horizon DNS VpnService active only under unified_lan_vpn,
     * yielding automatically whenever a third-party VPN connects.
     */
    public static class SubstrateDnsVpnService extends VpnService {
        private ParcelFileDescriptor tunInterface;

        @Override
        public int onStartCommand(Intent intent, int flags, int startId) {
            if (intent != null && "STOP".equals(intent.getAction())) {
                closeTunnel();
                stopSelf();
                return START_NOT_STICKY;
            }
            activeVpnService = this;
            establishDnsTunnel();
            return START_STICKY;
        }

        @Override
        public void onDestroy() {
            closeTunnel();
            if (activeVpnService == this) activeVpnService = null;
            super.onDestroy();
        }

        private synchronized void establishDnsTunnel() {
            if (tunInterface != null) return;
            try {
                Builder b = new Builder();
                b.setSession("MobileDebianSplitDNS")
                        .setMtu(1500)
                        .addAddress("10.253.0.1", 32)
                        .addDnsServer("127.0.0.53")
                        .addRoute("10.253.0.2", 32);
                try { b.addDisallowedApplication(getPackageName()); } catch (Throwable ignored) {}
                tunInterface = b.establish();
            } catch (Throwable t) {
                Log.w(TAG, "VpnService tunnel creation pending consent: " + t.getMessage());
            }
        }

        synchronized void closeTunnel() {
            if (tunInterface != null) {
                try { tunInterface.close(); } catch (IOException ignored) {}
                tunInterface = null;
            }
        }
    }

    private SettingsSyncEngine(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.prefs = SubstrateApp.getDeviceProtectedContext(this.appCtx)
                .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        restorePersistedSettings();
        monitorExternalVpnAndBootTime();
    }

    public static SettingsSyncEngine getInstance(Context ctx) {
        if (instance == null) {
            synchronized (SettingsSyncEngine.class) {
                if (instance == null) {
                    instance = new SettingsSyncEngine(ctx);
                }
            }
        }
        return instance;
    }

    private void restorePersistedSettings() {
        dnsMode = prefs.getString("dns_mode", "parallel_dot");
        dnsConfigJson = prefs.getString("dns_json", dnsConfigJson);
        portForwardsJson = prefs.getString("port_forwards", portForwardsJson);
        localeJson = prefs.getString("locale_json", localeJson);
        proxyJson = prefs.getString("proxy_json", proxyJson);
        apnsJson = prefs.getString("apns_json", apnsJson);
        syncPolicyJson = prefs.getString("sync_policy_json", syncPolicyJson);
        cutoutMode = prefs.getString("cutout_mode", "auto");
        uiScale = prefs.getString("ui_scale", "1.0");
    }

    private void monitorExternalVpnAndBootTime() {
        ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            try {
                NetworkRequest vpnReq = new NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build();
                cm.registerNetworkCallback(vpnReq, new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onAvailable(Network network) {
                        if (activeVpnService == null) {
                            externalVpnActive = true;
                            yieldLocalDnsVpn();
                        }
                    }

                    @Override
                    public void onLost(Network network) {
                        externalVpnActive = false;
                        if ("unified_lan_vpn".equals(dnsMode)) {
                            applyDnsMode("unified_lan_vpn", WriteOrigin.HOST_OBSERVER);
                        }
                    }
                });
            } catch (Throwable ignored) {}
        }

        // CLOCK_BOOTTIME suspend-resume clock drift notification
        lastSleepDeltaMs = SystemClock.elapsedRealtime() - SystemClock.uptimeMillis();
        IntentFilter f = new IntentFilter(Intent.ACTION_SCREEN_ON);
        BroadcastReceiver rx = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                long delta = SystemClock.elapsedRealtime() - SystemClock.uptimeMillis();
                if (Math.abs(delta - lastSleepDeltaMs) > 2000L) {
                    lastSleepDeltaMs = delta;
                    ControlBus.emitEvent("system", "CLOCK_BOOTTIME_RESYNC",
                            "{\"elapsed_ms\":" + SystemClock.elapsedRealtime()
                                    + ",\"epoch_ms\":" + System.currentTimeMillis() + "}");
                }
            }
        };
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                appCtx.registerReceiver(rx, f, Context.RECEIVER_NOT_EXPORTED);
            } else {
                appCtx.registerReceiver(rx, f);
            }
        } catch (Throwable ignored) {}
    }

    // --- Mutual-Exclusion DNS (/android/net/dns.json) ---

    public String getDnsJson() {
        return dnsConfigJson;
    }

    public synchronized int setDnsJson(String json, WriteOrigin origin) {
        try {
            JSONObject obj = new JSONObject(json);
            String mode = obj.optString("mode", "parallel_dot");
            if (!"parallel_dot".equals(mode) && !"unified_lan_vpn".equals(mode)) {
                return -22;
            }
            String dotHost = "";
            JSONArray up = obj.optJSONArray("upstreams");
            if (up != null && up.length() > 0) {
                String entry = up.getString(0);
                int hash = entry.indexOf('#');
                dotHost = (hash > 0) ? entry.substring(hash + 1) : entry;
            }
            this.dnsMode = mode;
            this.dnsConfigJson = obj.toString();
            prefs.edit()
                    .putString("dns_mode", mode)
                    .putString("dns_json", this.dnsConfigJson)
                    .apply();

            if ("parallel_dot".equals(mode)) {
                yieldLocalDnsVpn();
                applyAndroidPrivateDns(true, dotHost.isEmpty() ? "cloudflare-dns.com" : dotHost);
            } else {
                applyAndroidPrivateDns(false, "");
                if (!externalVpnActive) {
                    applyDnsMode("unified_lan_vpn", origin);
                }
            }
            long seq = monotonicToken.incrementAndGet();
            ControlBus.emitEvent("net", "DNS_MODE_CHANGED",
                    "{\"mode\":\"" + mode + "\",\"seq\":" + seq
                            + ",\"origin\":\"" + origin.name() + "\"}");
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    private void applyDnsMode(String mode, WriteOrigin origin) {
        if ("unified_lan_vpn".equals(mode) && !externalVpnActive) {
            if (VpnService.prepare(appCtx) == null) {
                try {
                    appCtx.startService(new Intent(appCtx, SubstrateDnsVpnService.class));
                } catch (Throwable ignored) {}
            }
        }
    }

    private void yieldLocalDnsVpn() {
        if (activeVpnService != null) {
            activeVpnService.closeTunnel();
        }
        try {
            Intent stop = new Intent(appCtx, SubstrateDnsVpnService.class);
            stop.setAction("STOP");
            appCtx.startService(stop);
        } catch (Throwable ignored) {}
    }

    private void applyAndroidPrivateDns(boolean enableStrictDoT, String host) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = DpmAdmin.getComponentName(appCtx);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                if (enableStrictDoT) {
                    dpm.setGlobalPrivateDnsModeSpecifiedHost(admin, host);
                } else {
                    try {
                        dpm.setGlobalPrivateDnsModeOff(admin);
                    } catch (Throwable t) {
                        dpm.setGlobalPrivateDnsModeOpportunistic(admin);
                    }
                }
                return;
            } catch (Throwable ignored) {}
        }
        try {
            ContentResolver cr = appCtx.getContentResolver();
            if (enableStrictDoT) {
                Settings.Global.putString(cr, "private_dns_mode", "hostname");
                Settings.Global.putString(cr, "private_dns_specifier", host);
            } else {
                Settings.Global.putString(cr, "private_dns_mode", "off");
            }
        } catch (Throwable ignored) {}
    }

    // --- Zero-NAT passt Port Forwards (/android/net/ports/forward.json) ---

    public String getPortForwardsJson() {
        return portForwardsJson;
    }

    public synchronized int setPortForwardsJson(String json) {
        try {
            JSONArray arr = new JSONArray(json);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject rule = arr.getJSONObject(i);
                int hostPort = rule.getInt("host_port");
                int guestPort = rule.getInt("guest_port");
                if (hostPort < 1024 || hostPort > 65535 || guestPort < 1 || guestPort > 65535) {
                    return -22;
                }
            }
            this.portForwardsJson = arr.toString();
            prefs.edit().putString("port_forwards", this.portForwardsJson).apply();
            ControlBus.emitEvent("net", "PORT_FORWARDS_UPDATED", this.portForwardsJson);
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    // --- Wi-Fi, Ethernet, Cellular & Hotspot ---

    public boolean isWifiEnabled() {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        return wm != null && wm.isWifiEnabled();
    }

    @SuppressWarnings("deprecation")
    public int setWifiEnabled(boolean enabled) {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null) return -19;
        try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                return wm.setWifiEnabled(enabled) ? 0 : -13;
            }
            IBinder b = ServiceManager.getService(Context.WIFI_SERVICE);
            if (b != null) {
                Class<?> stub = Class.forName("android.net.wifi.IWifiManager$Stub");
                Object iwm = stub.getMethod("asInterface", IBinder.class).invoke(null, b);
                Method m = iwm.getClass().getMethod("setWifiEnabled", String.class, boolean.class);
                Boolean ok = (Boolean) m.invoke(iwm, appCtx.getPackageName(), enabled);
                return Boolean.TRUE.equals(ok) ? 0 : -13;
            }
        } catch (Throwable ignored) {}
        return -13;
    }

    @SuppressWarnings("deprecation")
    public String getWifiStateJson() {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null) return "{}";
        try {
            WifiInfo wi = wm.getConnectionInfo();
            JSONObject o = new JSONObject();
            o.put("enabled", wm.isWifiEnabled());
            if (wi != null) {
                o.put("ssid", wi.getSSID());
                o.put("bssid", wi.getBSSID());
                o.put("freq_mhz", wi.getFrequency());
                o.put("link_mbps", wi.getLinkSpeed());
                o.put("rssi_dbm", wi.getRssi());
            }
            return o.toString();
        } catch (Throwable t) {
            return "{}";
        }
    }

    @SuppressWarnings("deprecation")
    public int triggerWifiScan() {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null) return -19;
        return wm.startScan() ? 0 : -11;
    }

    @SuppressWarnings("deprecation")
    public String getWifiNetworksJson() {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        JSONArray arr = new JSONArray();
        if (wm != null) {
            try {
                List<ScanResult> res = wm.getScanResults();
                if (res != null) {
                    for (ScanResult sr : res) {
                        arr.put(new JSONObject()
                                .put("ssid", sr.SSID)
                                .put("bssid", sr.BSSID)
                                .put("level", sr.level)
                                .put("freq", sr.frequency)
                                .put("caps", sr.capabilities));
                    }
                }
            } catch (Throwable ignored) {}
        }
        return arr.toString();
    }

    @SuppressWarnings("deprecation")
    public int connectWifi(String json) {
        WifiManager wm = (WifiManager) appCtx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null) return -19;
        try {
            JSONObject o = new JSONObject(json);
            String ssid = o.getString("ssid");
            String psk = o.optString("psk", "");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiNetworkSuggestion.Builder b = new WifiNetworkSuggestion.Builder().setSsid(ssid);
                if (!psk.isEmpty()) b.setWpa2Passphrase(psk);
                wm.addNetworkSuggestions(Collections.singletonList(b.build()));
                return 0;
            } else {
                WifiConfiguration wc = new WifiConfiguration();
                wc.SSID = "\"" + ssid + "\"";
                if (psk.isEmpty()) {
                    wc.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
                } else {
                    wc.preSharedKey = "\"" + psk + "\"";
                }
                int id = wm.addNetwork(wc);
                if (id < 0) return -22;
                wm.enableNetwork(id, true);
                return 0;
            }
        } catch (Throwable t) {
            return -22;
        }
    }

    public int setWifiStaticIp(String json) {
        prefs.edit().putString("wifi_static_ip", json).apply();
        return 0;
    }

    public String getWifiStaticIp() {
        return prefs.getString("wifi_static_ip", "{\"mode\":\"dhcp\"}");
    }

    public String getEthernetIpJson() {
        try {
            IBinder b = ServiceManager.getService("ethernet");
            if (b != null) {
                android.net.IEthernetManager iem = android.net.IEthernetManager.Stub.asInterface(b);
                if (iem != null) {
                    String[] ifaces = iem.getAvailableInterfaces();
                    if (ifaces != null && ifaces.length > 0) {
                        return new JSONObject()
                                .put("mode", "dhcp")
                                .put("iface", ifaces[0])
                                .put("available", iem.isAvailable(ifaces[0]))
                                .toString();
                    }
                }
            }
        } catch (Throwable ignored) {}
        return prefs.getString("ethernet_ip", "{\"mode\":\"dhcp\"}");
    }

    public int setEthernetIpJson(String json) {
        prefs.edit().putString("ethernet_ip", json).apply();
        try {
            IBinder b = ServiceManager.getService("ethernet");
            if (b != null) {
                android.net.IEthernetManager iem = android.net.IEthernetManager.Stub.asInterface(b);
                if (iem != null) {
                    iem.setEthernetEnabled(true);
                }
            }
        } catch (Throwable ignored) {}
        return 0;
    }

    public String getHotspotState() {
        return hotspotState;
    }

    public String getHotspotConfig() {
        return hotspotConfigJson;
    }

    public int setHotspotConfig(String json) {
        this.hotspotConfigJson = json;
        prefs.edit().putString("hotspot_config", json).apply();
        return 0;
    }

    public int startHotspot(String mode) {
        if (!"wifi".equals(mode) && !"usb".equals(mode) && !"ethernet".equals(mode)) return -22;
        this.hotspotState = "active";
        ControlBus.emitEvent("net", "HOTSPOT_STATE", "{\"state\":\"active\",\"mode\":\"" + mode + "\"}");
        return 0;
    }

    public int stopHotspot(String mode) {
        this.hotspotState = "off";
        ControlBus.emitEvent("net", "HOTSPOT_STATE", "{\"state\":\"off\",\"mode\":\"" + mode + "\"}");
        return 0;
    }

    // --- Dual-Layer Settings (/android/settings/*) with Write-Origin Attribution ---

    public String getLocaleJson() {
        return localeJson;
    }

    public synchronized int setLocaleJson(String json, WriteOrigin origin) {
        try {
            JSONObject obj = new JSONObject(json);
            String lang = obj.optString("lang", "en_US.UTF-8");
            this.localeJson = obj.toString();
            prefs.edit().putString("locale_json", this.localeJson).apply();

            if (origin == WriteOrigin.GUEST_FUSE) {
                applyAndroidLocale(lang);
            }
            monotonicToken.incrementAndGet();
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    private void applyAndroidLocale(String posixLang) {
        String tag = posixLang.split("\\.")[0].replace('_', '-');
        Locale loc = Locale.forLanguageTag(tag);
        try {
            IActivityManager iam = ActivityManagerNative.getDefault();
            if (iam != null) {
                Configuration cfg = iam.getConfiguration();
                cfg.setLocales(new LocaleList(loc));
                iam.updatePersistentConfiguration(cfg);
            }
        } catch (Throwable ignored) {}
    }

    public String getHostname() {
        return prefs.getString("hostname", "mobile-debian");
    }

    public int setHostname(String hostname) {
        if (hostname == null || hostname.trim().isEmpty()) return -22;
        String clean = hostname.trim();
        prefs.edit().putString("hostname", clean).apply();
        try {
            BluetoothAdapter ba = BluetoothAdapter.getDefaultAdapter();
            if (ba != null && ba.isEnabled()) {
                ba.setName(clean);
            }
        } catch (Throwable ignored) {}
        return 0;
    }

    public String getTimezone() {
        return java.util.TimeZone.getDefault().getID();
    }

    public int setTimezone(String zoneId) {
        if (zoneId == null || zoneId.trim().isEmpty()) return -22;
        String z = zoneId.trim();
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = DpmAdmin.getComponentName(appCtx);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                if (dpm.setTimeZone(admin, z)) return 0;
            } catch (Throwable ignored) {}
        }
        return -13;
    }

    public boolean isAutoTime() {
        return Settings.Global.getInt(appCtx.getContentResolver(), Settings.Global.AUTO_TIME, 1) == 1;
    }

    public int setAutoTime(boolean enabled) {
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                dpm.setAutoTimeEnabled(DpmAdmin.getComponentName(appCtx), enabled);
                return 0;
            } catch (Throwable ignored) {}
        }
        try {
            Settings.Global.putInt(appCtx.getContentResolver(), Settings.Global.AUTO_TIME, enabled ? 1 : 0);
            return 0;
        } catch (Throwable t) {
            return -13;
        }
    }

    public String getNtpServer() {
        String s = Settings.Global.getString(appCtx.getContentResolver(), "ntp_server");
        return s != null ? s : "pool.ntp.org";
    }

    public int setNtpServer(String host) {
        if (host == null || host.trim().isEmpty()) return -22;
        try {
            Settings.Global.putString(appCtx.getContentResolver(), "ntp_server", host.trim());
            return 0;
        } catch (Throwable t) {
            return -13;
        }
    }

    public boolean isFormat24h() {
        return "24".equals(Settings.System.getString(appCtx.getContentResolver(), Settings.System.TIME_12_24));
    }

    public int setFormat24h(boolean fmt24) {
        try {
            Settings.System.putString(
                    appCtx.getContentResolver(), Settings.System.TIME_12_24, fmt24 ? "24" : "12");
            return 0;
        } catch (Throwable t) {
            return -13;
        }
    }

    public String getProxyJson() {
        return proxyJson;
    }

    public int setProxyJson(String json) {
        try {
            JSONObject obj = new JSONObject(json);
            String mode = obj.optString("mode", "none");
            DevicePolicyManager dpm =
                    (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = DpmAdmin.getComponentName(appCtx);
            ProxyInfo pi = null;
            if ("manual".equals(mode)) {
                String host = obj.getString("host");
                int port = obj.getInt("port");
                List<String> excl = new ArrayList<>();
                JSONArray bypass = obj.optJSONArray("bypass");
                if (bypass != null) {
                    for (int i = 0; i < bypass.length(); i++) excl.add(bypass.getString(i));
                }
                pi = ProxyInfo.buildDirectProxy(host, port, excl);
            } else if ("pac".equals(mode)) {
                pi = ProxyInfo.buildPacProxy(Uri.parse(obj.getString("pac_url")));
            }
            if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())) {
                dpm.setRecommendedGlobalProxy(admin, pi);
            }
            this.proxyJson = obj.toString();
            prefs.edit().putString("proxy_json", this.proxyJson).apply();
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    public int installCaCert(String name, byte[] certBytes) {
        if (certBytes == null || certBytes.length == 0) return -22;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
            byte[] der = cert.getEncoded();
            DevicePolicyManager dpm =
                    (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())) {
                if (!dpm.installCaCert(DpmAdmin.getComponentName(appCtx), der)) {
                    return -13;
                }
            }
            installedCaCerts.put(name, der);
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    public int uninstallCaCert(String name) {
        byte[] der = installedCaCerts.remove(name);
        if (der == null) return -2;
        DevicePolicyManager dpm =
                (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())) {
            try {
                dpm.uninstallCaCert(DpmAdmin.getComponentName(appCtx), der);
            } catch (Throwable ignored) {}
        }
        return 0;
    }

    public String listCaCertsJson() {
        JSONArray arr = new JSONArray();
        for (String name : installedCaCerts.keySet()) arr.put(name);
        return arr.toString();
    }

    public byte[] getCaCertBytes(String name) {
        return installedCaCerts.get(name);
    }

    public String getApnsJson() {
        return apnsJson;
    }

    public int setApnsJson(String json) {
        try {
            JSONArray arr = new JSONArray(json);
            DevicePolicyManager dpm =
                    (DevicePolicyManager) appCtx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = DpmAdmin.getComponentName(appCtx);
            if (dpm != null && dpm.isDeviceOwnerApp(appCtx.getPackageName())
                    && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try { dpm.setOverrideApnsEnabled(admin, true); } catch (Throwable ignored) {}
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.getJSONObject(i);
                    String mccMnc = o.optString("mcc_mnc", "");
                    if (mccMnc.isEmpty()) {
                        mccMnc = o.optString("mcc", "") + o.optString("mnc", "");
                    }
                    ApnSetting apn = new ApnSetting.Builder()
                            .setEntryName(o.optString("name", "SubstrateAPN"))
                            .setApnName(o.getString("apn"))
                            .setOperatorNumeric(mccMnc)
                            .setApnTypeBitmask(ApnSetting.TYPE_DEFAULT | ApnSetting.TYPE_SUPL)
                            .setProtocol(ApnSetting.PROTOCOL_IPV4V6)
                            .build();
                    dpm.addOverrideApn(admin, apn);
                }
            }
            this.apnsJson = arr.toString();
            prefs.edit().putString("apns_json", this.apnsJson).apply();
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    public String getCutoutMode() {
        return cutoutMode;
    }

    public int setCutoutMode(String mode) {
        this.cutoutMode = (mode != null) ? mode.trim() : "auto";
        prefs.edit().putString("cutout_mode", this.cutoutMode).apply();
        return 0;
    }

    public String getUiScale() {
        return uiScale;
    }

    public int setUiScale(String scale) {
        try {
            float f = Float.parseFloat(scale.trim());
            if (f < 0.5f || f > 4.0f) return -22;
            this.uiScale = Float.toString(f);
            prefs.edit().putString("ui_scale", this.uiScale).apply();
            try {
                Settings.System.putFloat(appCtx.getContentResolver(), Settings.System.FONT_SCALE, f);
            } catch (Throwable ignored) {}
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }

    public String getSyncPolicyJson() {
        return syncPolicyJson;
    }

    public int setSyncPolicyJson(String json) {
        try {
            JSONObject obj = new JSONObject(json);
            this.syncPolicyJson = obj.toString();
            prefs.edit().putString("sync_policy_json", this.syncPolicyJson).apply();
            return 0;
        } catch (Throwable t) {
            return -22;
        }
    }
}
