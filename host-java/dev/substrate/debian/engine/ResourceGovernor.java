package dev.substrate.debian.engine;

import android.app.ActivityManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Debug;
import android.os.PerformanceHintManager;
import android.os.Process;
import android.util.Log;
import dev.substrate.debian.SubstrateApp;
import dev.substrate.debian.bus.ControlBus;
import dev.substrate.debian.ui.WorkstationActivity;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Coordinates Android 17 MemoryBudgetManager / cgroup memory.high budgets,
 * unified ADPF PerformanceHintManager.Session for vCPU0 + Render + AAudio TIDs,
 * APK governor tiers, and Screen-Off Deflation with NotVis_Cap OLED Curtain protection.
 */
public final class ResourceGovernor {
    private static final String TAG = "ResourceGovernor";
    private static final String PREF_NAME = "substrate_governor";

    private static volatile ResourceGovernor instance;

    public static final class MemoryBudget {
        public long physicalRamMb;
        public long visibleMaxMb;
        public long visibleHighMb;
        public long standaloneGuestCapMb;
        public long expandedGuestCapMb;
        public long notVisCapMb;
        public long criticalMinMb;
        public long appsMaxMb;
        public long perAppMaxMb;
        public long zramMemLimitMb;
        public int mglruMinTtlMs;
        public int vcpuCount;
        public long activeGuestCapMb;
    }

    private final Context appCtx;
    private final SharedPreferences prefs;
    private final ConcurrentHashMap<String, String> apkTiers = new ConcurrentHashMap<>();

    private volatile boolean governorEnabled = true;
    private volatile boolean uid2000Elevated = false;
    private volatile int umlVcpu0Tid = 0;
    private volatile int splashRenderTid = 0;
    private volatile int audioCallbackTid = 0;
    private volatile int activeRefreshHz = 60;
    private volatile long estimatedGuestAnonPlusZramMb = 0L;
    private volatile boolean screenOffDeflated = false;
    private volatile boolean autoOledCurtainEngaged = false;

    private Object adpfSession;
    private Object memoryBudgetManager;

    private ResourceGovernor(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.prefs = SubstrateApp.getDeviceProtectedContext(this.appCtx)
                .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        this.governorEnabled = prefs.getBoolean("governor_enabled", true);
        loadSavedTiers();
        initMemoryBudgetManager();
        registerScreenStateReceiver();
    }

    public static ResourceGovernor getInstance(Context ctx) {
        if (instance == null) {
            synchronized (ResourceGovernor.class) {
                if (instance == null) {
                    instance = new ResourceGovernor(ctx);
                }
            }
        }
        return instance;
    }

    private void loadSavedTiers() {
        Map<String, ?> all = prefs.getAll();
        for (Map.Entry<String, ?> e : all.entrySet()) {
            if (e.getKey().startsWith("tier_") && e.getValue() instanceof String) {
                apkTiers.put(e.getKey().substring(5), (String) e.getValue());
            }
        }
    }

    private void initMemoryBudgetManager() {
        if (Build.VERSION.SDK_INT >= 37) {
            try {
                memoryBudgetManager = appCtx.getSystemService("memory_budget");
            } catch (Throwable ignored) {}
        }
    }

    private void registerScreenStateReceiver() {
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        filter.addAction(Intent.ACTION_SCREEN_ON);
        BroadcastReceiver rx = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (intent == null) return;
                if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                    onScreenOff();
                } else if (Intent.ACTION_SCREEN_ON.equals(intent.getAction())) {
                    onScreenOn();
                }
            }
        };
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                appCtx.registerReceiver(rx, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                appCtx.registerReceiver(rx, filter);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to register screen receiver: " + t.getMessage());
        }
    }

    public MemoryBudget computeMemoryBudget() {
        ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
        ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
        long physMb = 4096L;
        if (am != null) {
            am.getMemoryInfo(mi);
            if (mi.totalMem > 0) {
                physMb = mi.totalMem / (1024L * 1024L);
            }
        }

        MemoryBudget b = new MemoryBudget();
        b.physicalRamMb = physMb;

        // Tier lookup aligned with references/07 matrix (2 GB .. 16+ GB)
        if (physMb <= 2500L) {
            b.visibleMaxMb = 1024L; b.visibleHighMb = 921L;
            b.standaloneGuestCapMb = 768L; b.expandedGuestCapMb = 896L;
            b.notVisCapMb = 434L; b.criticalMinMb = 160L; b.mglruMinTtlMs = 500;
            b.vcpuCount = 2;
        } else if (physMb <= 3500L) {
            b.visibleMaxMb = 1536L; b.visibleHighMb = 1382L;
            b.standaloneGuestCapMb = 1160L; b.expandedGuestCapMb = 1536L;
            b.notVisCapMb = 625L; b.criticalMinMb = 200L; b.mglruMinTtlMs = 500;
            b.vcpuCount = 2;
        } else if (physMb <= 5000L) {
            b.visibleMaxMb = 2048L; b.visibleHighMb = 1843L;
            b.standaloneGuestCapMb = 1555L; b.expandedGuestCapMb = 2304L;
            b.notVisCapMb = 705L; b.criticalMinMb = 256L; b.mglruMinTtlMs = 1000;
            b.vcpuCount = 4;
        } else if (physMb <= 7000L) {
            b.visibleMaxMb = 4096L; b.visibleHighMb = 3686L;
            b.standaloneGuestCapMb = 3199L; b.expandedGuestCapMb = 3840L;
            b.notVisCapMb = 1477L; b.criticalMinMb = 320L; b.mglruMinTtlMs = 1000;
            b.vcpuCount = 4;
        } else if (physMb <= 10000L) {
            b.visibleMaxMb = 5120L; b.visibleHighMb = 4608L;
            b.standaloneGuestCapMb = 4047L; b.expandedGuestCapMb = 5120L;
            b.notVisCapMb = 2288L; b.criticalMinMb = 384L; b.mglruMinTtlMs = 1500;
            b.vcpuCount = 4;
        } else if (physMb <= 14000L) {
            b.visibleMaxMb = 8192L; b.visibleHighMb = 7372L;
            b.standaloneGuestCapMb = 6590L; b.expandedGuestCapMb = 8192L;
            b.notVisCapMb = 3099L; b.criticalMinMb = 384L; b.mglruMinTtlMs = 1500;
            b.vcpuCount = 4;
        } else {
            b.visibleMaxMb = 10240L; b.visibleHighMb = 9216L;
            b.standaloneGuestCapMb = 8286L; b.expandedGuestCapMb = 11264L;
            b.notVisCapMb = 3911L; b.criticalMinMb = 384L; b.mglruMinTtlMs = 1500;
            b.vcpuCount = 4;
        }

        // Override visibleHigh/Max if Android 17 per-UID cgroup or MemoryBudgetManager reports exact limits
        long cgroupHighBytes = readAppCgroupBytes("memory.high");
        long cgroupMaxBytes = readAppCgroupBytes("memory.max");
        long mbmHighBytes = queryMemoryBudgetManagerBytes();
        if (mbmHighBytes > 0L) {
            cgroupHighBytes = mbmHighBytes;
        }
        if (cgroupMaxBytes > 256L * 1024L * 1024L) {
            b.visibleMaxMb = cgroupMaxBytes / (1024L * 1024L);
        }
        if (cgroupHighBytes > 256L * 1024L * 1024L) {
            b.visibleHighMb = cgroupHighBytes / (1024L * 1024L);
            long hostReserveMb = Math.max(80L, (long) (b.visibleHighMb * 0.085));
            long computed = (long) Math.floor(0.92 * b.visibleHighMb) - hostReserveMb;
            if (computed >= 512L) {
                b.standaloneGuestCapMb = computed;
            }
            b.notVisCapMb = Math.max(384L, (b.visibleMaxMb / 2L) - hostReserveMb);
        }

        boolean useExpanded = uid2000Elevated || Build.VERSION.SDK_INT < 37;
        b.activeGuestCapMb = useExpanded ? b.expandedGuestCapMb : b.standaloneGuestCapMb;
        b.appsMaxMb = Math.max(320L, b.activeGuestCapMb - b.criticalMinMb - 80L);
        b.perAppMaxMb = (b.appsMaxMb * 65L) / 100L;
        b.zramMemLimitMb = (b.standaloneGuestCapMb * 30L) / 100L;
        return b;
    }

    private long readAppCgroupBytes(String filename) {
        int uid = Process.myUid();
        File f = new File("/sys/fs/cgroup/apps/uid_" + uid + "/" + filename);
        if (!f.isFile()) {
            return -1L;
        }
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line = br.readLine();
            if (line == null) return -1L;
            line = line.trim();
            if ("max".equals(line) || line.isEmpty()) return -1L;
            return Long.parseLong(line);
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    private long queryMemoryBudgetManagerBytes() {
        if (memoryBudgetManager == null || Build.VERSION.SDK_INT < 37) return -1L;
        try {
            android.app.MemoryBudgetManager mbm = (android.app.MemoryBudgetManager) memoryBudgetManager;
            long pkgBudget = mbm.getPackageBudgetBytes();
            if (pkgBudget != android.app.MemoryBudgetManager.LIMIT_IS_DISABLED && pkgBudget > 0L) {
                return pkgBudget;
            }
            long procBudget = mbm.getProcessBudgetBytes();
            if (procBudget != android.app.MemoryBudgetManager.LIMIT_IS_DISABLED && procBudget > 0L) {
                return procBudget;
            }
        } catch (Throwable ignored) {}
        return -1L;
    }

    public void setUid2000Elevated(boolean elevated) {
        this.uid2000Elevated = elevated;
    }

    public boolean isUid2000Elevated() {
        return uid2000Elevated;
    }

    public void setUmlVcpu0Tid(int tid) {
        this.umlVcpu0Tid = tid;
        rebindAdpfSession();
    }

    public void setSplashRenderTid(int tid) {
        this.splashRenderTid = tid;
        rebindAdpfSession();
    }

    public void setAudioCallbackTid(int tid) {
        this.audioCallbackTid = tid;
        rebindAdpfSession();
    }

    public void setActiveRefreshHz(int refreshHz) {
        if (refreshHz == 60 || refreshHz == 90 || refreshHz == 120) {
            this.activeRefreshHz = refreshHz;
            updateAdpfTargetDuration();
        }
    }

    private long targetDurationNsForHz(int hz) {
        if (hz >= 120) return 8_333_333L;
        if (hz >= 90) return 11_111_111L;
        return 16_666_666L;
    }

    private synchronized void rebindAdpfSession() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return;
        }
        List<Integer> tids = new ArrayList<>(3);
        if (umlVcpu0Tid > 0) tids.add(umlVcpu0Tid);
        if (splashRenderTid > 0) tids.add(splashRenderTid);
        if (audioCallbackTid > 0) tids.add(audioCallbackTid);
        if (tids.isEmpty()) {
            return;
        }

        int[] arr = new int[tids.size()];
        for (int i = 0; i < tids.size(); i++) {
            arr[i] = tids.get(i);
        }

        try {
            PerformanceHintManager phm = appCtx.getSystemService(PerformanceHintManager.class);
            if (phm == null) return;
            long targetNs = targetDurationNsForHz(activeRefreshHz);
            PerformanceHintManager.Session sess = (PerformanceHintManager.Session) adpfSession;
            if (sess != null && Build.VERSION.SDK_INT >= 34) {
                sess.setThreads(arr);
                sess.updateTargetWorkDuration(targetNs);
                return;
            }
            if (sess != null) {
                sess.close();
                adpfSession = null;
            }
            adpfSession = phm.createHintSession(arr, targetNs);
        } catch (Throwable t) {
            Log.d(TAG, "ADPF hint session setup skipped: " + t.getMessage());
        }
    }

    private synchronized void updateAdpfTargetDuration() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && adpfSession != null) {
            try {
                ((PerformanceHintManager.Session) adpfSession)
                        .updateTargetWorkDuration(targetDurationNsForHz(activeRefreshHz));
            } catch (Throwable ignored) {}
        }
    }

    public synchronized void reportWorkDurationNs(long actualNs) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && adpfSession != null && actualNs > 0L) {
            try {
                ((PerformanceHintManager.Session) adpfSession).reportActualWorkDuration(actualNs);
            } catch (Throwable ignored) {}
        }
    }

    public void updateGuestMemoryUsageMb(long anonPlusZramMb) {
        this.estimatedGuestAnonPlusZramMb = anonPlusZramMb;
    }

    /**
     * Screen-Off Deflation & NotVis_Cap OLED Curtain protection (references/07):
     * When UID 2000 is inactive on API 37+, if anon + zram0 exceeds NotVis_Cap (active build),
     * engages OLED Curtain (#000000 blanking while keeping Visible budget); otherwise notifies
     * substrate-initd to deflate (freeze batch.slice, sync, drop_caches=3, balloon_punch_now).
     */
    public void onScreenOff() {
        MemoryBudget budget = computeMemoryBudget();
        long currentAnonZram = estimatedGuestAnonPlusZramMb;
        if (currentAnonZram <= 0L) {
            currentAnonZram = readSelfPssMb();
        }
        if (!uid2000Elevated && Build.VERSION.SDK_INT >= 37 && currentAnonZram > budget.notVisCapMb) {
            autoOledCurtainEngaged = true;
            WorkstationActivity act = WorkstationActivity.getActiveInstance();
            if (act != null) {
                act.setOledCurtain(true);
            }
            ControlBus.emitEvent("system", "OLED_CURTAIN",
                    "{\"engaged\":true,\"reason\":\"notvis_cap\",\"anon_mb\":"
                            + currentAnonZram + ",\"notvis_cap_mb\":" + budget.notVisCapMb + "}");
            return;
        }
        screenOffDeflated = true;
        ControlBus.emitEvent("system", "SCREEN_OFF",
                "{\"deflate\":true,\"notvis_cap_mb\":" + budget.notVisCapMb + "}");
        BootOrchestrator.getInstance(appCtx).sendInitdCommand("SCREEN_OFF");
    }

    public void onScreenOn() {
        if (autoOledCurtainEngaged) {
            autoOledCurtainEngaged = false;
            WorkstationActivity act = WorkstationActivity.getActiveInstance();
            if (act != null) {
                act.setOledCurtain(false);
            }
        }
        if (screenOffDeflated) {
            screenOffDeflated = false;
            BootOrchestrator.getInstance(appCtx).sendInitdCommand("SCREEN_ON");
        }
        ControlBus.emitEvent("system", "SCREEN_ON", "{}");
    }

    private long readSelfPssMb() {
        try {
            ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return 0L;
            Debug.MemoryInfo[] infos = am.getProcessMemoryInfo(new int[]{Process.myPid()});
            if (infos != null && infos.length > 0 && infos[0] != null) {
                return infos[0].getTotalPss() / 1024L;
            }
        } catch (Throwable ignored) {}
        return 0L;
    }

    // --- APK Governor (/android/apk/governor/*) ---

    public boolean isGovernorEnabled() {
        return governorEnabled;
    }

    public void setGovernorEnabled(boolean enabled) {
        this.governorEnabled = enabled;
        prefs.edit().putBoolean("governor_enabled", enabled).apply();
    }

    public String getPackageTier(String pkg) {
        if (pkg == null) return "policed";
        if (appCtx.getPackageName().equals(pkg)) return "immune";
        return apkTiers.getOrDefault(pkg, "policed");
    }

    public boolean setPackageTier(String pkg, String tier) {
        if (!"firstclass".equals(tier) && !"policed".equals(tier) && !"immune".equals(tier)) {
            return false;
        }
        apkTiers.put(pkg, tier);
        prefs.edit().putString("tier_" + pkg, tier).apply();
        return true;
    }

    public String getGovernorProcessesJson() {
        JSONArray arr = new JSONArray();
        ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
            if (procs != null) {
                int[] pids = new int[procs.size()];
                for (int i = 0; i < procs.size(); i++) pids[i] = procs.get(i).pid;
                Debug.MemoryInfo[] mems = null;
                try { mems = am.getProcessMemoryInfo(pids); } catch (Throwable ignored) {}
                for (int i = 0; i < procs.size(); i++) {
                    ActivityManager.RunningAppProcessInfo p = procs.get(i);
                    String pkg = (p.pkgList != null && p.pkgList.length > 0) ? p.pkgList[0] : p.processName;
                    long pssKb = (mems != null && i < mems.length && mems[i] != null)
                            ? mems[i].getTotalPss() : 0L;
                    try {
                        JSONObject o = new JSONObject();
                        o.put("pid", p.pid);
                        o.put("uid", p.uid);
                        o.put("process", p.processName);
                        o.put("pkg", pkg);
                        o.put("tier", getPackageTier(pkg));
                        o.put("pss_bytes", pssKb * 1024L);
                        o.put("importance", p.importance);
                        arr.put(o);
                    } catch (Throwable ignored) {}
                }
            }
        }
        return arr.toString();
    }

    public int trimPolicedAppsNow() {
        if (!governorEnabled) return 0;
        int trimmed = 0;
        ActivityManager am = (ActivityManager) appCtx.getSystemService(Context.ACTIVITY_SERVICE);
        if (am == null) return 0;
        List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
        if (procs == null) return 0;
        for (ActivityManager.RunningAppProcessInfo p : procs) {
            if (p.pkgList == null) continue;
            for (String pkg : p.pkgList) {
                if ("policed".equals(getPackageTier(pkg))
                        && !appCtx.getPackageName().equals(pkg)
                        && p.importance >= ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED) {
                    try {
                        am.killBackgroundProcesses(pkg);
                        trimmed++;
                    } catch (Throwable ignored) {}
                }
            }
        }
        ControlBus.emitEvent("apk", "GOVERNOR_TRIM", "{\"trimmed\":" + trimmed + "}");
        return trimmed;
    }
}
