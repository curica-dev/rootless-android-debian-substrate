#!/usr/bin/env python3
"""Build .toolchain/jars/android-37-hidden.jar by merging platform-37.2_r02 android.jar
with compiled @hide / API 37 platform stubs and ClassFile-augmented hidden helpers.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

PLATFORM_URL = "https://dl.google.com/android/repository/platform-37.2_r02.zip"


def find_jdk24_plus(explicit_home: str | None = None) -> str:
    candidates = []
    if explicit_home:
        candidates.append(explicit_home)
    env_home = os.environ.get("JAVA_HOME")
    if env_home:
        candidates.append(env_home)
    for d in (
        "/usr/lib/jvm/java-25-openjdk-amd64",
        "/usr/lib/jvm/java-24-openjdk-amd64",
        "/usr/lib/jvm/default-java",
    ):
        candidates.append(d)
    if os.path.isdir("/usr/lib/jvm"):
        for entry in sorted(os.listdir("/usr/lib/jvm"), reverse=True):
            candidates.append(os.path.join("/usr/lib/jvm", entry))
    java_on_path = shutil.which("java")
    if java_on_path:
        candidates.append(os.path.dirname(os.path.dirname(os.path.realpath(java_on_path))))

    seen = set()
    for home in candidates:
        if not home or home in seen:
            continue
        seen.add(home)
        javac = os.path.join(home, "bin", "javac")
        java_bin = os.path.join(home, "bin", "java")
        if not (os.access(javac, os.X_OK) and os.access(java_bin, os.X_OK)):
            continue
        out = subprocess.check_output([java_bin, "-version"], stderr=subprocess.STDOUT, text=True)
        m = re.search(r'version "(\d+)(?:\.(\d+))?', out)
        if not m:
            continue
        major = int(m.group(2)) if m.group(1) == "1" and m.group(2) else int(m.group(1))
        if major >= 24:
            return home
    raise RuntimeError("JDK 24+ is required to build android-37-hidden.jar")


STUB_SOURCES: dict[str, str] = {
    "android/os/ServiceManager.java": """package android.os;

public final class ServiceManager {
    private ServiceManager() {}
    public static IBinder getService(String name) { return null; }
    public static IBinder getServiceOrThrow(String name) throws ServiceNotFoundException { return null; }
    public static IBinder checkService(String name) { return null; }
    public static IBinder waitForService(String name) { return null; }
    public static void addService(String name, IBinder service) {}
    public static void addService(String name, IBinder service, boolean allowIsolated) {}
    public static void addService(String name, IBinder service, boolean allowIsolated, int dumpPriority) {}
    public static String[] listServices() { return new String[0]; }

    public static class ServiceNotFoundException extends Exception {
        public ServiceNotFoundException(String name) { super(name); }
    }
}
""",
    "android/os/SystemProperties.java": """package android.os;

public class SystemProperties {
    private SystemProperties() {}
    public static String get(String key) { return ""; }
    public static String get(String key, String def) { return def; }
    public static int getInt(String key, int def) { return def; }
    public static long getLong(String key, long def) { return def; }
    public static boolean getBoolean(String key, boolean def) { return def; }
    public static void set(String key, String val) {}
    public static void addChangeCallback(Runnable callback) {}
}
""",
    "android/os/ICancellationSignal.java": """package android.os;

public interface ICancellationSignal extends IInterface {
    void cancel() throws RemoteException;
    abstract class Stub extends Binder implements ICancellationSignal {
        public static ICancellationSignal asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/content/IContentProvider.java": """package android.content;

import android.content.res.AssetFileDescriptor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ICancellationSignal;
import android.os.IInterface;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;

public interface IContentProvider extends IInterface {
    Bundle call(AttributionSource attributionSource, String authority, String method, String arg, Bundle extras) throws RemoteException;
    Bundle call(String callingPkg, String authority, String method, String arg, Bundle extras) throws RemoteException;
    Bundle call(String callingPkg, String featureId, String authority, String method, String arg, Bundle extras) throws RemoteException;
    ParcelFileDescriptor openFile(AttributionSource attributionSource, Uri url, String mode, ICancellationSignal signal) throws RemoteException;
    AssetFileDescriptor openAssetFile(AttributionSource attributionSource, Uri url, String mode, ICancellationSignal signal) throws RemoteException;
    String getType(Uri url) throws RemoteException;
}
""",
    "android/app/ContentProviderHolder.java": """package android.app;

import android.content.IContentProvider;
import android.content.pm.ProviderInfo;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Parcelable;

public class ContentProviderHolder implements Parcelable {
    public final ProviderInfo info;
    public IContentProvider provider;
    public IBinder connection;
    public boolean noReleaseNeeded;
    public boolean mLocal;

    public ContentProviderHolder(ProviderInfo info) {
        this.info = info;
    }

    @Override
    public int describeContents() { return 0; }

    @Override
    public void writeToParcel(Parcel dest, int flags) {}

    public static final Creator<ContentProviderHolder> CREATOR = new Creator<ContentProviderHolder>() {
        @Override
        public ContentProviderHolder createFromParcel(Parcel source) { return null; }
        @Override
        public ContentProviderHolder[] newArray(int size) { return new ContentProviderHolder[size]; }
    };
}
""",
    "android/app/IApplicationThread.java": """package android.app;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;

public interface IApplicationThread extends IInterface {
    abstract class Stub extends Binder implements IApplicationThread {
        public static IApplicationThread asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/app/ProfilerInfo.java": """package android.app;

import android.os.Parcel;
import android.os.Parcelable;

public class ProfilerInfo implements Parcelable {
    public ProfilerInfo() {}
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
    public static final Creator<ProfilerInfo> CREATOR = new Creator<ProfilerInfo>() {
        @Override public ProfilerInfo createFromParcel(Parcel source) { return null; }
        @Override public ProfilerInfo[] newArray(int size) { return new ProfilerInfo[size]; }
    };
}
""",
    "android/app/IActivityManager.java": """package android.app;

import android.content.Intent;
import android.content.res.Configuration;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IActivityManager extends IInterface {
    ContentProviderHolder getContentProviderExternal(String name, int userId, IBinder token, String tag) throws RemoteException;
    void removeContentProviderExternal(String name, IBinder token) throws RemoteException;
    void removeContentProviderExternalAsUser(String name, IBinder token, int userId) throws RemoteException;
    void updatePersistentConfiguration(Configuration values) throws RemoteException;
    void updatePersistentConfigurationWithAttribution(Configuration values, String callingPackageName, String callingAttributionTag) throws RemoteException;
    Configuration getConfiguration() throws RemoteException;
    void forceStopPackage(String packageName, int userId) throws RemoteException;
    void killBackgroundProcesses(String packageName, int userId) throws RemoteException;
    int checkPermission(String permission, int pid, int uid) throws RemoteException;
    int startActivity(IApplicationThread caller, String callingPackage, Intent intent, String resolvedType,
                      IBinder resultTo, String resultWho, int requestCode, int flags,
                      ProfilerInfo profilerInfo, Bundle options) throws RemoteException;

    abstract class Stub extends Binder implements IActivityManager {
        public static IActivityManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/app/ActivityManagerNative.java": """package android.app;

import android.content.Intent;
import android.content.res.Configuration;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.RemoteException;

public abstract class ActivityManagerNative extends Binder implements IActivityManager {
    public static IActivityManager getDefault() { return null; }
    public static IActivityManager asInterface(IBinder obj) { return null; }
    @Override public IBinder asBinder() { return this; }
    @Override public ContentProviderHolder getContentProviderExternal(String name, int userId, IBinder token, String tag) throws RemoteException { return null; }
    @Override public void removeContentProviderExternal(String name, IBinder token) throws RemoteException {}
    @Override public void removeContentProviderExternalAsUser(String name, IBinder token, int userId) throws RemoteException {}
    @Override public void updatePersistentConfiguration(Configuration values) throws RemoteException {}
    @Override public void updatePersistentConfigurationWithAttribution(Configuration values, String callingPackageName, String callingAttributionTag) throws RemoteException {}
    @Override public Configuration getConfiguration() throws RemoteException { return null; }
    @Override public void forceStopPackage(String packageName, int userId) throws RemoteException {}
    @Override public void killBackgroundProcesses(String packageName, int userId) throws RemoteException {}
    @Override public int checkPermission(String permission, int pid, int uid) throws RemoteException { return 0; }
    @Override public int startActivity(IApplicationThread caller, String callingPackage, Intent intent, String resolvedType, IBinder resultTo, String resultWho, int requestCode, int flags, ProfilerInfo profilerInfo, Bundle options) throws RemoteException { return 0; }
}
""",
    "android/content/pm/IPackageManager.java": """package android.content.pm;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IPackageManager extends IInterface {
    void grantRuntimePermission(String packageName, String permissionName, int userId) throws RemoteException;
    int checkPermission(String permName, String pkgName, int userId) throws RemoteException;
    PackageInfo getPackageInfo(String packageName, long flags, int userId) throws RemoteException;
    ApplicationInfo getApplicationInfo(String packageName, long flags, int userId) throws RemoteException;
    boolean isPackageAvailable(String packageName, int userId) throws RemoteException;

    abstract class Stub extends Binder implements IPackageManager {
        public static IPackageManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/app/ActivityThread.java": """package android.app;

import android.content.Context;
import android.content.pm.IPackageManager;

public final class ActivityThread {
    private ActivityThread() {}
    public static ActivityThread currentActivityThread() { return null; }
    public static Application currentApplication() { return null; }
    public static String currentPackageName() { return null; }
    public static IPackageManager getPackageManager() { return null; }
    public Application getApplication() { return null; }
    public Context getSystemContext() { return null; }
}
""",
    "android/view/IWindowManager.java": """package android.view;

import android.graphics.Point;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IWindowManager extends IInterface {
    void setForcedDisplaySize(int displayId, int width, int height) throws RemoteException;
    void clearForcedDisplaySize(int displayId) throws RemoteException;
    void setForcedDisplayDensityForUser(int displayId, int density, int userId) throws RemoteException;
    void clearForcedDisplayDensityForUser(int displayId, int userId) throws RemoteException;
    void getInitialDisplaySize(int displayId, Point size) throws RemoteException;
    int getBaseDisplayDensity(int displayId) throws RemoteException;
    void freezeRotation(int rotation) throws RemoteException;
    void thawRotation() throws RemoteException;
    boolean isKeyguardLocked() throws RemoteException;
    boolean hasNavigationBar(int displayId) throws RemoteException;
    void lockNow(Bundle options) throws RemoteException;

    abstract class Stub extends Binder implements IWindowManager {
        public static IWindowManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/net/wifi/IWifiManager.java": """package android.net.wifi;

import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;
import java.util.List;

public interface IWifiManager extends IInterface {
    boolean setWifiEnabled(String packageName, boolean enable) throws RemoteException;
    int getWifiEnabledState() throws RemoteException;
    boolean startScan(String packageName, String featureId) throws RemoteException;
    int save(WifiConfiguration config, String packageName) throws RemoteException;
    void connect(WifiConfiguration config, int netId, IBinder callback, String packageName) throws RemoteException;
    void connect(WifiConfiguration config, int netId, IBinder callback) throws RemoteException;
    boolean disconnect(String packageName) throws RemoteException;
    boolean startSoftAp(SoftApConfiguration wifiConfig, String packageName) throws RemoteException;
    boolean stopSoftAp() throws RemoteException;
    boolean startTetheredHotspot(SoftApConfiguration softApConfig, String packageName) throws RemoteException;
    List<WifiConfiguration> getPrivilegedConfiguredNetworks(String packageName, String featureId, Bundle extras) throws RemoteException;
    WifiInfo getConnectionInfo(String callingPackage, String callingFeatureId) throws RemoteException;

    abstract class Stub extends Binder implements IWifiManager {
        public static IWifiManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/net/IEthernetManager.java": """package android.net;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IEthernetManager extends IInterface {
    String[] getAvailableInterfaces() throws RemoteException;
    IpConfiguration getConfiguration(String iface) throws RemoteException;
    void setConfiguration(String iface, IpConfiguration config) throws RemoteException;
    boolean isAvailable(String iface) throws RemoteException;
    void setEthernetEnabled(boolean enabled) throws RemoteException;

    abstract class Stub extends Binder implements IEthernetManager {
        public static IEthernetManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "android/net/EthernetManager.java": """package android.net;

public class EthernetManager {
    public String[] getAvailableInterfaces() { return new String[0]; }
    public IpConfiguration getConfiguration(String iface) { return null; }
    public void setConfiguration(String iface, IpConfiguration config) {}
    public boolean isAvailable(String iface) { return false; }
    public void setEthernetEnabled(boolean enabled) {}
}
""",
    "android/app/admin/IDevicePolicyManager.java": """package android.app.admin;

import android.content.ComponentName;
import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IDevicePolicyManager extends IInterface {
    void setActiveAdmin(ComponentName policyReceiver, boolean refreshing, int userHandle) throws RemoteException;
    boolean setDeviceOwner(ComponentName who, int userId, boolean setProfileOwnerOnCurrentUserIfNecessary) throws RemoteException;
    void clearDeviceOwner(String packageName, int userId) throws RemoteException;
    ComponentName getDeviceOwnerComponent(boolean callingUserOnly) throws RemoteException;
    boolean setApplicationHidden(ComponentName who, String callerPackage, String packageName, boolean hidden) throws RemoteException;
    boolean isApplicationHidden(ComponentName who, String callerPackage, String packageName) throws RemoteException;
    int setGlobalPrivateDns(ComponentName who, int mode, String privateDnsHost) throws RemoteException;
    void setUsbDataSignalingEnabledForUser(boolean enabled, int userId) throws RemoteException;

    abstract class Stub extends Binder implements IDevicePolicyManager {
        public static IDevicePolicyManager asInterface(IBinder obj) { return null; }
        @Override public IBinder asBinder() { return this; }
    }
}
""",
    "dalvik/system/VMRuntime.java": """package dalvik.system;

public final class VMRuntime {
    private VMRuntime() {}
    public static VMRuntime getRuntime() { return null; }
    public void setHiddenApiExemptions(String[] signaturePrefixes) {}
    public String vmInstructionSet() { return "arm64"; }
    public boolean is64Bit() { return true; }
}
""",
    "android/app/MemoryBudgetManager.java": """package android.app;

import android.os.Looper;

public final class MemoryBudgetManager {
    public static final long LIMIT_IS_DISABLED = -1L;
    public interface OnOverBudgetListener {
        void onOverBudget(long currentUsageBytes);
    }
    public long getPackageBudgetBytes() { return LIMIT_IS_DISABLED; }
    public long getPackageCurrentUsageBytes() { return 0L; }
    public long getProcessBudgetBytes() { return LIMIT_IS_DISABLED; }
    public long getProcessCurrentUsageBytes() { return 0L; }
    public void setPackageBudgetBytes(long budgetBytes) {}
    public void setProcessBudgetBytes(long budgetBytes) {}
    public void clearPackageBudget() {}
    public void clearProcessBudget() {}
    public void registerPackageOverBudgetListener(Looper looper, OnOverBudgetListener listener) {}
    public void registerProcessOverBudgetListener(Looper looper, OnOverBudgetListener listener) {}
    public void unregisterPackageOverBudgetListener(OnOverBudgetListener listener) {}
    public void unregisterProcessOverBudgetListener(OnOverBudgetListener listener) {}
}
""",
}


CLASSFILE_AUGMENTER_JAVA = r"""
import java.lang.classfile.*;
import java.lang.constant.*;
import java.nio.file.*;
import java.util.*;

public final class ClassAugmenter {
    public static void main(String[] args) throws Exception {
        Path classesRoot = Path.of(args[0]);
        augmentDpm(classesRoot.resolve("android/app/admin/DevicePolicyManager.class"));
        augmentDisplayManager(classesRoot.resolve("android/hardware/display/DisplayManager.class"));
        augmentUserHandle(classesRoot.resolve("android/os/UserHandle.class"));
        augmentSettingsGlobal(classesRoot.resolve("android/provider/Settings$Global.class"));
        augmentManifestPerm(classesRoot.resolve("android/Manifest$permission.class"));
    }

    private static void augmentClass(Path p, Set<String> existingMethods, Set<String> existingFields,
                                     List<java.util.function.Consumer<ClassBuilder>> additions) throws Exception {
        if (!Files.exists(p)) return;
        byte[] raw = Files.readAllBytes(p);
        ClassFile cf = ClassFile.of();
        ClassModel cm = cf.parse(raw);
        for (MethodModel mm : cm.methods()) {
            existingMethods.add(mm.methodName().stringValue() + mm.methodType().stringValue());
        }
        for (FieldModel fm : cm.fields()) {
            existingFields.add(fm.fieldName().stringValue());
        }
        byte[] out = cf.transformClass(cm, ClassTransform.endHandler(cb -> {
            for (var fn : additions) {
                fn.accept(cb);
            }
        }));
        Files.write(p, out);
    }

    private static void augmentDpm(Path p) throws Exception {
        Set<String> methods = new HashSet<>();
        Set<String> fields = new HashSet<>();
        ClassDesc compName = ClassDesc.of("android.content.ComponentName");
        augmentClass(p, methods, fields, List.of(cb -> {
            if (!methods.contains("setGlobalPrivateDnsModeOff(Landroid/content/ComponentName;)I")) {
                cb.withMethod("setGlobalPrivateDnsModeOff",
                    MethodTypeDesc.of(ConstantDescs.CD_int, compName),
                    ClassFile.ACC_PUBLIC,
                    mb -> mb.withCode(cob -> cob.iconst_0().ireturn()));
            }
            if (!methods.contains("setActiveAdmin(Landroid/content/ComponentName;Z)V")) {
                cb.withMethod("setActiveAdmin",
                    MethodTypeDesc.of(ConstantDescs.CD_void, compName, ConstantDescs.CD_boolean),
                    ClassFile.ACC_PUBLIC,
                    mb -> mb.withCode(cob -> cob.return_()));
            }
            if (!methods.contains("setDeviceOwner(Landroid/content/ComponentName;)Z")) {
                cb.withMethod("setDeviceOwner",
                    MethodTypeDesc.of(ConstantDescs.CD_boolean, compName),
                    ClassFile.ACC_PUBLIC,
                    mb -> mb.withCode(cob -> cob.iconst_0().ireturn()));
            }
            if (!methods.contains("getDeviceOwnerComponentOnAnyUser()Landroid/content/ComponentName;")) {
                cb.withMethod("getDeviceOwnerComponentOnAnyUser",
                    MethodTypeDesc.of(compName),
                    ClassFile.ACC_PUBLIC,
                    mb -> mb.withCode(cob -> cob.aconst_null().areturn()));
            }
        }));
    }

    private static void augmentDisplayManager(Path p) throws Exception {
        Set<String> methods = new HashSet<>();
        Set<String> fields = new HashSet<>();
        augmentClass(p, methods, fields, List.of(cb -> {
            if (!fields.contains("VIRTUAL_DISPLAY_FLAG_TRUSTED")) {
                cb.withField("VIRTUAL_DISPLAY_FLAG_TRUSTED", ConstantDescs.CD_int, fb -> fb
                    .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC | ClassFile.ACC_FINAL)
                    .with(java.lang.classfile.attribute.ConstantValueAttribute.of(1024)));
            }
        }));
    }

    private static void augmentUserHandle(Path p) throws Exception {
        Set<String> methods = new HashSet<>();
        Set<String> fields = new HashSet<>();
        augmentClass(p, methods, fields, List.of(cb -> {
            if (!fields.contains("USER_SYSTEM")) {
                cb.withField("USER_SYSTEM", ConstantDescs.CD_int, fb -> fb
                    .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC | ClassFile.ACC_FINAL)
                    .with(java.lang.classfile.attribute.ConstantValueAttribute.of(0)));
            }
            if (!methods.contains("myUserId()I")) {
                cb.withMethod("myUserId",
                    MethodTypeDesc.of(ConstantDescs.CD_int),
                    ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC,
                    mb -> mb.withCode(cob -> cob.iconst_0().ireturn()));
            }
            if (!methods.contains("getUserId(I)I")) {
                cb.withMethod("getUserId",
                    MethodTypeDesc.of(ConstantDescs.CD_int, ConstantDescs.CD_int),
                    ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC,
                    mb -> mb.withCode(cob -> cob.iconst_0().ireturn()));
            }
        }));
    }

    private static void augmentSettingsGlobal(Path p) throws Exception {
        Set<String> methods = new HashSet<>();
        Set<String> fields = new HashSet<>();
        augmentClass(p, methods, fields, List.of(cb -> {
            if (!fields.contains("ADB_WIFI_ENABLED")) {
                cb.withField("ADB_WIFI_ENABLED", ConstantDescs.CD_String, fb -> fb
                    .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC | ClassFile.ACC_FINAL)
                    .with(java.lang.classfile.attribute.ConstantValueAttribute.of("adb_wifi_enabled")));
            }
        }));
    }

    private static void augmentManifestPerm(Path p) throws Exception {
        Set<String> methods = new HashSet<>();
        Set<String> fields = new HashSet<>();
        augmentClass(p, methods, fields, List.of(cb -> {
            if (!fields.contains("ADD_TRUSTED_DISPLAY")) {
                cb.withField("ADD_TRUSTED_DISPLAY", ConstantDescs.CD_String, fb -> fb
                    .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC | ClassFile.ACC_FINAL)
                    .with(java.lang.classfile.attribute.ConstantValueAttribute.of("android.permission.ADD_TRUSTED_DISPLAY")));
            }
        }));
    }
}
"""


def download_file(url: str, dest: str) -> None:
    part = dest + ".part"
    print(f"[build_hidden_stubs] Downloading {url} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "substrate-bootstrap/1.0"})
    with urllib.request.urlopen(req) as resp, open(part, "wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)
    os.replace(part, dest)


def build_hidden_jar(out_jar: str, platform_url: str, java_home: str | None) -> None:
    jdk_home = find_jdk24_plus(java_home)
    javac = os.path.join(jdk_home, "bin", "javac")
    java_bin = os.path.join(jdk_home, "bin", "java")

    os.makedirs(os.path.dirname(os.path.abspath(out_jar)), exist_ok=True)
    tmp_zip = "/tmp/substrate-platform-37.2_r02.zip"
    tmp_dir = tempfile.mkdtemp(prefix="substrate-stubs-", dir="/tmp")

    try:
        download_file(platform_url, tmp_zip)
        base_jar = os.path.join(tmp_dir, "android-base.jar")
        with zipfile.ZipFile(tmp_zip, "r") as zf:
            jar_entry = next(
                (n for n in zf.namelist() if n.endswith("/android.jar") or n == "android.jar"),
                None,
            )
            if not jar_entry:
                raise RuntimeError("android.jar not found inside platform zip")
            with zf.open(jar_entry) as src, open(base_jar, "wb") as dst:
                shutil.copyfileobj(src, dst)
        # Immediately remove downloaded platform archive in /tmp to minimize disk footprint
        if os.path.exists(tmp_zip):
            os.remove(tmp_zip)

        with zipfile.ZipFile(base_jar, "r") as zf:
            existing_entries = set(zf.namelist())

        src_dir = os.path.join(tmp_dir, "src")
        cls_dir = os.path.join(tmp_dir, "classes")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(cls_dir, exist_ok=True)

        java_files = []
        for rel_path, content in STUB_SOURCES.items():
            class_entry = rel_path[:-5] + ".class"
            # Preserve full platform classes (e.g., MemoryBudgetManager) when present in android.jar
            if class_entry in existing_entries:
                continue
            full_src = os.path.join(src_dir, rel_path)
            os.makedirs(os.path.dirname(full_src), exist_ok=True)
            with open(full_src, "w", encoding="utf-8") as f:
                f.write(content)
            java_files.append(full_src)

        if java_files:
            subprocess.run(
                [javac, "--release", "17", "-cp", base_jar, "-d", cls_dir, *java_files],
                check=True,
            )

        # Unpack only the target classes we want to augment with @hide fields/methods, transform via JDK ClassFile API
        aug_dir = os.path.join(tmp_dir, "aug")
        aug_tool_dir = os.path.join(tmp_dir, "aug-tool")
        os.makedirs(aug_dir, exist_ok=True)
        os.makedirs(aug_tool_dir, exist_ok=True)
        targets = [
            "android/app/admin/DevicePolicyManager.class",
            "android/hardware/display/DisplayManager.class",
            "android/os/UserHandle.class",
            "android/provider/Settings$Global.class",
            "android/Manifest$permission.class",
        ]
        with zipfile.ZipFile(base_jar, "r") as zf:
            for t in targets:
                if t in existing_entries:
                    dest_p = os.path.join(aug_dir, t)
                    os.makedirs(os.path.dirname(dest_p), exist_ok=True)
                    with zf.open(t) as src, open(dest_p, "wb") as dst:
                        shutil.copyfileobj(src, dst)

        aug_src = os.path.join(aug_tool_dir, "ClassAugmenter.java")
        with open(aug_src, "w", encoding="utf-8") as f:
            f.write(CLASSFILE_AUGMENTER_JAVA)
        subprocess.run([javac, "-d", aug_tool_dir, aug_src], check=True)
        subprocess.run([java_bin, "-cp", aug_tool_dir, "ClassAugmenter", aug_dir], check=True)

        overrides: dict[str, bytes] = {}
        for root, _, files in os.walk(cls_dir):
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, cls_dir).replace("\\", "/")
                with open(full, "rb") as f:
                    overrides[rel] = f.read()
        for root, _, files in os.walk(aug_dir):
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, aug_dir).replace("\\", "/")
                with open(full, "rb") as f:
                    overrides[rel] = f.read()

        tmp_out = out_jar + ".tmp"
        with zipfile.ZipFile(base_jar, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
            for info in zin.infolist():
                if info.filename in overrides:
                    continue
                data = zin.read(info.filename)
                # Keep resources.arsc STORED for aapt2 compatibility; compress class/xml entries
                ctype = zipfile.ZIP_STORED if info.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = ctype
                zout.writestr(zi, data, compress_type=ctype, compresslevel=6 if ctype == zipfile.ZIP_DEFLATED else None)
            for rel, data in sorted(overrides.items()):
                zout.writestr(rel, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
        os.replace(tmp_out, out_jar)
        print(f"[build_hidden_stubs] Built {out_jar} ({os.path.getsize(out_jar) / (1024*1024):.1f} MiB, {len(overrides)} stub/augmented classes)")
    finally:
        if os.path.exists(tmp_zip):
            os.remove(tmp_zip)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=".toolchain/jars/android-37-hidden.jar")
    ap.add_argument("--platform-url", default=PLATFORM_URL)
    ap.add_argument("--java-home", default=None)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if os.path.isfile(args.out) and not args.force:
        print(f"[build_hidden_stubs] {args.out} already exists; skipping (use --force to rebuild)")
        return 0
    build_hidden_jar(args.out, args.platform_url, args.java_home)
    return 0


if __name__ == "__main__":
    sys.exit(main())
