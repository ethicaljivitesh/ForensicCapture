package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Debug;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Runtime environment trust checks. These are heuristics: a determined attacker can hide root,
 * so the result is recorded inside the signed manifest as an indicator, not as proof.
 */
public final class AppSecurity {
    private AppSecurity() {}

    private static final String[] SU_PATHS = {
            "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/data/local/su", "/su/bin/su", "/system/xbin/daemonsu",
            "/sbin/magisk", "/data/adb/magisk", "/data/adb/ksu"
    };

    public static List<String> rootIndicators() {
        List<String> r = new ArrayList<>();
        for (String p : SU_PATHS) {
            if (new File(p).exists()) r.add("Found " + p);
        }
        String tags = Build.TAGS;
        if (tags != null && tags.contains("test-keys")) r.add("Build signed with test-keys");
        return r;
    }

    public static boolean isEmulator() {
        String fp = String.valueOf(Build.FINGERPRINT).toLowerCase();
        String model = String.valueOf(Build.MODEL);
        String hw = String.valueOf(Build.HARDWARE).toLowerCase();
        String product = String.valueOf(Build.PRODUCT).toLowerCase();
        return fp.startsWith("generic") || fp.contains("emulator") || fp.contains("sdk_gphone")
                || model.contains("Emulator") || model.contains("Android SDK built for")
                || hw.contains("goldfish") || hw.contains("ranchu")
                || product.contains("sdk") || product.contains("emulator");
    }

    public static boolean isDebuggable(Context c) {
        return (c.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    public static boolean debuggerAttached() {
        return Debug.isDebuggerConnected() || Debug.waitingForDebugger();
    }

    /** TRUSTED when no indicator is present, otherwise DEGRADED. */
    public static String trustLevel(Context c) {
        boolean bad = !rootIndicators().isEmpty() || isEmulator() || isDebuggable(c) || debuggerAttached();
        return bad ? "DEGRADED" : "TRUSTED";
    }
}
