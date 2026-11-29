package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.SigningInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.BatteryManager;
import android.os.Build;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/** Collects the capture-environment facts that are sealed into every manifest. */
public final class DeviceInfo {
    private DeviceInfo() {}

    @SuppressWarnings("deprecation")
    public static JSONObject collect(Context ctx) {
        JSONObject o = new JSONObject();
        Js.put(o, "manufacturer", Build.MANUFACTURER);
        Js.put(o, "brand", Build.BRAND);
        Js.put(o, "model", Build.MODEL);
        Js.put(o, "device", Build.DEVICE);
        Js.put(o, "androidRelease", Build.VERSION.RELEASE);
        Js.put(o, "sdkInt", Build.VERSION.SDK_INT);
        Js.put(o, "securityPatch", Build.VERSION.SECURITY_PATCH);
        Js.put(o, "buildFingerprint", Build.FINGERPRINT);
        Js.put(o, "buildTags", Build.TAGS);
        try {
            String aid = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            Js.put(o, "deviceIdHash", HashUtil.sha256Hex(aid == null ? "" : aid).substring(0, 20));
        } catch (Exception ignored) {
        }
        Js.put(o, "keyProtection", KeystoreManager.securityLevel());

        // time / zone configuration
        try {
            android.content.ContentResolver cr = ctx.getContentResolver();
            Js.put(o, "autoTimeEnabled", Settings.Global.getInt(cr, Settings.Global.AUTO_TIME, 0) == 1);
            Js.put(o, "autoTimeZoneEnabled", Settings.Global.getInt(cr, Settings.Global.AUTO_TIME_ZONE, 0) == 1);
            Js.put(o, "adbEnabled", Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1);
            Js.put(o, "developerOptions", Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1);
        } catch (Exception ignored) {
        }
        Js.put(o, "timeZone", TimeZone.getDefault().getID());
        Js.put(o, "locale", Locale.getDefault().toLanguageTag());

        // integrity indicators
        List<String> root = AppSecurity.rootIndicators();
        JSONArray ra = new JSONArray();
        for (String s : root) ra.put(s);
        Js.put(o, "rootIndicators", ra);
        Js.put(o, "emulator", AppSecurity.isEmulator());
        Js.put(o, "appDebuggable", AppSecurity.isDebuggable(ctx));
        Js.put(o, "debuggerAttached", AppSecurity.debuggerAttached());
        Js.put(o, "trustLevel", AppSecurity.trustLevel(ctx));

        // battery
        try {
            Intent b = ctx.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (b != null) {
                int lvl = b.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = b.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
                if (lvl >= 0) Js.put(o, "batteryPercent", Math.round(lvl * 100f / scale));
            }
        } catch (Exception ignored) {
        }

        // network type
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            Network n = cm.getActiveNetwork();
            NetworkCapabilities nc = n == null ? null : cm.getNetworkCapabilities(n);
            String t = "none";
            if (nc != null) {
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) t = "wifi";
                else if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) t = "cellular";
                else if (nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) t = "ethernet";
                else t = "other";
            }
            Js.put(o, "network", t);
        } catch (Exception ignored) {
        }
        return o;
    }

    /** App identity: version + SHA-256 of the APK signing certificate. */
    @SuppressWarnings("deprecation")
    public static JSONObject appIdentity(Context ctx) {
        JSONObject o = new JSONObject();
        Js.put(o, "name", "Forensic Capture");
        Js.put(o, "developer", "Team FORENSIC ACADEMY");
        Js.put(o, "package", ctx.getPackageName());
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
            Js.put(o, "version", pi.versionName);
            SigningInfo si = pi.signingInfo;
            if (si != null) {
                android.content.pm.Signature[] sigs = si.hasMultipleSigners()
                        ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
                if (sigs != null && sigs.length > 0) {
                    Js.put(o, "signingCertSha256", HashUtil.sha256Hex(sigs[0].toByteArray()));
                }
            }
        } catch (Exception ignored) {
        }
        return o;
    }

    /** Warnings shown on the dashboard. Empty list = environment looks healthy. */
    public static List<String> warnings(Context ctx) {
        List<String> w = new ArrayList<>();
        if (!AppSecurity.rootIndicators().isEmpty()) w.add("Root / test-keys indicators detected");
        if (AppSecurity.isEmulator()) w.add("Running on an emulator");
        if (AppSecurity.isDebuggable(ctx)) w.add("Debug build – not suitable for evidence");
        try {
            android.content.ContentResolver cr = ctx.getContentResolver();
            if (Settings.Global.getInt(cr, Settings.Global.AUTO_TIME, 0) != 1)
                w.add("Automatic date & time is OFF (timestamps are less trustworthy)");
            if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
                w.add("Developer options enabled (mock locations possible)");
        } catch (Exception ignored) {
        }
        return w;
    }
}
