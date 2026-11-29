package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.location.Location;
import android.util.Base64;

import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.EvidenceDao;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;

/**
 * Seals a freshly captured file: hash → signed manifest → database record → custody log.
 * The original file is never modified after capture and is made read-only.
 */
public final class EvidenceProcessor {
    private EvidenceProcessor() {}

    /** Context snapshot taken at the instant of the shutter press / recording start. */
    public static final class CaptureInfo {
        public long capturedAtUtcMs;
        public long elapsedRealtimeMs;
        public String lens = "back";
        public String flash = "off";
        public String resolution = "";
        public float zoomRatio = 1f;
        public long videoDurationMs;
        public boolean audio;
        public Location location;        // may be null
        public int satsUsed, satsVisible;
        public JSONObject sensors;       // may be null
    }

    public static File vaultDir(Context c) {
        File d = new File(c.getFilesDir(), "vault");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    public static File newFile(Context c, String type) {
        SimpleDateFormat f = new SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        String ext = "VIDEO".equals(type) ? ".mp4" : ".jpg";
        String rnd = UUID.randomUUID().toString().substring(0, 6);
        return new File(vaultDir(c), "FC_" + type + "_" + f.format(new Date()) + "Z_" + rnd + ext);
    }

    public static String isoUtc(long ms) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date(ms));
    }

    public static EvidenceEntity seal(Context ctx, File file, String type, CaptureInfo info) throws Exception {
        String[] h = HashUtil.fileHashes(file);
        Prefs prefs = Prefs.get(ctx);

        EvidenceEntity e = new EvidenceEntity();
        e.uuid = UUID.randomUUID().toString();
        e.type = type;
        e.fileName = file.getName();
        e.filePath = file.getAbsolutePath();
        e.mime = "VIDEO".equals(type) ? "video/mp4" : "image/jpeg";
        e.sizeBytes = file.length();
        e.sha256 = h[0];
        e.sha512 = h[1];
        e.capturedAtUtcMs = info.capturedAtUtcMs;
        e.examiner = prefs.examiner();
        e.caseId = prefs.caseId();

        Location l = info.location;
        if (l != null) {
            e.hasLocation = true;
            e.latitude = l.getLatitude();
            e.longitude = l.getLongitude();
            e.altitude = l.hasAltitude() ? l.getAltitude() : 0.0; // NaN cannot be stored in a NOT NULL column
            e.accuracyM = l.hasAccuracy() ? l.getAccuracy() : -1f;
            e.speedMps = l.hasSpeed() ? l.getSpeed() : -1f;
            e.bearingDeg = l.hasBearing() ? l.getBearing() : -1f;
            e.locationProvider = l.getProvider();
            e.mockSuspected = LocationHelper.isMock(l);
        }

        JSONObject manifest = buildManifest(ctx, e, info);
        String mj = manifest.toString(2);
        byte[] sig = KeystoreManager.sign(mj.getBytes(StandardCharsets.UTF_8));
        e.manifestJson = mj;
        e.signatureB64 = Base64.encodeToString(sig, Base64.NO_WRAP);
        e.certChainPem = KeystoreManager.certChainPem();

        EvidenceDao dao = AppDatabase.get(ctx).dao();
        e.id = dao.insert(e);

        // make the original read-only on the file system as an extra guard
        //noinspection ResultOfMethodCallIgnored
        file.setReadOnly();

        CustodyLog.append(ctx, e.uuid, "CAPTURED",
                type + " captured; SHA-256=" + e.sha256.substring(0, 16) + "…");
        CustodyLog.append(ctx, e.uuid, "SEALED",
                "Manifest signed (ECDSA P-256, key=" + KeystoreManager.securityLevel() + ")");
        return e;
    }

    private static JSONObject buildManifest(Context ctx, EvidenceEntity e, CaptureInfo info) {
        JSONObject m = new JSONObject();
        Js.put(m, "schema", "forensic-capture/1");
        Js.put(m, "app", DeviceInfo.appIdentity(ctx));

        JSONObject ev = new JSONObject();
        Js.put(ev, "uuid", e.uuid);
        Js.put(ev, "type", e.type);
        Js.put(ev, "fileName", e.fileName);
        Js.put(ev, "mime", e.mime);
        Js.put(ev, "sizeBytes", e.sizeBytes);
        Js.put(ev, "sha256", e.sha256);
        Js.put(ev, "sha512", e.sha512);
        Js.put(m, "evidence", ev);

        JSONObject time = new JSONObject();
        Js.put(time, "capturedAtUtc", isoUtc(info.capturedAtUtcMs));
        Js.put(time, "capturedAtEpochMs", info.capturedAtUtcMs);
        Js.put(time, "elapsedRealtimeMs", info.elapsedRealtimeMs);
        Js.put(time, "ntp", NtpClient.toJson());
        Js.put(m, "time", time);

        JSONObject cam = new JSONObject();
        Js.put(cam, "lens", info.lens);
        Js.put(cam, "flash", info.flash);
        Js.put(cam, "resolution", info.resolution);
        Js.put(cam, "zoomRatio", info.zoomRatio);
        if ("VIDEO".equals(e.type)) {
            Js.put(cam, "durationMs", info.videoDurationMs);
            Js.put(cam, "audio", info.audio);
        }
        Js.put(m, "camera", cam);

        JSONObject loc = new JSONObject();
        Js.put(loc, "available", e.hasLocation);
        if (e.hasLocation) {
            Js.put(loc, "latitude", e.latitude);
            Js.put(loc, "longitude", e.longitude);
            if (info.location.hasAltitude()) Js.put(loc, "altitudeM", e.altitude);
            Js.put(loc, "accuracyM", (double) e.accuracyM);
            Js.put(loc, "speedMps", (double) e.speedMps);
            Js.put(loc, "bearingDeg", (double) e.bearingDeg);
            Js.put(loc, "provider", e.locationProvider);
            Js.put(loc, "mockProviderFlag", e.mockSuspected);
            Js.put(loc, "fixTimeUtc", isoUtc(info.location.getTime()));
            Js.put(loc, "fixAgeMsAtCapture", Math.max(0L,
                    info.elapsedRealtimeMs - info.location.getElapsedRealtimeNanos() / 1_000_000L));
            Js.put(loc, "satellitesUsed", info.satsUsed);
            Js.put(loc, "satellitesVisible", info.satsVisible);
        }
        Js.put(m, "location", loc);

        if (info.sensors != null) Js.put(m, "sensors", info.sensors);
        Js.put(m, "device", DeviceInfo.collect(ctx));

        JSONObject who = new JSONObject();
        Js.put(who, "examiner", e.examiner);
        Js.put(who, "caseId", e.caseId);
        Js.put(m, "examiner", who);
        return m;
    }
}
