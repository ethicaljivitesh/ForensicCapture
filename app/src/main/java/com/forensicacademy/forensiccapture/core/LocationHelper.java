package com.forensicacademy.forensiccapture.core;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.GnssStatus;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;

/**
 * Collects the freshest, most accurate GPS/network fix and satellite counts without requiring
 * Google Play Services. Also flags mock (spoofed) locations.
 */
public final class LocationHelper {

    private final Context ctx;
    private final LocationManager lm;
    private volatile Location best;
    private volatile int satsUsed;
    private volatile int satsVisible;
    private boolean running;

    private final LocationListener listener = new LocationListener() {
        @Override public void onLocationChanged(@NonNull Location l) { consider(l); }
        @Override public void onStatusChanged(String provider, int status, Bundle extras) { }
        @Override public void onProviderEnabled(@NonNull String provider) { }
        @Override public void onProviderDisabled(@NonNull String provider) { }
    };

    private final GnssStatus.Callback gnss = new GnssStatus.Callback() {
        @Override public void onSatelliteStatusChanged(@NonNull GnssStatus s) {
            int used = 0;
            for (int i = 0; i < s.getSatelliteCount(); i++) if (s.usedInFix(i)) used++;
            satsUsed = used;
            satsVisible = s.getSatelliteCount();
        }
    };

    public LocationHelper(Context c) {
        ctx = c.getApplicationContext();
        lm = (LocationManager) ctx.getSystemService(Context.LOCATION_SERVICE);
    }

    public static boolean hasPermission(Context c) {
        return ContextCompat.checkSelfPermission(c, Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    @SuppressLint("MissingPermission")
    public void start() {
        if (running || !hasPermission(ctx) || lm == null) return;
        running = true;
        for (String p : new String[]{LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER}) {
            try {
                if (lm.getAllProviders().contains(p)) {
                    lm.requestLocationUpdates(p, 1000L, 0f, listener, Looper.getMainLooper());
                    Location last = lm.getLastKnownLocation(p);
                    if (last != null) consider(last);
                }
            } catch (Exception ignored) {
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                lm.registerGnssStatusCallback(ContextCompat.getMainExecutor(ctx), gnss);
            } else {
                lm.registerGnssStatusCallback(gnss, new Handler(Looper.getMainLooper()));
            }
        } catch (Exception ignored) {
        }
    }

    public void stop() {
        if (!running) return;
        running = false;
        try { lm.removeUpdates(listener); } catch (Exception ignored) { }
        try { lm.unregisterGnssStatusCallback(gnss); } catch (Exception ignored) { }
    }

    private synchronized void consider(Location n) {
        Location o = best;
        if (o == null) { best = n; return; }
        long dt = n.getElapsedRealtimeNanos() - o.getElapsedRealtimeNanos();
        boolean newer = dt > 0;
        boolean gpsN = LocationManager.GPS_PROVIDER.equals(n.getProvider());
        boolean gpsO = LocationManager.GPS_PROVIDER.equals(o.getProvider());
        if (dt > 120_000_000_000L) { best = n; return; }       // old fix is stale (>2 min)
        if (dt < -120_000_000_000L) return;
        if (n.getAccuracy() < o.getAccuracy()) best = n;
        else if (newer && gpsN && !gpsO) best = n;
        else if (newer && n.getAccuracy() <= o.getAccuracy() * 1.5f) best = n;
    }

    /** Latest fix or null. */
    public Location best() { return best; }
    public int satsUsed() { return satsUsed; }
    public int satsVisible() { return satsVisible; }

    public static long ageMs(Location l) {
        return (SystemClock.elapsedRealtimeNanos() - l.getElapsedRealtimeNanos()) / 1_000_000L;
    }

    public static boolean isMock(Location l) {
        return Build.VERSION.SDK_INT >= 31 ? l.isMock() : l.isFromMockProvider();
    }

    /** True when a fix exists and is not older than 60 seconds. */
    public boolean hasFreshFix() {
        Location l = best;
        return l != null && ageMs(l) < 60_000;
    }
}
