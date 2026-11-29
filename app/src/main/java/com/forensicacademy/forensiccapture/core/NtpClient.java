package com.forensicacademy.forensiccapture.core;

import android.os.SystemClock;

import com.forensicacademy.forensiccapture.App;

import org.json.JSONObject;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;

/**
 * Minimal SNTP client (UDP/123). Measures the offset between the device clock and a public NTP
 * server so the sealed manifest can state whether the device clock was accurate at capture time.
 * Entirely optional – evidence is still sealed when the device is offline.
 */
public final class NtpClient {
    private NtpClient() {}

    private static volatile boolean synced = false;
    private static volatile long offsetMs;
    private static volatile long syncedAtElapsed;
    private static volatile String server;

    private static final String[] HOSTS = {"time.google.com", "pool.ntp.org", "time.cloudflare.com"};

    public static void refreshAsync() {
        App.io().execute(() -> {
            for (String h : HOSTS) {
                try {
                    offsetMs = query(h);
                    server = h;
                    syncedAtElapsed = SystemClock.elapsedRealtime();
                    synced = true;
                    return;
                } catch (Exception ignored) {
                }
            }
        });
    }

    public static JSONObject toJson() {
        JSONObject o = new JSONObject();
        Js.put(o, "synced", synced);
        if (synced) {
            Js.put(o, "server", server);
            Js.put(o, "deviceClockOffsetMs", offsetMs);
            Js.put(o, "measuredSecondsAgo", (SystemClock.elapsedRealtime() - syncedAtElapsed) / 1000);
        }
        return o;
    }

    public static boolean isSynced() { return synced; }
    public static long offsetMs() { return offsetMs; }

    private static long query(String host) throws IOException {
        byte[] buf = new byte[48];
        buf[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(3000);
            InetAddress addr = InetAddress.getByName(host);
            long t0 = System.currentTimeMillis();
            s.send(new DatagramPacket(buf, buf.length, addr, 123));
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            s.receive(p);
            long t3 = System.currentTimeMillis();
            long t1 = readTs(buf, 32); // server receive
            long t2 = readTs(buf, 40); // server transmit
            return ((t1 - t0) + (t2 - t3)) / 2;
        }
    }

    private static long readTs(byte[] b, int off) {
        long sec = 0, frac = 0;
        for (int i = 0; i < 4; i++) sec = (sec << 8) | (b[off + i] & 0xFF);
        for (int i = 4; i < 8; i++) frac = (frac << 8) | (b[off + i] & 0xFF);
        return (sec - 2208988800L) * 1000L + (frac * 1000L) / 0x100000000L;
    }
}
