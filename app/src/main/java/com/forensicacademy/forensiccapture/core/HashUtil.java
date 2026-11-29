package com.forensicacademy.forensiccapture.core;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Streaming hash helpers (constant memory, safe for large videos). */
public final class HashUtil {
    private HashUtil() {}

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public static String hex(byte[] b) {
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    public static String sha256Hex(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256Hex(String s) {
        return sha256Hex(s.getBytes(StandardCharsets.UTF_8));
    }

    /** @return {sha256, sha512} computed in a single pass. */
    public static String[] fileHashes(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return streamHashes(in);
        }
    }

    public static String[] streamHashes(InputStream in) throws IOException {
        try {
            MessageDigest d256 = MessageDigest.getInstance("SHA-256");
            MessageDigest d512 = MessageDigest.getInstance("SHA-512");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                d256.update(buf, 0, n);
                d512.update(buf, 0, n);
            }
            return new String[]{hex(d256.digest()), hex(d512.digest())};
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Constant-time hex string comparison. */
    public static boolean safeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
