package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.util.Base64;

import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.CustodyEntity;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Full integrity verification of a sealed evidence item:
 *  1. file exists and size matches
 *  2. SHA-256 / SHA-512 recomputed and compared (constant time)
 *  3. manifest hashes equal the database hashes
 *  4. ECDSA signature over the manifest verifies with the stored certificate
 *  5. certificate public key equals the device Keystore key (proves "sealed by this device")
 *  6. custody chain hashes link and every entry signature verifies
 */
public final class IntegrityVerifier {
    private IntegrityVerifier() {}

    public enum Status { PASS, WARN, FAIL }

    public static final class Check {
        public final String name;
        public final Status status;
        public final String detail;
        Check(String n, Status s, String d) { name = n; status = s; detail = d; }
    }

    public static final class Result {
        public final List<Check> checks = new ArrayList<>();
        public Status overall = Status.PASS;
        public String recomputedSha256;

        void add(String n, Status s, String d) {
            checks.add(new Check(n, s, d));
            if (s == Status.FAIL) overall = Status.FAIL;
            else if (s == Status.WARN && overall == Status.PASS) overall = Status.WARN;
        }

        public String summary() {
            switch (overall) {
                case PASS: return "VERIFIED – file is bit-for-bit identical to what was captured and sealed";
                case WARN: return "VERIFIED WITH WARNINGS – review the notes below";
                default: return "INTEGRITY FAILURE – evidence has been altered or the record is damaged";
            }
        }
    }

    public static Result verify(Context ctx, EvidenceEntity e) {
        Result r = new Result();
        File f = new File(e.filePath);

        // 1 + 2: file and hashes
        if (!f.exists()) {
            r.add("File present", Status.FAIL, "Evidence file is missing from the vault");
        } else {
            r.add("File present", Status.PASS, e.fileName);
            if (f.length() != e.sizeBytes) {
                r.add("File size", Status.FAIL, "Expected " + e.sizeBytes + " B, found " + f.length() + " B");
            } else {
                r.add("File size", Status.PASS, e.sizeBytes + " bytes");
            }
            try {
                String[] h = HashUtil.fileHashes(f);
                r.recomputedSha256 = h[0];
                r.add("SHA-256", HashUtil.safeEquals(h[0], e.sha256) ? Status.PASS : Status.FAIL,
                        HashUtil.safeEquals(h[0], e.sha256) ? "Match: " + h[0] : "MISMATCH\nsealed:   " + e.sha256 + "\ncomputed: " + h[0]);
                r.add("SHA-512", HashUtil.safeEquals(h[1], e.sha512) ? Status.PASS : Status.FAIL,
                        HashUtil.safeEquals(h[1], e.sha512) ? "Match" : "MISMATCH");
            } catch (Exception ex) {
                r.add("Hashing", Status.FAIL, "Cannot read file: " + ex.getMessage());
            }
        }

        // 3 + 4 + 5: manifest and signature
        try {
            JSONObject m = new JSONObject(e.manifestJson);
            JSONObject ev = m.getJSONObject("evidence");
            boolean mh = HashUtil.safeEquals(ev.optString("sha256"), e.sha256)
                    && HashUtil.safeEquals(ev.optString("sha512"), e.sha512)
                    && ev.optString("uuid").equals(e.uuid);
            r.add("Manifest ↔ record", mh ? Status.PASS : Status.FAIL,
                    mh ? "Hashes and ID in the signed manifest match the record"
                       : "Database record differs from the signed manifest");

            List<Certificate> chain = KeystoreManager.parsePem(e.certChainPem);
            byte[] sig = Base64.decode(e.signatureB64, Base64.NO_WRAP);
            boolean ok = !chain.isEmpty()
                    && KeystoreManager.verify(e.manifestJson.getBytes(StandardCharsets.UTF_8), sig, chain.get(0));
            r.add("Digital signature", ok ? Status.PASS : Status.FAIL,
                    ok ? "ECDSA P-256 signature over manifest is valid" : "Signature does not verify – manifest altered");

            try {
                Certificate[] dev = KeystoreManager.certificateChain();
                boolean same = dev.length > 0 && chain.size() > 0
                        && java.util.Arrays.equals(dev[0].getPublicKey().getEncoded(), chain.get(0).getPublicKey().getEncoded());
                r.add("Sealed by this device", same ? Status.PASS : Status.WARN,
                        same ? "Signing key matches this device's Keystore key"
                             : "Signing key differs from the current device key (record imported or key reset)");
            } catch (Exception ignored) {
            }

            String trust = m.optJSONObject("device") == null ? "" : m.getJSONObject("device").optString("trustLevel");
            if ("DEGRADED".equals(trust)) {
                r.add("Capture environment", Status.WARN,
                        "Device integrity indicators were present at capture (root / emulator / debug / test-keys)");
            } else {
                r.add("Capture environment", Status.PASS, "No root, emulator or debug indicators at capture");
            }
            JSONObject loc = m.optJSONObject("location");
            if (loc != null && loc.optBoolean("mockProviderFlag")) {
                r.add("GPS authenticity", Status.WARN, "Location was flagged as coming from a MOCK provider");
            }
        } catch (Exception ex) {
            r.add("Manifest / signature", Status.FAIL, "Cannot validate: " + ex.getMessage());
        }

        // 6: custody chain
        try {
            List<CustodyEntity> list = AppDatabase.get(ctx).dao().custody(e.uuid);
            if (list.isEmpty()) {
                r.add("Chain of custody", Status.FAIL, "No custody entries found");
            } else {
                String prev = CustodyLog.GENESIS;
                Certificate leaf = KeystoreManager.parsePem(e.certChainPem).get(0);
                boolean ok = true;
                String why = "";
                int expectSeq = 1;
                for (CustodyEntity c : list) {
                    String exp = HashUtil.sha256Hex(CustodyLog.payload(c.evidenceUuid, c.seq, c.action, c.detail,
                            c.timestampUtcMs, c.prevHash));
                    boolean sigOk = KeystoreManager.verify(c.entryHash.getBytes(StandardCharsets.UTF_8),
                            Base64.decode(c.signatureB64, Base64.NO_WRAP), leaf);
                    if (c.seq != expectSeq || !c.prevHash.equals(prev) || !exp.equals(c.entryHash) || !sigOk) {
                        ok = false;
                        why = "Broken at entry #" + c.seq + " (" + c.action + ")";
                        break;
                    }
                    prev = c.entryHash;
                    expectSeq++;
                }
                r.add("Chain of custody", ok ? Status.PASS : Status.FAIL,
                        ok ? list.size() + " signed, hash-linked entries intact" : why);
            }
        } catch (Exception ex) {
            r.add("Chain of custody", Status.FAIL, "Cannot validate: " + ex.getMessage());
        }
        return r;
    }
}
