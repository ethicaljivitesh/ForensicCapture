package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.util.Base64;

import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.CustodyEntity;
import com.forensicacademy.forensiccapture.data.EvidenceDao;

import java.util.List;

/**
 * Tamper-evident chain of custody. Each entry's hash covers the previous entry's hash, and each
 * entry is signed with the hardware-backed key. Editing or removing any row in the database
 * breaks the chain or a signature, which {@link IntegrityVerifier} detects.
 *
 * All methods block – call from a background thread.
 */
public final class CustodyLog {
    private CustodyLog() {}

    public static final String GENESIS = "GENESIS";

    public static String payload(String uuid, int seq, String action, String detail, long ts, String prev) {
        return uuid + "|" + seq + "|" + action + "|" + (detail == null ? "" : detail) + "|" + ts + "|" + prev;
    }

    public static synchronized CustodyEntity append(Context ctx, String uuid, String action, String detail) throws Exception {
        EvidenceDao dao = AppDatabase.get(ctx).dao();
        List<CustodyEntity> list = dao.custody(uuid);
        String prev = list.isEmpty() ? GENESIS : list.get(list.size() - 1).entryHash;
        CustodyEntity c = new CustodyEntity();
        c.evidenceUuid = uuid;
        c.seq = list.size() + 1;
        c.action = action;
        c.detail = detail;
        c.timestampUtcMs = System.currentTimeMillis();
        c.prevHash = prev;
        c.entryHash = HashUtil.sha256Hex(payload(uuid, c.seq, action, detail, c.timestampUtcMs, prev));
        c.signatureB64 = Base64.encodeToString(KeystoreManager.sign(c.entryHash.getBytes("UTF-8")), Base64.NO_WRAP);
        dao.insertCustody(c);
        return c;
    }

    /** Best-effort variant used from UI code where a failure to log must not crash the flow. */
    public static void appendQuiet(Context ctx, String uuid, String action, String detail) {
        try {
            append(ctx, uuid, action, detail);
        } catch (Exception ignored) {
        }
    }
}
