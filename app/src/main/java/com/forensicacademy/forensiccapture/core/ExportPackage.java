package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.util.Base64;

import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.CustodyEntity;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Creates a self-contained ZIP that a third party can verify with standard tools (OpenSSL,
 * sha256sum) and without this app: evidence file, signed manifest, signature, certificate chain,
 * custody log and instructions.
 */
public final class ExportPackage {
    private ExportPackage() {}

    public static File create(Context ctx, EvidenceEntity e) throws Exception {
        File dir = new File(ctx.getFilesDir(), "exports");
        if (!dir.exists()) dir.mkdirs();
        File zip = new File(dir, "FC_Package_" + e.uuid.substring(0, 8) + ".zip");

        List<CustodyEntity> custody = AppDatabase.get(ctx).dao().custody(e.uuid);
        JSONArray ca = new JSONArray();
        for (CustodyEntity c : custody) {
            JSONObject o = new JSONObject();
            Js.put(o, "seq", c.seq);
            Js.put(o, "action", c.action);
            Js.put(o, "detail", c.detail);
            Js.put(o, "timestampUtc", EvidenceProcessor.isoUtc(c.timestampUtcMs));
            Js.put(o, "timestampEpochMs", c.timestampUtcMs);
            Js.put(o, "prevHash", c.prevHash);
            Js.put(o, "entryHash", c.entryHash);
            Js.put(o, "signatureB64", c.signatureB64);
            ca.put(o);
        }

        byte[] sig = Base64.decode(e.signatureB64, Base64.NO_WRAP);
        try (ZipOutputStream z = new ZipOutputStream(new FileOutputStream(zip))) {
            addFile(z, e.fileName, new File(e.filePath));
            addBytes(z, "manifest.json", e.manifestJson.getBytes(StandardCharsets.UTF_8));
            addBytes(z, "manifest.sig", sig);
            addBytes(z, "certificate_chain.pem", e.certChainPem.getBytes(StandardCharsets.US_ASCII));
            addBytes(z, "custody_log.json", ca.toString(2).getBytes(StandardCharsets.UTF_8));
            addBytes(z, "SHA256SUMS.txt", (e.sha256 + "  " + e.fileName + "\n").getBytes(StandardCharsets.UTF_8));
            addBytes(z, "VERIFY.txt", instructions(e).getBytes(StandardCharsets.UTF_8));
        }
        CustodyLog.appendQuiet(ctx, e.uuid, "PACKAGE_EXPORTED", zip.getName());
        return zip;
    }

    private static String instructions(EvidenceEntity e) {
        return "FORENSIC CAPTURE – INDEPENDENT VERIFICATION\n"
                + "Developed by Team FORENSIC ACADEMY\n\n"
                + "Evidence ID : " + e.uuid + "\n"
                + "File        : " + e.fileName + "\n\n"
                + "1) File integrity\n"
                + "   sha256sum -c SHA256SUMS.txt\n"
                + "   (Windows: certutil -hashfile " + e.fileName + " SHA256)\n"
                + "   The value must equal the evidence.sha256 field inside manifest.json.\n\n"
                + "2) Manifest signature (ECDSA P-256 / SHA-256)\n"
                + "   openssl x509 -in certificate_chain.pem -noout -pubkey > pub.pem\n"
                + "   openssl dgst -sha256 -verify pub.pem -signature manifest.sig manifest.json\n"
                + "   Expected output: Verified OK\n"
                + "   (certificate_chain.pem lists the leaf first; use the first certificate.)\n\n"
                + "3) Key attestation (optional)\n"
                + "   When the device supports it, the leaf certificate carries an Android Key Attestation extension\n"
                + "   (OID 1.3.6.1.4.1.11129.2.1.17) proving the key lives in secure hardware. Verify the chain\n"
                + "   against Google's attestation roots.\n\n"
                + "4) Custody log\n"
                + "   custody_log.json: entryHash = SHA-256(evidenceUuid|seq|action|detail|timestampEpochMs|prevHash),\n"
                + "   first prevHash = GENESIS; each entry is signed with the same key.\n\n"
                + "Limits: this proves the file is unchanged since it was sealed on the capturing device. It cannot\n"
                + "prove what the camera was pointed at.\n";
    }

    private static void addFile(ZipOutputStream z, String name, File f) throws IOException {
        z.putNextEntry(new ZipEntry(name));
        try (InputStream in = new FileInputStream(f)) { copy(in, z); }
        z.closeEntry();
    }

    private static void addBytes(ZipOutputStream z, String name, byte[] b) throws IOException {
        z.putNextEntry(new ZipEntry(name));
        z.write(b);
        z.closeEntry();
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[64 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }
}
