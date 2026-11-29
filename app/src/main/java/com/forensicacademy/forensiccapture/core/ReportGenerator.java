package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;

import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.CustodyEntity;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Builds a multi-page A4 PDF evidence report (blocking – run off the main thread). */
public final class ReportGenerator {
    private ReportGenerator() {}

    private static final int W = 595, H = 842, M = 36;

    private static final class Pager {
        final PdfDocument doc = new PdfDocument();
        PdfDocument.Page page;
        Canvas c;
        int y, n = 0;
        final Paint body = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Paint bold = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Paint mono = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Paint h1 = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Paint h2 = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Paint rule = new Paint();

        Pager() {
            body.setTextSize(9.5f); body.setColor(Color.rgb(30, 35, 45));
            bold.setTextSize(9.5f); bold.setTypeface(Typeface.DEFAULT_BOLD); bold.setColor(Color.rgb(15, 20, 30));
            mono.setTextSize(8f); mono.setTypeface(Typeface.MONOSPACE); mono.setColor(Color.rgb(30, 35, 45));
            h1.setTextSize(20f); h1.setTypeface(Typeface.DEFAULT_BOLD); h1.setColor(Color.rgb(8, 80, 110));
            h2.setTextSize(12.5f); h2.setTypeface(Typeface.DEFAULT_BOLD); h2.setColor(Color.rgb(8, 80, 110));
            rule.setColor(Color.rgb(200, 210, 222)); rule.setStrokeWidth(0.8f);
            next();
        }

        void next() {
            if (page != null) { footer(); doc.finishPage(page); }
            n++;
            page = doc.startPage(new PdfDocument.PageInfo.Builder(W, H, n).create());
            c = page.getCanvas();
            y = M + 6;
        }

        void footer() {
            Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
            p.setTextSize(7.5f); p.setColor(Color.GRAY);
            c.drawLine(M, H - 30, W - M, H - 30, rule);
            c.drawText("Forensic Capture – developed by Team FORENSIC ACADEMY", M, H - 18, p);
            c.drawText("Page " + n, W - M - 30, H - 18, p);
        }

        void need(int h) { if (y + h > H - 44) next(); }

        void title(String s) { need(30); c.drawText(s, M, y + 16, h1); y += 28; }

        void section(String s) {
            need(34); y += 8;
            c.drawText(s, M, y + 12, h2); y += 16;
            c.drawLine(M, y, W - M, y, rule); y += 8;
        }

        void kv(String k, String v) {
            if (v == null) v = "-";
            List<String> lines = wrap(v, body, W - 2 * M - 120);
            need(14 * lines.size());
            c.drawText(k, M, y + 9, bold);
            for (String l : lines) { c.drawText(l, M + 120, y + 9, body); y += 12; }
            if (lines.isEmpty()) y += 12;
        }

        void monoLine(String k, String v) {
            need(26);
            c.drawText(k, M, y + 9, bold); y += 12;
            for (String l : wrap(v, mono, W - 2 * M)) { need(11); c.drawText(l, M, y + 8, mono); y += 10; }
            y += 3;
        }

        void text(String s, Paint p) {
            for (String l : wrap(s, p, W - 2 * M)) { need(13); c.drawText(l, M, y + 9, p); y += 12; }
        }

        void bitmap(Bitmap b, int maxW, int maxH) {
            float s = Math.min(maxW / (float) b.getWidth(), maxH / (float) b.getHeight());
            int w = (int) (b.getWidth() * s), h = (int) (b.getHeight() * s);
            need(h + 6);
            c.drawBitmap(Bitmap.createScaledBitmap(b, w, h, true), M, y, null);
            y += h + 6;
        }

        void write(File out) throws IOException {
            footer(); doc.finishPage(page);
            try (FileOutputStream fo = new FileOutputStream(out)) { doc.writeTo(fo); }
            doc.close();
        }
    }

    private static List<String> wrap(String s, Paint p, float width) {
        List<String> out = new ArrayList<>();
        for (String para : s.split("\n")) {
            StringBuilder cur = new StringBuilder();
            for (String word : para.split(" ")) {
                while (p.measureText(word) > width) {          // hard-break very long tokens
                    int k = p.breakText(word, true, width, null);
                    if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
                    out.add(word.substring(0, Math.max(1, k)));
                    word = word.substring(Math.max(1, k));
                }
                String t = cur.length() == 0 ? word : cur + " " + word;
                if (p.measureText(t) > width && cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); cur.append(word); }
                else { cur.setLength(0); cur.append(t); }
            }
            out.add(cur.toString());
        }
        return out;
    }

    public static File generate(Context ctx, EvidenceEntity e) throws Exception {
        IntegrityVerifier.Result ver = IntegrityVerifier.verify(ctx, e);
        List<CustodyEntity> custody = AppDatabase.get(ctx).dao().custody(e.uuid);
        MetadataAnalyzer.Report an = "PHOTO".equals(e.type) ? MetadataAnalyzer.analyze(new File(e.filePath)) : null;

        Pager p = new Pager();
        p.title("Forensic Evidence Report");
        p.text("Generated " + EvidenceProcessor.isoUtc(System.currentTimeMillis()) + " by Forensic Capture "
                + "(Team FORENSIC ACADEMY). This report is a technical record; it does not replace examiner judgement.", p.body);

        p.section("1. Integrity verification result");
        p.kv("Overall", ver.summary());
        for (IntegrityVerifier.Check c : ver.checks) {
            p.kv(c.name, "[" + c.status + "] " + c.detail);
        }

        p.section("2. Evidence identification");
        p.kv("Evidence ID", e.uuid);
        p.kv("Type", e.type);
        p.kv("File name", e.fileName);
        p.kv("Size", e.sizeBytes + " bytes");
        p.kv("Captured (UTC)", EvidenceProcessor.isoUtc(e.capturedAtUtcMs));
        p.kv("Case ID", e.caseId == null || e.caseId.isEmpty() ? "-" : e.caseId);
        p.kv("Examiner", e.examiner == null || e.examiner.isEmpty() ? "-" : e.examiner);
        p.monoLine("SHA-256", e.sha256);
        p.monoLine("SHA-512", e.sha512);

        p.section("3. Location at capture");
        if (e.hasLocation) {
            p.kv("Latitude", String.format(Locale.US, "%.7f", e.latitude));
            p.kv("Longitude", String.format(Locale.US, "%.7f", e.longitude));
            p.kv("Altitude", String.format(Locale.US, "%.1f m", e.altitude));
            p.kv("Accuracy", String.format(Locale.US, "±%.1f m", e.accuracyM));
            p.kv("Provider", e.locationProvider);
            p.kv("Mock flag", e.mockSuspected ? "YES – location flagged as mock" : "No");
            p.kv("Map link", String.format(Locale.US, "https://maps.google.com/?q=%.7f,%.7f", e.latitude, e.longitude));
        } else {
            p.kv("GPS", "No location fix was available at capture time");
        }

        p.section("4. Signed manifest (as sealed)");
        for (String l : e.manifestJson.split("\n")) {
            p.need(11);
            p.c.drawText(l.length() > 110 ? l.substring(0, 110) + "…" : l, M, p.y + 8, p.mono);
            p.y += 10;
        }
        p.monoLine("Signature (Base64)", e.signatureB64);

        p.section("5. Chain of custody");
        for (CustodyEntity c : custody) {
            p.kv("#" + c.seq + "  " + c.action, EvidenceProcessor.isoUtc(c.timestampUtcMs) + "  " + (c.detail == null ? "" : c.detail));
        }

        if (an != null) {
            p.section("6. Image analysis (indicators only)");
            p.kv("Risk score", an.riskScore + "/100 – " + an.riskLabel());
            for (MetadataAnalyzer.Finding f : an.findings) p.kv("[" + f.level + "] " + f.title, f.detail);
            p.section("7. EXIF metadata");
            for (Map.Entry<String, String> en : an.exif.entrySet()) p.kv(en.getKey(), en.getValue());

            p.section("8. Image");
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inSampleSize = 4;
            Bitmap b = BitmapFactory.decodeFile(e.filePath, o);
            if (b != null) { p.bitmap(b, W - 2 * M, 300); b.recycle(); }
        }

        p.section("Limitations");
        p.text(ctx.getString(com.forensicacademy.forensiccapture.R.string.disclaimer), p.body);

        File dir = new File(ctx.getFilesDir(), "reports");
        if (!dir.exists()) dir.mkdirs();
        File out = new File(dir, "Report_" + e.uuid.substring(0, 8) + ".pdf");
        p.write(out);
        CustodyLog.appendQuiet(ctx, e.uuid, "REPORT_EXPORTED", out.getName());
        return out;
    }
}
