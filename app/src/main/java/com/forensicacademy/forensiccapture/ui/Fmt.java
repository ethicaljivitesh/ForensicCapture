package com.forensicacademy.forensiccapture.ui;

import com.forensicacademy.forensiccapture.core.IntegrityVerifier;
import com.forensicacademy.forensiccapture.core.MetadataAnalyzer;

import java.util.Map;

/** Plain-text renderers for analysis and verification results. */
final class Fmt {
    private Fmt() {}

    static String icon(MetadataAnalyzer.Level l) {
        switch (l) {
            case ALERT: return "✖";
            case WARN: return "⚠";
            case OK: return "✔";
            default: return "•";
        }
    }

    static String analysis(MetadataAnalyzer.Report r) {
        StringBuilder sb = new StringBuilder();
        sb.append("RISK SCORE: ").append(r.riskScore).append("/100\n").append(r.riskLabel()).append("\n\n");
        for (MetadataAnalyzer.Finding f : r.findings) {
            sb.append(icon(f.level)).append(' ').append(f.title).append('\n');
            if (f.detail != null && !f.detail.isEmpty()) sb.append("   ").append(f.detail).append('\n');
        }
        if (!r.exif.isEmpty()) {
            sb.append("\n— EXIF —\n");
            for (Map.Entry<String, String> e : r.exif.entrySet()) {
                sb.append(e.getKey()).append(": ").append(e.getValue()).append('\n');
            }
        }
        if (r.elaMean >= 0) {
            sb.append(String.format(java.util.Locale.US,
                    "\n— ELA —\nmean=%.2f  max=%.0f  hot-pixels=%.2f%%\n", r.elaMean, r.elaMax, r.elaHotRatio * 100));
        }
        sb.append("\nIndicators only – not proof of authenticity or forgery.");
        return sb.toString();
    }

    static String verification(IntegrityVerifier.Result r) {
        StringBuilder sb = new StringBuilder(r.summary()).append("\n\n");
        for (IntegrityVerifier.Check c : r.checks) {
            String i = c.status == IntegrityVerifier.Status.PASS ? "✔" : c.status == IntegrityVerifier.Status.WARN ? "⚠" : "✖";
            sb.append(i).append(' ').append(c.name).append(": ").append(c.detail).append('\n');
        }
        return sb.toString().trim();
    }
}
