package com.forensicacademy.forensiccapture.ui;

import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.core.content.FileProvider;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.CustodyLog;
import com.forensicacademy.forensiccapture.core.EvidenceProcessor;
import com.forensicacademy.forensiccapture.core.ExportPackage;
import com.forensicacademy.forensiccapture.core.IntegrityVerifier;
import com.forensicacademy.forensiccapture.core.MetadataAnalyzer;
import com.forensicacademy.forensiccapture.core.ReportGenerator;
import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.CustodyEntity;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;

import java.io.File;
import java.util.List;
import java.util.Locale;

public class EvidenceDetailActivity extends BaseActivity {

    public static final String EXTRA_ID = "id";

    private EvidenceEntity ev;
    private TextView tvVerify, tvInfo, tvAnalysis, tvCustody;
    private MaterialButton btnVerify, btnReport, btnPackage;
    private TextInputEditText etNotes;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_evidence_detail);
        applyInsets(findViewById(R.id.root));
        tvVerify = findViewById(R.id.tvVerify);
        tvInfo = findViewById(R.id.tvInfo);
        tvAnalysis = findViewById(R.id.tvAnalysis);
        tvCustody = findViewById(R.id.tvCustody);
        btnVerify = findViewById(R.id.btnVerify);
        btnReport = findViewById(R.id.btnReport);
        btnPackage = findViewById(R.id.btnPackage);
        etNotes = findViewById(R.id.etNotes);
        findViewById(R.id.btnBack).setOnClickListener(v -> finish());

        final long id = getIntent().getLongExtra(EXTRA_ID, -1);
        App.io().execute(() -> {
            EvidenceEntity e = AppDatabase.get(this).dao().byId(id);
            runOnUiThread(() -> { if (e == null) { finish(); } else { ev = e; bindUi(); } });
        });
    }

    private void bindUi() {
        boolean video = "VIDEO".equals(ev.type);
        ImageView img = findViewById(R.id.image);
        View play = findViewById(R.id.playIcon);
        App.io().execute(() -> {
            Bitmap bm = EvidenceAdapter.loadScaled(ev.filePath, video, 2048);
            runOnUiThread(() -> img.setImageBitmap(bm));
        });
        if (video) {
            play.setVisibility(View.VISIBLE);
            img.setOnClickListener(v -> playVideo());
            play.setOnClickListener(v -> playVideo());
        } else {
            img.setOnClickListener(v -> openFullImage());   // full-resolution original in the viewer
        }

        StringBuilder s = new StringBuilder();
        s.append("ID      ").append(ev.uuid).append('\n');
        s.append("File    ").append(ev.fileName).append('\n');
        s.append("Type    ").append(ev.type).append("  ").append(ev.sizeBytes).append(" B\n");
        s.append("Time    ").append(EvidenceProcessor.isoUtc(ev.capturedAtUtcMs)).append('\n');
        if (ev.hasLocation) {
            s.append(String.format(Locale.US, "LAT     %.7f\nLON     %.7f\n", ev.latitude, ev.longitude));
            s.append(String.format(Locale.US, "ALT     %.1f m\nACC     ±%.1f m (%s)\n", ev.altitude, ev.accuracyM, ev.locationProvider));
            if (ev.mockSuspected) s.append("⚠ MOCK LOCATION FLAG SET\n");
        } else {
            s.append("GPS     not available at capture\n");
        }
        s.append("Case    ").append(nz(ev.caseId)).append('\n');
        s.append("Examiner ").append(nz(ev.examiner)).append('\n');
        s.append("SHA-256\n").append(ev.sha256).append('\n');
        s.append("SHA-512\n").append(ev.sha512);
        tvInfo.setText(s.toString());

        if (ev.notes != null) etNotes.setText(ev.notes);
        findViewById(R.id.btnMap).setEnabled(ev.hasLocation);
        loadCustody();

        btnVerify.setOnClickListener(v -> verify());
        btnReport.setOnClickListener(v -> exportReport());
        btnPackage.setOnClickListener(v -> exportPackage());
        findViewById(R.id.btnSaveNote).setOnClickListener(v -> saveNote());
        findViewById(R.id.btnMap).setOnClickListener(v -> openMap());
        findViewById(R.id.btnDelete).setOnClickListener(v -> confirmDelete());

        if (!video) {
            findViewById(R.id.cardAnalysis).setVisibility(View.VISIBLE);
            tvAnalysis.setText("Analysing…");
            App.io().execute(() -> {
                MetadataAnalyzer.Report r = MetadataAnalyzer.analyze(new File(ev.filePath));
                runOnUiThread(() -> tvAnalysis.setText(Fmt.analysis(r)));
            });
        }
        verify();
    }

    private static String nz(String s) { return s == null || s.isEmpty() ? "-" : s; }

    // ------------------------------------------------------------------ actions

    private void verify() {
        btnVerify.setEnabled(false);
        tvVerify.setText("Verifying…");
        App.io().execute(() -> {
            IntegrityVerifier.Result r = IntegrityVerifier.verify(this, ev);
            ev.lastVerifyStatus = r.overall.name();
            ev.lastVerifyAt = System.currentTimeMillis();
            AppDatabase.get(this).dao().update(ev);
            CustodyLog.appendQuiet(this, ev.uuid, "VERIFIED", r.overall.name());
            runOnUiThread(() -> {
                btnVerify.setEnabled(true);
                tvVerify.setText(Fmt.verification(r));
                tvVerify.setTextColor(Color.parseColor(r.overall == IntegrityVerifier.Status.PASS ? "#22C55E"
                        : r.overall == IntegrityVerifier.Status.WARN ? "#F59E0B" : "#EF4444"));
                loadCustody();
            });
        });
    }

    private void loadCustody() {
        App.io().execute(() -> {
            List<CustodyEntity> l = AppDatabase.get(this).dao().custody(ev.uuid);
            StringBuilder sb = new StringBuilder();
            for (CustodyEntity c : l) {
                sb.append('#').append(c.seq).append(' ').append(c.action).append("  ")
                        .append(EvidenceProcessor.isoUtc(c.timestampUtcMs).substring(0, 19).replace('T', ' ')).append('\n');
                if (c.detail != null && !c.detail.isEmpty()) sb.append("   ").append(c.detail).append('\n');
            }
            runOnUiThread(() -> tvCustody.setText(sb.toString().trim()));
        });
    }

    private void saveNote() {
        final String n = etNotes.getText() == null ? "" : etNotes.getText().toString().trim();
        if (n.isEmpty()) return;
        App.io().execute(() -> {
            ev.notes = n;
            AppDatabase.get(this).dao().update(ev);
            CustodyLog.appendQuiet(this, ev.uuid, "NOTE_ADDED", n.length() > 200 ? n.substring(0, 200) + "…" : n);
            runOnUiThread(() -> { Toast.makeText(this, "Note logged", Toast.LENGTH_SHORT).show(); loadCustody(); });
        });
    }

    private void exportReport() {
        btnReport.setEnabled(false);
        Toast.makeText(this, "Building report…", Toast.LENGTH_SHORT).show();
        App.io().execute(() -> {
            try {
                File f = ReportGenerator.generate(this, ev);
                runOnUiThread(() -> { btnReport.setEnabled(true); share(f, "application/pdf"); loadCustody(); });
            } catch (Exception e) {
                runOnUiThread(() -> { btnReport.setEnabled(true); toast("Report failed: " + e.getMessage()); });
            }
        });
    }

    private void exportPackage() {
        btnPackage.setEnabled(false);
        App.io().execute(() -> {
            try {
                File f = ExportPackage.create(this, ev);
                runOnUiThread(() -> { btnPackage.setEnabled(true); share(f, "application/zip"); loadCustody(); });
            } catch (Exception e) {
                runOnUiThread(() -> { btnPackage.setEnabled(true); toast("Export failed: " + e.getMessage()); });
            }
        });
    }

    private void share(File f, String mime) {
        Uri u = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", f);
        Intent i = new Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, u)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(i, "Share"));
    }

    private void playVideo() {
        Uri u = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", new File(ev.filePath));
        try {
            startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(u, "video/mp4")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
        } catch (Exception e) {
            toast("No video player available");
        }
    }

    private void openFullImage() {
        Uri u = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", new File(ev.filePath));
        try {
            startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(u, "image/jpeg")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
        } catch (Exception e) {
            toast("No image viewer available");
        }
    }

    private void openMap() {
        Uri u = Uri.parse(String.format(Locale.US, "geo:%.7f,%.7f?q=%.7f,%.7f(Evidence)",
                ev.latitude, ev.longitude, ev.latitude, ev.longitude));
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, u));
        } catch (Exception e) {
            toast("No maps app available");
        }
    }

    private void confirmDelete() {
        new AlertDialog.Builder(this)
                .setTitle("Delete evidence?")
                .setMessage("The file, its signed record and its chain of custody will be permanently erased from this device. "
                        + "Export a verification package first if you need to keep proof.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (d, w) -> App.io().execute(() -> {
                    File f = new File(ev.filePath);
                    //noinspection ResultOfMethodCallIgnored
                    f.setWritable(true);
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                    AppDatabase.get(this).dao().deleteCustody(ev.uuid);
                    AppDatabase.get(this).dao().delete(ev);
                    runOnUiThread(this::finish);
                }))
                .show();
    }

    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
}
