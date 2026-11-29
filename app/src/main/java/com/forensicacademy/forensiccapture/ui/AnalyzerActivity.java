package com.forensicacademy.forensiccapture.ui;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.EvidenceProcessor;
import com.forensicacademy.forensiccapture.core.HashUtil;
import com.forensicacademy.forensiccapture.core.IntegrityVerifier;
import com.forensicacademy.forensiccapture.core.MetadataAnalyzer;
import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

/**
 * Analyses any external image. Strongest result: its SHA-256 equals a sealed vault item, i.e. it is a
 * byte-identical original captured by this app on this device.
 */
public class AnalyzerActivity extends BaseActivity {

    private static final long MAX_BYTES = 80L * 1024 * 1024;

    private TextView tvOrigin, tvResult;
    private View cardOrigin, cardResult;
    private ImageView preview;

    private final ActivityResultLauncher<String> picker =
            registerForActivityResult(new ActivityResultContracts.GetContent(), this::onPicked);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_analyzer);
        applyInsets(findViewById(R.id.root));
        tvOrigin = findViewById(R.id.tvOrigin);
        tvResult = findViewById(R.id.tvResult);
        cardOrigin = findViewById(R.id.cardOrigin);
        cardResult = findViewById(R.id.cardResult);
        preview = findViewById(R.id.preview);
        findViewById(R.id.btnBack).setOnClickListener(v -> finish());
        findViewById(R.id.btnPick).setOnClickListener(v -> picker.launch("image/*"));
    }

    private void onPicked(Uri uri) {
        if (uri == null) return;
        cardOrigin.setVisibility(View.VISIBLE);
        cardResult.setVisibility(View.VISIBLE);
        tvOrigin.setTextColor(Color.parseColor("#E6EDF7"));
        tvOrigin.setText("Hashing and comparing with the vault…");
        tvResult.setText("Analysing…");

        App.io().execute(() -> {
            File tmp = null;
            try {
                File dir = new File(getCacheDir(), "tmp");
                if (!dir.exists()) dir.mkdirs();
                tmp = File.createTempFile("an_", ".bin", dir);
                String sha = copyAndHash(uri, tmp);

                EvidenceEntity match = AppDatabase.get(this).dao().bySha256(sha);
                IntegrityVerifier.Result vr = match == null ? null : IntegrityVerifier.verify(this, match);
                MetadataAnalyzer.Report rep = MetadataAnalyzer.analyze(tmp);

                BitmapFactory.Options o = new BitmapFactory.Options();
                o.inSampleSize = 4;
                Bitmap bm = BitmapFactory.decodeFile(tmp.getAbsolutePath(), o);

                final String origin;
                final boolean ok;
                if (match != null && vr != null && vr.overall != IntegrityVerifier.Status.FAIL) {
                    ok = true;
                    origin = "✔ ORIGINAL – byte-identical to evidence captured by this app\n"
                            + "Evidence ID: " + match.uuid + "\nCaptured: " + EvidenceProcessor.isoUtc(match.capturedAtUtcMs)
                            + (match.hasLocation ? String.format(java.util.Locale.US, "\nGPS: %.6f, %.6f (±%.0f m)",
                            match.latitude, match.longitude, match.accuracyM) : "")
                            + "\nSigned record: " + vr.overall + "\nSHA-256: " + sha;
                } else if (match != null) {
                    ok = false;
                    origin = "⚠ Hash is registered in the vault, but the vault record failed verification.\n"
                            + Fmt.verification(vr);
                } else {
                    ok = false;
                    origin = "✖ NOT FOUND – this file is not a byte-identical copy of anything captured by this app on this device.\n"
                            + "It may come from another camera/app, or it may be an edited, re-saved or re-compressed copy "
                            + "(including copies shared through messaging apps).\nSHA-256: " + sha;
                }
                final String text = Fmt.analysis(rep);
                final File toDelete = tmp;
                runOnUiThread(() -> {
                    tvOrigin.setText(origin);
                    tvOrigin.setTextColor(Color.parseColor(ok ? "#22C55E" : "#F59E0B"));
                    tvResult.setText(text);
                    preview.setVisibility(View.VISIBLE);
                    preview.setImageBitmap(bm);
                });
                //noinspection ResultOfMethodCallIgnored
                toDelete.delete();
            } catch (Exception e) {
                if (tmp != null) //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                runOnUiThread(() -> {
                    tvOrigin.setText("Cannot analyse: " + e.getMessage());
                    tvResult.setText("");
                    Toast.makeText(this, "Analysis failed", Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    private String copyAndHash(Uri uri, File dest) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        long total = 0;
        try (InputStream in = getContentResolver().openInputStream(uri);
             OutputStream out = new FileOutputStream(dest)) {
            if (in == null) throw new IOException("Cannot open file");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > MAX_BYTES) throw new IOException("File larger than 80 MB");
                md.update(buf, 0, n);
                out.write(buf, 0, n);
            }
        }
        return HashUtil.hex(md.digest());
    }
}
