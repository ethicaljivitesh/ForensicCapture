package com.forensicacademy.forensiccapture.ui;

import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.widget.TextView;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.DeviceInfo;
import com.forensicacademy.forensiccapture.core.KeystoreManager;
import com.forensicacademy.forensiccapture.data.AppDatabase;
import com.forensicacademy.forensiccapture.data.EvidenceDao;

import java.util.List;

public class MainActivity extends BaseActivity {

    private TextView tvTrust, tvPhoto, tvVideo;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        applyInsets(findViewById(R.id.root));
        tvTrust = findViewById(R.id.tvTrust);
        tvPhoto = findViewById(R.id.tvCountPhoto);
        tvVideo = findViewById(R.id.tvCountVideo);

        findViewById(R.id.btnPhoto).setOnClickListener(v -> openCamera(false));
        findViewById(R.id.btnVideo).setOnClickListener(v -> openCamera(true));
        findViewById(R.id.btnVault).setOnClickListener(v -> startActivity(new Intent(this, VaultActivity.class)));
        findViewById(R.id.btnAnalyzer).setOnClickListener(v -> startActivity(new Intent(this, AnalyzerActivity.class)));
        findViewById(R.id.btnSettings).setOnClickListener(v -> startActivity(new Intent(this, SettingsActivity.class)));
        findViewById(R.id.btnAbout).setOnClickListener(v -> startActivity(new Intent(this, AboutActivity.class)));
    }

    private void openCamera(boolean video) {
        startActivity(new Intent(this, CameraActivity.class).putExtra(CameraActivity.EXTRA_VIDEO, video));
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void refresh() {
        App.io().execute(() -> {
            // Keystore + DB access can block (first launch generates the key) – keep off the UI thread.
            List<String> warns = DeviceInfo.warnings(this);
            String level = KeystoreManager.securityLevel();
            EvidenceDao d = AppDatabase.get(this).dao();
            int p = d.countType("PHOTO"), v = d.countType("VIDEO");
            runOnUiThread(() -> {
                StringBuilder sb = new StringBuilder();
                sb.append("Signing key: ").append(level).append('\n');
                if (warns.isEmpty()) {
                    sb.append("✔ Environment looks healthy");
                    tvTrust.setTextColor(Color.parseColor("#22C55E"));
                } else {
                    for (String w : warns) sb.append("⚠ ").append(w).append('\n');
                    tvTrust.setTextColor(Color.parseColor("#F59E0B"));
                }
                tvTrust.setText(sb.toString().trim());
                tvPhoto.setText(String.valueOf(p));
                tvVideo.setText(String.valueOf(v));
            });
        });
    }
}
