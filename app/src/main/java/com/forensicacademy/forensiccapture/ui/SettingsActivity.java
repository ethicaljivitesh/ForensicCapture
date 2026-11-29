package com.forensicacademy.forensiccapture.ui;

import android.content.Intent;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.TextView;
import android.widget.Toast;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.KeystoreManager;
import com.forensicacademy.forensiccapture.core.Prefs;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;

public class SettingsActivity extends BaseActivity {

    private Prefs prefs;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_settings);
        applyInsets(findViewById(R.id.root));
        prefs = Prefs.get(this);
        findViewById(R.id.btnBack).setOnClickListener(v -> finish());

        TextInputEditText ex = findViewById(R.id.etExaminer);
        TextInputEditText cs = findViewById(R.id.etCase);
        ex.setText(prefs.examiner());
        cs.setText(prefs.caseId());
        ex.addTextChangedListener(watch(s -> prefs.setExaminer(s)));
        cs.addTextChangedListener(watch(s -> prefs.setCaseId(s)));

        MaterialSwitch bio = findViewById(R.id.swBio), sec = findViewById(R.id.swSecure),
                gps = findViewById(R.id.swGps), grid = findViewById(R.id.swGrid);
        bio.setChecked(prefs.biometricLock());
        sec.setChecked(prefs.secureScreen());
        gps.setChecked(prefs.requireGps());
        grid.setChecked(prefs.grid());
        bio.setOnCheckedChangeListener((v, c) -> prefs.setBiometricLock(c));
        sec.setOnCheckedChangeListener((v, c) -> {
            prefs.setSecureScreen(c);
            Toast.makeText(this, "Applies to screens opened from now on", Toast.LENGTH_SHORT).show();
        });
        gps.setOnCheckedChangeListener((v, c) -> prefs.setRequireGps(c));
        grid.setOnCheckedChangeListener((v, c) -> prefs.setGrid(c));

        TextView key = findViewById(R.id.tvKey);
        key.setText("Algorithm: ECDSA P-256 / SHA-256\nProtection: reading…");
        App.io().execute(() -> {
            String lvl = KeystoreManager.securityLevel();
            runOnUiThread(() -> key.setText("Algorithm: ECDSA P-256 / SHA-256\nProtection: " + lvl
                    + "\nThe private key never leaves secure hardware."));
        });

        findViewById(R.id.btnShareCert).setOnClickListener(v -> App.io().execute(() -> {
            try {
                String pem = KeystoreManager.certChainPem();
                runOnUiThread(() -> startActivity(Intent.createChooser(
                        new Intent(Intent.ACTION_SEND).setType("text/plain")
                                .putExtra(Intent.EXTRA_SUBJECT, "Forensic Capture – device certificate")
                                .putExtra(Intent.EXTRA_TEXT, pem), "Share certificate")));
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(this, "Unavailable: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        }));
    }

    private interface Sink { void accept(String s); }

    private static TextWatcher watch(Sink sink) {
        return new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void afterTextChanged(Editable e) { sink.accept(e.toString().trim()); }
        };
    }
}
