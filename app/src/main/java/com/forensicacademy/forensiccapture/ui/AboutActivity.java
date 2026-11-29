package com.forensicacademy.forensiccapture.ui;

import android.os.Bundle;
import android.widget.TextView;

import com.forensicacademy.forensiccapture.BuildConfig;
import com.forensicacademy.forensiccapture.R;

public class AboutActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_about);
        applyInsets(findViewById(R.id.root));
        findViewById(R.id.btnBack).setOnClickListener(v -> finish());
        ((TextView) findViewById(R.id.tvVersion)).setText("Version " + BuildConfig.VERSION_NAME);
    }
}
