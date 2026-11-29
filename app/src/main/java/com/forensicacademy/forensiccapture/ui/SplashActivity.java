package com.forensicacademy.forensiccapture.ui;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Toast;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;

import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.Prefs;

/** Branded splash. If the biometric lock is on, the vault cannot be reached without authentication. */
public class SplashActivity extends BaseActivity {

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_splash);
        applyInsets(findViewById(R.id.root));
        View logo = findViewById(R.id.logo);
        logo.setAlpha(0f);
        logo.setScaleX(0.8f);
        logo.setScaleY(0.8f);
        logo.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(700).start();
        new Handler(Looper.getMainLooper()).postDelayed(this::proceed, 1200);
    }

    private void proceed() {
        if (isFinishing()) return;
        if (!Prefs.get(this).biometricLock()) { openMain(); return; }
        // STRONG|DEVICE_CREDENTIAL is unsupported on API 28-29 (Android 10); use biometrics only there.
        int auth = android.os.Build.VERSION.SDK_INT >= 30
                ? BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                : BiometricManager.Authenticators.BIOMETRIC_WEAK;
        if (BiometricManager.from(this).canAuthenticate(auth) != BiometricManager.BIOMETRIC_SUCCESS) {
            Toast.makeText(this, "Biometric lock enabled but no screen lock is set up", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        BiometricPrompt prompt = new BiometricPrompt(this, ContextCompat.getMainExecutor(this),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) { openMain(); }
                    @Override public void onAuthenticationError(int code, CharSequence msg) { finish(); }
                });
        prompt.authenticate(new BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock Forensic Capture")
                .setSubtitle("Authenticate to access evidence")
                .setAllowedAuthenticators(auth)
                .build());
    }

    private void openMain() {
        startActivity(new Intent(this, MainActivity.class));
        finish();
    }
}
