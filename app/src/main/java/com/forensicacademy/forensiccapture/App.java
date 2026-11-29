package com.forensicacademy.forensiccapture;

import android.app.Application;
import android.util.Log;

import com.forensicacademy.forensiccapture.core.KeystoreManager;
import com.forensicacademy.forensiccapture.core.NtpClient;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Application entry point. Creates the hardware-backed signing key on first launch and
 * kicks off an (optional) NTP offset measurement used as a time-integrity indicator.
 *
 * Developed by Team FORENSIC ACADEMY.
 */
public class App extends Application {

    private static final String TAG = "ForensicCapture";
    private static final ExecutorService IO = Executors.newFixedThreadPool(3);

    /** Shared background executor for hashing, DB, analysis and report generation. */
    public static ExecutorService io() {
        return IO;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        IO.execute(() -> {
            try {
                KeystoreManager.ensureKey();
            } catch (Exception e) {
                Log.e(TAG, "Unable to create signing key", e);
            }
        });
        NtpClient.refreshAsync();
    }
}
