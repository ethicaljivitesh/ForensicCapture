package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.content.SharedPreferences;

/** Thin typed wrapper around SharedPreferences (private mode, no sensitive secrets stored). */
public final class Prefs {

    private final SharedPreferences sp;

    private Prefs(Context c) {
        sp = c.getApplicationContext().getSharedPreferences("fc_prefs", Context.MODE_PRIVATE);
    }

    public static Prefs get(Context c) {
        return new Prefs(c);
    }

    public String examiner() { return sp.getString("examiner", ""); }
    public void setExaminer(String v) { sp.edit().putString("examiner", v).apply(); }

    public String caseId() { return sp.getString("case_id", ""); }
    public void setCaseId(String v) { sp.edit().putString("case_id", v).apply(); }

    public boolean biometricLock() { return sp.getBoolean("bio_lock", false); }
    public void setBiometricLock(boolean v) { sp.edit().putBoolean("bio_lock", v).apply(); }

    public boolean secureScreen() { return sp.getBoolean("secure_screen", true); }
    public void setSecureScreen(boolean v) { sp.edit().putBoolean("secure_screen", v).apply(); }

    public boolean requireGps() { return sp.getBoolean("require_gps", false); }
    public void setRequireGps(boolean v) { sp.edit().putBoolean("require_gps", v).apply(); }

    public boolean grid() { return sp.getBoolean("grid", true); }
    public void setGrid(boolean v) { sp.edit().putBoolean("grid", v).apply(); }
}
