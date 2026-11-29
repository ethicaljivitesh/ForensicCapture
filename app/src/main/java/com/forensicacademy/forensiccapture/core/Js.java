package com.forensicacademy.forensiccapture.core;

import org.json.JSONException;
import org.json.JSONObject;

/** Small JSON helpers that never throw (NaN / infinite values are skipped). */
public final class Js {
    private Js() {}

    public static JSONObject put(JSONObject o, String key, Object value) {
        try {
            if (value instanceof Double && (((Double) value).isNaN() || ((Double) value).isInfinite())) return o;
            if (value instanceof Float && (((Float) value).isNaN() || ((Float) value).isInfinite())) return o;
            if (value == null) return o;
            o.put(key, value);
        } catch (JSONException ignored) {
        }
        return o;
    }

    public static String str(JSONObject o, String key, String def) {
        return o == null ? def : o.optString(key, def);
    }
}
