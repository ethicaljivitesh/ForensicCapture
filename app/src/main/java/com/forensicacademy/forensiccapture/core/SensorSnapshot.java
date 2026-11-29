package com.forensicacademy.forensiccapture.core;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;

import org.json.JSONObject;

/**
 * Keeps the latest reading of the physical sensors so a snapshot can be sealed together with the
 * capture: motion, magnetic field, heading/pitch/roll, ambient light and barometric pressure.
 * These corroborate (but do not prove) the physical scene at capture time.
 */
public final class SensorSnapshot implements SensorEventListener {

    private final SensorManager sm;
    private float[] acc, gyro, mag;
    private float pressure = Float.NaN, light = Float.NaN;
    private float azimuth = Float.NaN, pitch = Float.NaN, roll = Float.NaN;
    private boolean running;

    public SensorSnapshot(Context c) {
        sm = (SensorManager) c.getApplicationContext().getSystemService(Context.SENSOR_SERVICE);
    }

    public void start() {
        if (running || sm == null) return;
        running = true;
        int[] types = {Sensor.TYPE_ACCELEROMETER, Sensor.TYPE_GYROSCOPE, Sensor.TYPE_MAGNETIC_FIELD,
                Sensor.TYPE_PRESSURE, Sensor.TYPE_LIGHT, Sensor.TYPE_ROTATION_VECTOR};
        for (int t : types) {
            Sensor s = sm.getDefaultSensor(t);
            if (s != null) sm.registerListener(this, s, SensorManager.SENSOR_DELAY_NORMAL);
        }
    }

    public void stop() {
        if (!running || sm == null) return;
        running = false;
        sm.unregisterListener(this);
    }

    @Override
    public synchronized void onSensorChanged(SensorEvent e) {
        switch (e.sensor.getType()) {
            case Sensor.TYPE_ACCELEROMETER: acc = e.values.clone(); break;
            case Sensor.TYPE_GYROSCOPE: gyro = e.values.clone(); break;
            case Sensor.TYPE_MAGNETIC_FIELD: mag = e.values.clone(); break;
            case Sensor.TYPE_PRESSURE: pressure = e.values[0]; break;
            case Sensor.TYPE_LIGHT: light = e.values[0]; break;
            case Sensor.TYPE_ROTATION_VECTOR:
                float[] r = new float[9];
                float[] o = new float[3];
                SensorManager.getRotationMatrixFromVector(r, e.values);
                SensorManager.getOrientation(r, o);
                azimuth = (float) ((Math.toDegrees(o[0]) + 360.0) % 360.0);
                pitch = (float) Math.toDegrees(o[1]);
                roll = (float) Math.toDegrees(o[2]);
                break;
            default: break;
        }
    }

    @Override public void onAccuracyChanged(Sensor sensor, int accuracy) { }

    public synchronized float heading() { return azimuth; }

    public synchronized JSONObject toJson() {
        JSONObject o = new JSONObject();
        put3(o, "accelerometer_ms2", acc);
        put3(o, "gyroscope_rads", gyro);
        put3(o, "magnetometer_uT", mag);
        Js.put(o, "pressure_hPa", round(pressure, 2));
        Js.put(o, "ambientLight_lux", round(light, 1));
        Js.put(o, "magneticHeading_deg", round(azimuth, 1));
        Js.put(o, "pitch_deg", round(pitch, 1));
        Js.put(o, "roll_deg", round(roll, 1));
        return o;
    }

    private static void put3(JSONObject o, String k, float[] v) {
        if (v == null || v.length < 3) return;
        Js.put(o, k, round(v[0], 3) + "," + round(v[1], 3) + "," + round(v[2], 3));
    }

    private static float round(float v, int d) {
        if (Float.isNaN(v)) return v;
        float m = (float) Math.pow(10, d);
        return Math.round(v * m) / m;
    }
}
