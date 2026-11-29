package com.forensicacademy.forensiccapture.ui;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.BitmapFactory;
import android.location.Location;
import android.media.MediaMetadataRetriever;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.camera.core.Camera;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageCapture;
import androidx.camera.core.ImageCaptureException;
import androidx.camera.core.FocusMeteringAction;
import androidx.camera.core.MeteringPoint;
import androidx.camera.core.Preview;
import androidx.camera.core.ZoomState;
import androidx.camera.core.resolutionselector.AspectRatioStrategy;
import androidx.camera.core.resolutionselector.ResolutionSelector;
import androidx.camera.core.resolutionselector.ResolutionStrategy;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.video.FileOutputOptions;
import androidx.camera.video.PendingRecording;
import androidx.camera.video.Quality;
import androidx.camera.video.QualitySelector;
import androidx.camera.video.Recorder;
import androidx.camera.video.Recording;
import androidx.camera.video.VideoCapture;
import androidx.camera.video.VideoRecordEvent;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import androidx.exifinterface.media.ExifInterface;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.EvidenceProcessor;
import com.forensicacademy.forensiccapture.core.LocationHelper;
import com.forensicacademy.forensiccapture.core.Prefs;
import com.forensicacademy.forensiccapture.core.SensorSnapshot;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;
import com.google.common.util.concurrent.ListenableFuture;

import java.io.File;
import java.util.Locale;
import java.util.concurrent.ExecutionException;

/**
 * Forensic camera. Each capture is: written to the private vault → GPS written into EXIF
 * (photos) → hashed → manifest (GPS, sensors, device, time) signed by the Keystore key →
 * custody log. Nothing is saved to the shared gallery, so the original cannot be edited
 * by other apps.
 */
public class CameraActivity extends BaseActivity {

    public static final String EXTRA_VIDEO = "video";

    private PreviewView preview;
    private TextView tvHud, tvStatus, tvRec, modePhoto, modeVideo;
    private ImageButton btnShutter, btnFlash;
    private View flashFx, grid;

    private ProcessCameraProvider provider;
    private Camera camera;
    private ImageCapture imageCapture;
    private VideoCapture<Recorder> videoCapture;
    private Recording recording;

    private boolean videoMode;
    private boolean flashOn;
    private int lensFacing = CameraSelector.LENS_FACING_BACK;
    private long recStartElapsed;
    private EvidenceProcessor.CaptureInfo videoInfo;
    private File videoFile;

    private ScaleGestureDetector scaleDetector;
    private GestureDetector tapDetector;

    private LocationHelper loc;
    private SensorSnapshot sensors;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private final Runnable ticker = new Runnable() {
        @Override public void run() {
            updateHud();
            if (recording != null) {
                long s = (SystemClock.elapsedRealtime() - recStartElapsed) / 1000;
                tvRec.setText(String.format(Locale.US, "● %02d:%02d", s / 60, s % 60));
            }
            ui.postDelayed(this, 500);
        }
    };

    private final ActivityResultLauncher<String[]> permLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestMultiplePermissions(), r -> {
                if (!has(Manifest.permission.CAMERA)) {
                    Toast.makeText(this, R.string.perm_camera_required, Toast.LENGTH_LONG).show();
                    finish();
                    return;
                }
                if (!has(Manifest.permission.ACCESS_FINE_LOCATION)) {
                    Toast.makeText(this, R.string.perm_location_missing, Toast.LENGTH_LONG).show();
                }
                loc.start();
                startCamera();
            });

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_camera);
        applyInsets(findViewById(R.id.root));

        preview = findViewById(R.id.preview);
        tvHud = findViewById(R.id.tvHud);
        tvStatus = findViewById(R.id.tvSealStatus);
        tvRec = findViewById(R.id.tvRec);
        modePhoto = findViewById(R.id.btnModePhoto);
        modeVideo = findViewById(R.id.btnModeVideo);
        btnShutter = findViewById(R.id.btnShutter);
        btnFlash = findViewById(R.id.btnFlash);
        flashFx = findViewById(R.id.flashFx);
        grid = findViewById(R.id.grid);

        loc = new LocationHelper(this);
        sensors = new SensorSnapshot(this);
        videoMode = getIntent().getBooleanExtra(EXTRA_VIDEO, false);
        grid.setVisibility(Prefs.get(this).grid() ? View.VISIBLE : View.GONE);

        findViewById(R.id.btnClose).setOnClickListener(v -> finish());
        findViewById(R.id.btnGrid).setOnClickListener(v -> {
            boolean on = grid.getVisibility() != View.VISIBLE;
            grid.setVisibility(on ? View.VISIBLE : View.GONE);
            Prefs.get(this).setGrid(on);
        });
        btnFlash.setOnClickListener(v -> toggleFlash());
        findViewById(R.id.btnFlip).setOnClickListener(v -> {
            if (recording != null) return;
            lensFacing = lensFacing == CameraSelector.LENS_FACING_BACK
                    ? CameraSelector.LENS_FACING_FRONT : CameraSelector.LENS_FACING_BACK;
            bind();
        });
        modePhoto.setOnClickListener(v -> setMode(false));
        modeVideo.setOnClickListener(v -> setMode(true));
        btnShutter.setOnClickListener(v -> onShutter());
        updateModeUi();
        setupGestures();

        permLauncher.launch(new String[]{Manifest.permission.CAMERA, Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.RECORD_AUDIO});
    }

    private boolean has(String p) {
        return ContextCompat.checkSelfPermission(this, p) == PackageManager.PERMISSION_GRANTED;
    }

    // ------------------------------------------------------------------ camera setup

    private void startCamera() {
        ListenableFuture<ProcessCameraProvider> f = ProcessCameraProvider.getInstance(this);
        f.addListener(() -> {
            try {
                provider = f.get();
                bind();
            } catch (ExecutionException | InterruptedException e) {
                Toast.makeText(this, "Camera unavailable: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        }, ContextCompat.getMainExecutor(this));
    }

    /** Tap = focus + meter exposure on that point; pinch = zoom. */
    @SuppressWarnings("ClickableViewAccessibility")
    private void setupGestures() {
        scaleDetector = new ScaleGestureDetector(this, new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override public boolean onScale(ScaleGestureDetector d) {
                if (camera == null) return true;
                ZoomState z = camera.getCameraInfo().getZoomState().getValue();
                if (z == null) return true;
                float r = Math.max(z.getMinZoomRatio(), Math.min(z.getMaxZoomRatio(), z.getZoomRatio() * d.getScaleFactor()));
                camera.getCameraControl().setZoomRatio(r);
                return true;
            }
        });
        tapDetector = new GestureDetector(this, new GestureDetector.SimpleOnGestureListener() {
            @Override public boolean onSingleTapUp(MotionEvent e) {
                if (camera == null) return true;
                MeteringPoint pt = preview.getMeteringPointFactory().createPoint(e.getX(), e.getY());
                camera.getCameraControl().startFocusAndMetering(new FocusMeteringAction.Builder(pt).build());
                tvStatus.setText("Focusing…");
                return true;
            }
        });
        preview.setOnTouchListener((v, ev) -> {
            scaleDetector.onTouchEvent(ev);
            if (!scaleDetector.isInProgress()) tapDetector.onTouchEvent(ev);
            return true;
        });
    }

    private void bind() {
        if (provider == null) return;
        provider.unbindAll();
        CameraSelector sel = new CameraSelector.Builder().requireLensFacing(lensFacing).build();
        try {
            if (!provider.hasCamera(sel)) {
                lensFacing = CameraSelector.LENS_FACING_BACK;
                sel = new CameraSelector.Builder().requireLensFacing(lensFacing).build();
            }
        } catch (Exception ignored) {
        }
        // Same 4:3 aspect for preview and photo so the preview shows exactly what is captured.
        ResolutionSelector previewRs = new ResolutionSelector.Builder()
                .setAspectRatioStrategy(AspectRatioStrategy.RATIO_4_3_FALLBACK_AUTO_STRATEGY)
                .build();
        Preview pv = new Preview.Builder().setResolutionSelector(previewRs).build();
        pv.setSurfaceProvider(preview.getSurfaceProvider());
        try {
            if (videoMode) {
                Recorder rec = new Recorder.Builder()
                        .setQualitySelector(QualitySelector.from(Quality.HIGHEST,
                                androidx.camera.video.FallbackStrategy.lowerQualityOrHigherThan(Quality.SD)))
                        .build();
                videoCapture = VideoCapture.withOutput(rec);
                camera = provider.bindToLifecycle(this, sel, pv, videoCapture);
                imageCapture = null;
            } else {
                // Ask the sensor pipeline for the largest JPEG it can produce (default is often much smaller).
                ResolutionSelector photoRs = new ResolutionSelector.Builder()
                        .setAspectRatioStrategy(AspectRatioStrategy.RATIO_4_3_FALLBACK_AUTO_STRATEGY)
                        .setResolutionStrategy(ResolutionStrategy.HIGHEST_AVAILABLE_STRATEGY)
                        .build();
                imageCapture = new ImageCapture.Builder()
                        .setResolutionSelector(photoRs)
                        .setCaptureMode(ImageCapture.CAPTURE_MODE_MAXIMIZE_QUALITY)
                        .setFlashMode(flashOn ? ImageCapture.FLASH_MODE_ON : ImageCapture.FLASH_MODE_OFF)
                        .setJpegQuality(100)
                        .build();
                camera = provider.bindToLifecycle(this, sel, pv, imageCapture);
                videoCapture = null;
            }
            if (videoMode && camera != null && camera.getCameraInfo().hasFlashUnit()) {
                camera.getCameraControl().enableTorch(flashOn);
            }
        } catch (Exception e) {
            Toast.makeText(this, "Cannot start camera: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void setMode(boolean video) {
        if (recording != null || video == videoMode) return;
        videoMode = video;
        updateModeUi();
        bind();
    }

    private void updateModeUi() {
        modePhoto.setTextColor(getColor(videoMode ? R.color.fc_text_dim : R.color.fc_primary));
        modeVideo.setTextColor(getColor(videoMode ? R.color.fc_primary : R.color.fc_text_dim));
        btnShutter.setImageResource(videoMode ? R.drawable.shutter_video : R.drawable.shutter_photo);
    }

    private void toggleFlash() {
        flashOn = !flashOn;
        btnFlash.setImageResource(flashOn ? R.drawable.ic_flash_on : R.drawable.ic_flash_off);
        if (imageCapture != null) imageCapture.setFlashMode(flashOn ? ImageCapture.FLASH_MODE_ON : ImageCapture.FLASH_MODE_OFF);
        if (camera != null && camera.getCameraInfo().hasFlashUnit() && videoMode) {
            camera.getCameraControl().enableTorch(flashOn);
        }
    }

    // ------------------------------------------------------------------ HUD

    private void updateHud() {
        Location l = loc.best();
        StringBuilder sb = new StringBuilder();
        if (l != null) {
            sb.append(String.format(Locale.US, "LAT  %.6f\nLON  %.6f\n", l.getLatitude(), l.getLongitude()));
            sb.append(String.format(Locale.US, "ALT  %s\nACC  ±%.1f m  %s\n",
                    l.hasAltitude() ? String.format(Locale.US, "%.1f m", l.getAltitude()) : "n/a",
                    l.getAccuracy(), String.valueOf(l.getProvider()).toUpperCase(Locale.US)));
            sb.append(String.format(Locale.US, "SAT  %d/%d  AGE %ds\n", loc.satsUsed(), loc.satsVisible(),
                    LocationHelper.ageMs(l) / 1000));
            if (LocationHelper.isMock(l)) sb.append("⚠ MOCK LOCATION\n");
        } else {
            sb.append(has(Manifest.permission.ACCESS_FINE_LOCATION) ? "GPS  acquiring fix…\n" : "GPS  permission denied\n");
        }
        float h = sensors.heading();
        if (!Float.isNaN(h)) sb.append(String.format(Locale.US, "HDG  %.0f°\n", h));
        sb.append("UTC  ").append(EvidenceProcessor.isoUtc(System.currentTimeMillis()).substring(0, 19).replace('T', ' '));
        tvHud.setText(sb.toString());
    }

    // ------------------------------------------------------------------ capture

    private EvidenceProcessor.CaptureInfo snapshot() {
        EvidenceProcessor.CaptureInfo i = new EvidenceProcessor.CaptureInfo();
        i.capturedAtUtcMs = System.currentTimeMillis();
        i.elapsedRealtimeMs = SystemClock.elapsedRealtime();
        i.lens = lensFacing == CameraSelector.LENS_FACING_BACK ? "back" : "front";
        i.flash = flashOn ? "on" : "off";
        i.location = loc.best();
        i.satsUsed = loc.satsUsed();
        i.satsVisible = loc.satsVisible();
        i.sensors = sensors.toJson();
        if (camera != null) {
            androidx.camera.core.ZoomState z = camera.getCameraInfo().getZoomState().getValue();
            if (z != null) i.zoomRatio = z.getZoomRatio();
        }
        return i;
    }

    private boolean gpsGate() {
        if (Prefs.get(this).requireGps() && !loc.hasFreshFix()) {
            Toast.makeText(this, R.string.gps_required_block, Toast.LENGTH_SHORT).show();
            return false;
        }
        return true;
    }

    private void onShutter() {
        if (videoMode) {
            if (recording == null) startRecording(); else recording.stop();
        } else {
            takePhoto();
        }
    }

    private void takePhoto() {
        if (imageCapture == null || !gpsGate()) return;
        btnShutter.setEnabled(false);
        final EvidenceProcessor.CaptureInfo info = snapshot();
        final File out = EvidenceProcessor.newFile(this, "PHOTO");
        ImageCapture.Metadata md = new ImageCapture.Metadata();
        if (info.location != null) md.setLocation(info.location);
        md.setReversedHorizontal(lensFacing == CameraSelector.LENS_FACING_FRONT);
        flashFx.setAlpha(0.8f);
        flashFx.animate().alpha(0f).setDuration(180).start();
        imageCapture.takePicture(new ImageCapture.OutputFileOptions.Builder(out).setMetadata(md).build(),
                ContextCompat.getMainExecutor(this), new ImageCapture.OnImageSavedCallback() {
                    @Override public void onImageSaved(@NonNull ImageCapture.OutputFileResults r) {
                        tvStatus.setText("Sealing evidence…");
                        App.io().execute(() -> finishPhoto(out, info));
                    }
                    @Override public void onError(@NonNull ImageCaptureException e) {
                        btnShutter.setEnabled(true);
                        Toast.makeText(CameraActivity.this, "Capture failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                });
    }

    /** Runs on a worker thread. */
    private void finishPhoto(File f, EvidenceProcessor.CaptureInfo info) {
        try {
            writeExif(f, info);
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(f.getAbsolutePath(), o);
            info.resolution = o.outWidth + "x" + o.outHeight;
            EvidenceEntity e = EvidenceProcessor.seal(this, f, "PHOTO", info);
            runOnUiThread(() -> sealed(e));
        } catch (Exception ex) {
            runOnUiThread(() -> failed(ex));
        }
    }

    /** Writes GPS + provenance tags into the JPEG *before* hashing, so they are covered by the seal. */
    private void writeExif(File f, EvidenceProcessor.CaptureInfo info) {
        try {
            ExifInterface ex = new ExifInterface(f.getAbsolutePath());
            Location l = info.location;
            if (l != null) {
                ex.setGpsInfo(l);
                ex.setAttribute(ExifInterface.TAG_GPS_PROCESSING_METHOD, String.valueOf(l.getProvider()).toUpperCase(Locale.US));
                if (l.hasAccuracy()) {
                    ex.setAttribute(ExifInterface.TAG_GPS_H_POSITIONING_ERROR,
                            Math.round(l.getAccuracy() * 100) + "/100");
                }
                if (!Float.isNaN(sensors.heading())) {
                    ex.setAttribute(ExifInterface.TAG_GPS_IMG_DIRECTION, Math.round(sensors.heading() * 10) + "/10");
                    ex.setAttribute(ExifInterface.TAG_GPS_IMG_DIRECTION_REF, "M");
                }
            }
            ex.setAttribute(ExifInterface.TAG_USER_COMMENT,
                    "Captured with Forensic Capture - Team FORENSIC ACADEMY");
            ex.saveAttributes();
        } catch (Exception ignored) {
            // EXIF is a convenience copy; the signed manifest is the authoritative location record.
        }
    }

    private void startRecording() {
        if (videoCapture == null || !gpsGate()) return;
        videoInfo = snapshot();
        videoFile = EvidenceProcessor.newFile(this, "VIDEO");
        FileOutputOptions.Builder ob = new FileOutputOptions.Builder(videoFile);
        if (videoInfo.location != null) ob.setLocation(videoInfo.location);
        PendingRecording pr = videoCapture.getOutput().prepareRecording(this, ob.build());
        boolean audio = has(Manifest.permission.RECORD_AUDIO);
        if (audio) pr = pr.withAudioEnabled();
        videoInfo.audio = audio;
        recStartElapsed = SystemClock.elapsedRealtime();
        recording = pr.start(ContextCompat.getMainExecutor(this), ev -> {
            if (ev instanceof VideoRecordEvent.Finalize) {
                VideoRecordEvent.Finalize fin = (VideoRecordEvent.Finalize) ev;
                recording = null;
                tvRec.setVisibility(View.INVISIBLE);
                btnShutter.setImageResource(R.drawable.shutter_video);
                if (fin.hasError() && !videoFile.exists()) {
                    Toast.makeText(this, "Recording failed (" + fin.getError() + ")", Toast.LENGTH_LONG).show();
                    return;
                }
                tvStatus.setText("Sealing evidence…");
                final File f = videoFile;
                final EvidenceProcessor.CaptureInfo info = videoInfo;
                App.io().execute(() -> finishVideo(f, info));
            }
        });
        tvRec.setVisibility(View.VISIBLE);
        btnShutter.setImageResource(R.drawable.shutter_stop);
    }

    private void finishVideo(File f, EvidenceProcessor.CaptureInfo info) {
        try {
            MediaMetadataRetriever r = new MediaMetadataRetriever();
            try {
                r.setDataSource(f.getAbsolutePath());
                info.resolution = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH) + "x"
                        + r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT);
                String d = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION);
                info.videoDurationMs = d == null ? 0 : Long.parseLong(d);
            } finally {
                r.release();
            }
            EvidenceEntity e = EvidenceProcessor.seal(this, f, "VIDEO", info);
            runOnUiThread(() -> sealed(e));
        } catch (Exception ex) {
            runOnUiThread(() -> failed(ex));
        }
    }

    private void sealed(EvidenceEntity e) {
        btnShutter.setEnabled(true);
        tvStatus.setText("✔ Sealed " + e.sha256.substring(0, 12) + "…  " + (e.hasLocation ? "GPS ✔" : "no GPS"));
        Toast.makeText(this, "Evidence sealed", Toast.LENGTH_SHORT).show();
        startActivity(new Intent(this, EvidenceDetailActivity.class)
                .putExtra(EvidenceDetailActivity.EXTRA_ID, e.id));
    }

    private void failed(Exception ex) {
        btnShutter.setEnabled(true);
        tvStatus.setText("Seal failed");
        Toast.makeText(this, "Seal failed: " + ex.getMessage(), Toast.LENGTH_LONG).show();
    }

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onStart() {
        super.onStart();
        sensors.start();
        if (has(Manifest.permission.ACCESS_FINE_LOCATION)) loc.start();
        ui.post(ticker);
    }

    @Override
    protected void onStop() {
        super.onStop();
        ui.removeCallbacks(ticker);
        sensors.stop();
        loc.stop();
        if (recording != null) recording.stop();
    }
}
