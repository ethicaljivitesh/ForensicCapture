package com.forensicacademy.forensiccapture.ui;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.media.MediaMetadataRetriever;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import com.forensicacademy.forensiccapture.App;
import com.forensicacademy.forensiccapture.R;
import com.forensicacademy.forensiccapture.core.EvidenceProcessor;
import com.forensicacademy.forensiccapture.data.EvidenceEntity;

import java.util.ArrayList;
import java.util.List;

public class EvidenceAdapter extends RecyclerView.Adapter<EvidenceAdapter.VH> {

    public interface Listener { void onClick(EvidenceEntity e); }

    private final List<EvidenceEntity> items = new ArrayList<>();
    private final Listener listener;

    public EvidenceAdapter(Listener l) { listener = l; }

    public void submit(List<EvidenceEntity> list) {
        items.clear();
        items.addAll(list);
        notifyDataSetChanged();
    }

    @NonNull @Override
    public VH onCreateViewHolder(@NonNull ViewGroup p, int t) {
        return new VH(LayoutInflater.from(p.getContext()).inflate(R.layout.item_evidence, p, false));
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int pos) {
        EvidenceEntity e = items.get(pos);
        boolean video = "VIDEO".equals(e.type);
        h.title.setText((video ? "🎥 " : "📷 ") + e.fileName);
        h.meta.setText(EvidenceProcessor.isoUtc(e.capturedAtUtcMs).replace('T', ' ').substring(0, 19) + " UTC  •  "
                + (e.sizeBytes / 1024) + " KB  •  " + (e.hasLocation ? "GPS ✔" : "no GPS"));
        h.hash.setText("SHA-256 " + e.sha256);
        if (e.lastVerifyStatus == null) {
            h.badge.setText("NOT VERIFIED YET");
            h.badge.setTextColor(Color.parseColor("#8FA3C0"));
        } else {
            h.badge.setText(e.lastVerifyStatus.equals("PASS") ? "✔ INTEGRITY VERIFIED"
                    : e.lastVerifyStatus.equals("WARN") ? "⚠ VERIFIED WITH WARNINGS" : "✖ INTEGRITY FAILURE");
            h.badge.setTextColor(Color.parseColor(e.lastVerifyStatus.equals("PASS") ? "#22C55E"
                    : e.lastVerifyStatus.equals("WARN") ? "#F59E0B" : "#EF4444"));
        }
        h.itemView.setOnClickListener(v -> listener.onClick(e));

        h.thumb.setImageBitmap(null);
        final String path = e.filePath;
        h.thumb.setTag(path);
        App.io().execute(() -> {
            Bitmap b = load(path, video);
            h.thumb.post(() -> { if (path.equals(h.thumb.getTag())) h.thumb.setImageBitmap(b); });
        });
    }

    /** Small thumbnail for lists. */
    static Bitmap load(String path, boolean video) {
        return loadScaled(path, video, 400);
    }

    /**
     * Decodes at ≥ maxDim on the long side (never upscaled blurry thumbnails) and applies the EXIF
     * orientation so portrait photos are shown upright.
     */
    static Bitmap loadScaled(String path, boolean video, int maxDim) {
        try {
            if (video) {
                MediaMetadataRetriever r = new MediaMetadataRetriever();
                try {
                    r.setDataSource(path);
                    return r.getFrameAtTime(0);
                } finally {
                    r.release();
                }
            }
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(path, o);
            int s = 1;
            while (Math.max(o.outWidth, o.outHeight) / (s * 2) >= maxDim) s *= 2;
            o = new BitmapFactory.Options();
            o.inSampleSize = s;
            Bitmap b = BitmapFactory.decodeFile(path, o);
            if (b == null) return null;
            int deg = 0;
            try {
                int ori = new androidx.exifinterface.media.ExifInterface(path)
                        .getAttributeInt(androidx.exifinterface.media.ExifInterface.TAG_ORIENTATION, 1);
                if (ori == androidx.exifinterface.media.ExifInterface.ORIENTATION_ROTATE_90) deg = 90;
                else if (ori == androidx.exifinterface.media.ExifInterface.ORIENTATION_ROTATE_180) deg = 180;
                else if (ori == androidx.exifinterface.media.ExifInterface.ORIENTATION_ROTATE_270) deg = 270;
            } catch (Exception ignored) {
            }
            if (deg != 0) {
                android.graphics.Matrix m = new android.graphics.Matrix();
                m.postRotate(deg);
                Bitmap r = Bitmap.createBitmap(b, 0, 0, b.getWidth(), b.getHeight(), m, true);
                if (r != b) b.recycle();
                return r;
            }
            return b;
        } catch (Throwable t) {
            return null;
        }
    }

    @Override public int getItemCount() { return items.size(); }

    static class VH extends RecyclerView.ViewHolder {
        final ImageView thumb;
        final TextView title, meta, hash, badge;
        VH(View v) {
            super(v);
            thumb = v.findViewById(R.id.thumb);
            title = v.findViewById(R.id.tvTitle);
            meta = v.findViewById(R.id.tvMeta);
            hash = v.findViewById(R.id.tvHash);
            badge = v.findViewById(R.id.tvBadge);
        }
    }
}
