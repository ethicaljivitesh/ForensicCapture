package com.forensicacademy.forensiccapture.core;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import androidx.exifinterface.media.ExifInterface;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Static image analysis. Produces indicators, never a verdict of "authentic": absence of
 * indicators does not prove authenticity, and presence of indicators does not prove forgery.
 * Real proof of "captured by this app, unchanged" comes from {@link IntegrityVerifier}.
 */
public final class MetadataAnalyzer {
    private MetadataAnalyzer() {}

    public enum Level { INFO, OK, WARN, ALERT }

    public static final class Finding {
        public final Level level;
        public final String title;
        public final String detail;
        Finding(Level l, String t, String d) { level = l; title = t; detail = d; }
    }

    public static final class Report {
        public final Map<String, String> exif = new LinkedHashMap<>();
        public final List<Finding> findings = new ArrayList<>();
        public int riskScore;                 // 0 (no indicators) .. 100
        public double elaMean = -1, elaMax = -1, elaHotRatio = -1;
        public int width, height;
        public String sha256;

        void add(Level l, String t, String d, int risk) {
            findings.add(new Finding(l, t, d));
            riskScore = Math.min(100, riskScore + risk);
        }

        public String riskLabel() {
            if (riskScore >= 60) return "HIGH – strong indicators of editing or synthetic origin";
            if (riskScore >= 25) return "MEDIUM – some indicators need examiner review";
            return "LOW – no editing indicators found (not proof of authenticity)";
        }
    }

    private static final String[] EDITORS = {
            "photoshop", "lightroom", "gimp", "snapseed", "picsart", "pixlr", "paint.net", "affinity",
            "canva", "facetune", "meitu", "fotor", "luminar", "capture one", "darktable", "adobe"};
    private static final String[] AI_MARKERS = {
            "midjourney", "stable diffusion", "stablediffusion", "dall-e", "dalle", "openai", "firefly",
            "adobe firefly", "comfyui", "automatic1111", "leonardo.ai", "runway", "imagen", "gemini",
            "sdxl", "novelai", "ideogram", "flux", "synthid", "generative", "ai generated", "ai-generated"};
    private static final String[] IPTC_AI_TYPES = {
            "trainedalgorithmicmedia", "compositewithtrainedalgorithmicmedia", "algorithmicmedia",
            "compositesynthetic"};

    public static Report analyze(File f) {
        Report r = new Report();
        try {
            r.sha256 = HashUtil.fileHashes(f)[0];
        } catch (IOException ignored) {
        }
        byte[] head;
        try {
            head = readHead(f, 4 * 1024 * 1024);
        } catch (IOException e) {
            r.add(Level.ALERT, "Unreadable file", e.getMessage(), 100);
            return r;
        }

        checkSignature(f, head, r);
        readExif(f, r);
        exifLogic(r);
        scanProvenance(head, r);
        jpegStructure(head, f.length(), r);
        thumbnailCheck(f, r);
        ela(f, r);

        if (r.findings.isEmpty()) r.add(Level.OK, "No indicators", "Nothing suspicious was found", 0);
        return r;
    }

    // ------------------------------------------------------------------ file signature

    private static void checkSignature(File f, byte[] h, Report r) {
        boolean jpeg = h.length > 3 && (h[0] & 0xFF) == 0xFF && (h[1] & 0xFF) == 0xD8 && (h[2] & 0xFF) == 0xFF;
        boolean png = h.length > 8 && (h[0] & 0xFF) == 0x89 && h[1] == 'P' && h[2] == 'N' && h[3] == 'G';
        boolean webp = h.length > 12 && h[0] == 'R' && h[1] == 'I' && h[2] == 'F' && h[3] == 'F' && h[8] == 'W';
        boolean heif = h.length > 12 && h[4] == 'f' && h[5] == 't' && h[6] == 'y' && h[7] == 'p';
        String name = f.getName().toLowerCase(Locale.US);
        if (jpeg) {
            r.add(Level.INFO, "Format", "JPEG", 0);
            if (name.endsWith(".png")) r.add(Level.WARN, "Extension mismatch", "Extension is .png but content is JPEG", 10);
        } else if (png) {
            r.add(Level.INFO, "Format", "PNG – screenshots/exports are typical; camera originals are normally JPEG/HEIF", 0);
            r.riskScore += 15;
        } else if (webp) {
            r.add(Level.WARN, "Format", "WebP – not produced by camera hardware (typical of web downloads / editors)", 20);
        } else if (heif) {
            r.add(Level.INFO, "Format", "HEIF/HEIC", 0);
        } else {
            r.add(Level.ALERT, "Unknown format", "File signature is not a recognised image", 40);
        }
    }

    // ------------------------------------------------------------------ EXIF

    private static final String[][] TAGS = {
            {ExifInterface.TAG_MAKE, "Make"}, {ExifInterface.TAG_MODEL, "Model"},
            {ExifInterface.TAG_SOFTWARE, "Software"}, {ExifInterface.TAG_DATETIME, "DateTime"},
            {ExifInterface.TAG_DATETIME_ORIGINAL, "DateTimeOriginal"},
            {ExifInterface.TAG_DATETIME_DIGITIZED, "DateTimeDigitized"},
            {ExifInterface.TAG_OFFSET_TIME, "OffsetTime"},
            {ExifInterface.TAG_OFFSET_TIME_ORIGINAL, "OffsetTimeOriginal"},
            {ExifInterface.TAG_SUBSEC_TIME_ORIGINAL, "SubSecTimeOriginal"},
            {ExifInterface.TAG_EXPOSURE_TIME, "ExposureTime"}, {ExifInterface.TAG_F_NUMBER, "FNumber"},
            {ExifInterface.TAG_PHOTOGRAPHIC_SENSITIVITY, "ISO"},
            {ExifInterface.TAG_FOCAL_LENGTH, "FocalLength"},
            {ExifInterface.TAG_FOCAL_LENGTH_IN_35MM_FILM, "FocalLength35mm"},
            {ExifInterface.TAG_FLASH, "Flash"}, {ExifInterface.TAG_WHITE_BALANCE, "WhiteBalance"},
            {ExifInterface.TAG_METERING_MODE, "MeteringMode"}, {ExifInterface.TAG_EXPOSURE_PROGRAM, "ExposureProgram"},
            {ExifInterface.TAG_LENS_MODEL, "LensModel"}, {ExifInterface.TAG_ORIENTATION, "Orientation"},
            {ExifInterface.TAG_PIXEL_X_DIMENSION, "PixelXDimension"},
            {ExifInterface.TAG_PIXEL_Y_DIMENSION, "PixelYDimension"},
            {ExifInterface.TAG_IMAGE_WIDTH, "ImageWidth"}, {ExifInterface.TAG_IMAGE_LENGTH, "ImageLength"},
            {ExifInterface.TAG_COLOR_SPACE, "ColorSpace"},
            {ExifInterface.TAG_GPS_LATITUDE, "GPSLatitude"}, {ExifInterface.TAG_GPS_LATITUDE_REF, "GPSLatitudeRef"},
            {ExifInterface.TAG_GPS_LONGITUDE, "GPSLongitude"}, {ExifInterface.TAG_GPS_LONGITUDE_REF, "GPSLongitudeRef"},
            {ExifInterface.TAG_GPS_ALTITUDE, "GPSAltitude"}, {ExifInterface.TAG_GPS_ALTITUDE_REF, "GPSAltitudeRef"},
            {ExifInterface.TAG_GPS_DATESTAMP, "GPSDateStamp"}, {ExifInterface.TAG_GPS_TIMESTAMP, "GPSTimeStamp"},
            {ExifInterface.TAG_GPS_SPEED, "GPSSpeed"}, {ExifInterface.TAG_GPS_IMG_DIRECTION, "GPSImgDirection"},
            {ExifInterface.TAG_GPS_PROCESSING_METHOD, "GPSProcessingMethod"},
            {ExifInterface.TAG_GPS_H_POSITIONING_ERROR, "GPSHPositioningError"},
            {ExifInterface.TAG_USER_COMMENT, "UserComment"}, {ExifInterface.TAG_IMAGE_DESCRIPTION, "ImageDescription"},
            {ExifInterface.TAG_ARTIST, "Artist"}, {ExifInterface.TAG_COPYRIGHT, "Copyright"},
            {ExifInterface.TAG_MAKER_NOTE, "MakerNote"}, {ExifInterface.TAG_IMAGE_UNIQUE_ID, "ImageUniqueID"},
            {ExifInterface.TAG_X_RESOLUTION, "XResolution"}, {ExifInterface.TAG_Y_RESOLUTION, "YResolution"},
            {ExifInterface.TAG_COMPRESSION, "Compression"}, {ExifInterface.TAG_BODY_SERIAL_NUMBER, "BodySerial"},
    };

    private static void readExif(File f, Report r) {
        try (InputStream in = new FileInputStream(f)) {
            ExifInterface ex = new ExifInterface(in);
            for (String[] t : TAGS) {
                String v = ex.getAttribute(t[0]);
                if (v != null && !v.trim().isEmpty()) {
                    if (t[1].equals("MakerNote") && v.length() > 60) v = v.substring(0, 60) + "… (" + v.length() + " chars)";
                    r.exif.put(t[1], v);
                }
            }
            double[] ll = ex.getLatLong();
            if (ll != null) r.exif.put("GPS (decimal)", String.format(Locale.US, "%.6f, %.6f", ll[0], ll[1]));
            byte[] th = ex.getThumbnailBytes();
            if (th != null) r.exif.put("EmbeddedThumbnail", th.length + " bytes");
        } catch (Exception e) {
            r.add(Level.WARN, "EXIF unreadable", e.getMessage(), 5);
        }
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(f.getAbsolutePath(), o);
        r.width = o.outWidth;
        r.height = o.outHeight;
    }

    private static void exifLogic(Report r) {
        Map<String, String> x = r.exif;
        if (x.isEmpty()) {
            r.add(Level.WARN, "No EXIF metadata",
                    "Camera originals normally carry EXIF. Missing EXIF is typical of screenshots, messaging-app copies, "
                            + "edited exports and many AI-generated images (it can also be stripped on purpose).", 25);
            return;
        }
        String sw = lower(x.get("Software"));
        if (!sw.isEmpty()) {
            boolean ed = containsAny(sw, EDITORS);
            r.add(ed ? Level.ALERT : Level.INFO, "Software tag", x.get("Software"), ed ? 35 : 0);
        }
        if (!x.containsKey("Make") && !x.containsKey("Model")) {
            r.add(Level.WARN, "No camera make/model", "Camera identification tags absent", 15);
        }
        String dt = x.get("DateTime"), dto = x.get("DateTimeOriginal"), dtd = x.get("DateTimeDigitized");
        if (dt != null && dto != null && !dt.equals(dto)) {
            r.add(Level.WARN, "Modify date ≠ original date",
                    "DateTime=" + dt + " vs DateTimeOriginal=" + dto + " – file was re-saved after capture", 25);
        }
        if (dtd != null && dto != null && !dtd.equals(dto)) {
            r.add(Level.WARN, "Digitized ≠ original date", dtd + " vs " + dto, 10);
        }
        if (!x.containsKey("ExposureTime") && !x.containsKey("FNumber") && !x.containsKey("ISO")
                && (x.containsKey("Make") || x.containsKey("Model"))) {
            r.add(Level.WARN, "Missing exposure data", "Make/Model present but no exposure/aperture/ISO – metadata may be hand-written", 15);
        }
        String gpm = x.get("GPSProcessingMethod");
        if (x.containsKey("GPSLatitude") && gpm == null) {
            r.add(Level.INFO, "GPS present", "GPS coordinates embedded: " + x.get("GPS (decimal)"), 0);
        }
        String pxx = x.get("PixelXDimension"), pxy = x.get("PixelYDimension");
        try {
            if (pxx != null && pxy != null && r.width > 0 && (Integer.parseInt(pxx) != r.width || Integer.parseInt(pxy) != r.height)) {
                r.add(Level.WARN, "Dimension mismatch",
                        "EXIF says " + pxx + "×" + pxy + " but pixels are " + r.width + "×" + r.height + " – image resized/cropped", 25);
            }
        } catch (NumberFormatException ignored) {
        }
        String uc = x.get("UserComment");
        if (uc != null && containsAny(uc.toLowerCase(Locale.US), AI_MARKERS)) {
            r.add(Level.ALERT, "AI marker in UserComment", uc, 40);
        }
    }

    // ------------------------------------------------------------------ provenance (XMP / IPTC / C2PA / PNG text)

    private static void scanProvenance(byte[] head, Report r) {
        String s = new String(head, StandardCharsets.ISO_8859_1);
        String l = s.toLowerCase(Locale.US);

        if (l.contains("c2pa") || l.contains("jumbf") || l.contains("contentcredentials") || l.contains("cai:")) {
            r.add(Level.INFO, "C2PA / Content Credentials",
                    "Provenance manifest present. Validate its signature with a C2PA verifier to read the full edit/AI history.", 0);
        }
        for (String t : IPTC_AI_TYPES) {
            if (l.contains("digitalsourcetype") && l.contains(t)) {
                r.add(Level.ALERT, "IPTC DigitalSourceType = AI", "Declared as: " + t, 60);
                break;
            }
        }
        List<String> hits = new ArrayList<>();
        for (String m : AI_MARKERS) if (l.contains(m)) hits.add(m);
        if (!hits.isEmpty()) {
            r.add(Level.ALERT, "AI-tool strings found in file", join(hits) + " (found inside metadata/stream)", 45);
        }
        List<String> eds = new ArrayList<>();
        for (String m : EDITORS) if (l.contains(m)) eds.add(m);
        if (!eds.isEmpty() && !hits.containsAll(eds)) {
            r.add(Level.WARN, "Editing-software strings", join(eds), 20);
        }
        if (l.contains("xmpmeta") && (l.contains("photoshop:history") || l.contains("stevt:") || l.contains("xmpmm:history"))) {
            r.add(Level.ALERT, "XMP edit history", "Embedded XMP records editing actions", 35);
        }
        // PNG tEXt prompts produced by diffusion tools
        if (l.contains("parameters") && (l.contains("steps:") || l.contains("sampler:") || l.contains("cfg scale"))) {
            r.add(Level.ALERT, "Diffusion generation parameters", "Prompt / sampler parameters embedded", 70);
        }
    }

    // ------------------------------------------------------------------ JPEG structure

    private static void jpegStructure(byte[] d, long fileLen, Report r) {
        if (d.length < 4 || (d[0] & 0xFF) != 0xFF || (d[1] & 0xFF) != 0xD8) return;
        int i = 2, soi = 1, app1Exif = 0, dqt = 0, sof = 0, sos = 0;
        List<String> app = new ArrayList<>();
        while (i + 4 < d.length) {
            if ((d[i] & 0xFF) != 0xFF) { i++; continue; }
            int m = d[i + 1] & 0xFF;
            if (m == 0xFF) { i++; continue; }
            if (m == 0xD8) { soi++; i += 2; continue; }
            if (m == 0xD9) break;
            if (m >= 0xD0 && m <= 0xD7 || m == 0x01 || m == 0x00) { i += 2; continue; }
            int len = ((d[i + 2] & 0xFF) << 8) | (d[i + 3] & 0xFF);
            if (m == 0xE1) {
                String id = new String(d, i + 4, Math.min(6, d.length - i - 4), StandardCharsets.ISO_8859_1);
                if (id.startsWith("Exif")) app1Exif++; else app.add("APP1(XMP)");
            } else if (m >= 0xE0 && m <= 0xEF) app.add("APP" + (m - 0xE0));
            else if (m == 0xDB) dqt++;
            else if (m == 0xC0 || m == 0xC2) sof++;
            if (m == 0xDA) { sos++; break; }
            i += 2 + Math.max(len, 2);
        }
        if (app1Exif > 1) r.add(Level.ALERT, "Multiple EXIF blocks", app1Exif + " EXIF segments – metadata was spliced", 40);
        if (soi > 1) r.add(Level.WARN, "Nested JPEG start markers", "Embedded thumbnail/preview or concatenated image", 5);
        if (dqt == 0 || sof == 0 || sos == 0) {
            r.add(Level.WARN, "Incomplete JPEG structure", "Missing quantisation/frame/scan segments in the header region", 10);
        }
    }

    /** Checks bytes trailing the final EOI marker (hidden payload or appended data). */
    public static void trailingData(File f, Report r) {
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(f, "r")) {
            long len = raf.length();
            long start = Math.max(0, len - 1024 * 1024);
            byte[] t = new byte[(int) (len - start)];
            raf.seek(start);
            raf.readFully(t);
            int eoi = -1;
            for (int i = t.length - 2; i >= 0; i--) {
                if ((t[i] & 0xFF) == 0xFF && (t[i + 1] & 0xFF) == 0xD9) { eoi = i; break; }
            }
            if (eoi >= 0 && t.length - (eoi + 2) > 16) {
                r.add(Level.ALERT, "Data after JPEG end marker",
                        (t.length - (eoi + 2)) + " bytes follow the image – appended or hidden payload", 35);
            }
        } catch (IOException ignored) {
        }
    }

    // ------------------------------------------------------------------ thumbnail consistency

    private static void thumbnailCheck(File f, Report r) {
        trailingData(f, r);
        try (InputStream in = new FileInputStream(f)) {
            ExifInterface ex = new ExifInterface(in);
            byte[] th = ex.getThumbnailBytes();
            if (th == null) return;
            Bitmap tb = BitmapFactory.decodeByteArray(th, 0, th.length);
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inSampleSize = 8;
            Bitmap mb = BitmapFactory.decodeFile(f.getAbsolutePath(), o);
            if (tb == null || mb == null) return;
            int w = 32, h = 32;
            Bitmap a = Bitmap.createScaledBitmap(tb, w, h, true);
            Bitmap b = Bitmap.createScaledBitmap(mb, w, h, true);
            double diff = 0;
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int p = a.getPixel(x, y), q = b.getPixel(x, y);
                    diff += (Math.abs(lum(p) - lum(q)));
                }
            }
            diff /= (w * h);
            if (diff > 28) {
                r.add(Level.ALERT, "Thumbnail ≠ main image",
                        String.format(Locale.US, "Embedded thumbnail differs from the picture (mean Δ=%.1f/255). "
                                + "Classic sign that pixels were edited after capture.", diff), 45);
            } else {
                r.add(Level.OK, "Thumbnail consistent", String.format(Locale.US, "Mean Δ=%.1f/255", diff), 0);
            }
        } catch (Exception ignored) {
        }
    }

    // ------------------------------------------------------------------ Error Level Analysis

    private static void ela(File f, Report r) {
        Bitmap src = null;
        try {
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inSampleSize = Math.max(1, Math.max(r.width, r.height) / 1600);
            src = BitmapFactory.decodeFile(f.getAbsolutePath(), o);
            if (src == null) return;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            src.compress(Bitmap.CompressFormat.JPEG, 90, bos);
            byte[] re = bos.toByteArray();
            Bitmap rc = BitmapFactory.decodeByteArray(re, 0, re.length);
            if (rc == null) return;
            int w = src.getWidth(), h = src.getHeight();
            int[] a = new int[w * h], b = new int[w * h];
            src.getPixels(a, 0, w, 0, 0, w, h);
            rc.getPixels(b, 0, w, 0, 0, w, h);
            double sum = 0, max = 0;
            int hot = 0;
            int bs = 16, bx = (w + bs - 1) / bs, by = (h + bs - 1) / bs;
            double[] blk = new double[bx * by];
            int[] cnt = new int[bx * by];
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int p = a[y * w + x], q = b[y * w + x];
                    double d = (Math.abs(((p >> 16) & 255) - ((q >> 16) & 255))
                            + Math.abs(((p >> 8) & 255) - ((q >> 8) & 255))
                            + Math.abs((p & 255) - (q & 255))) / 3.0;
                    sum += d;
                    if (d > max) max = d;
                    if (d > 12) hot++;
                    int k = (y / bs) * bx + (x / bs);
                    blk[k] += d;
                    cnt[k]++;
                }
            }
            double mean = sum / (w * h);
            r.elaMean = mean;
            r.elaMax = max;
            r.elaHotRatio = hot / (double) (w * h);

            // block-level variance: spliced regions compress differently from their surroundings
            double bm = 0;
            for (int k = 0; k < blk.length; k++) { blk[k] /= Math.max(1, cnt[k]); bm += blk[k]; }
            bm /= blk.length;
            double var = 0;
            for (double v : blk) var += (v - bm) * (v - bm);
            double sd = Math.sqrt(var / blk.length);
            double cv = bm > 0.01 ? sd / bm : 0;
            if (cv > 1.6 && r.elaHotRatio > 0.02) {
                r.add(Level.WARN, "ELA: inconsistent compression regions",
                        String.format(Locale.US, "Block variation CV=%.2f, hot-pixel ratio %.1f%%. Some regions were compressed "
                                + "differently from the rest – may indicate splicing/retouching (also caused by textures and "
                                + "re-compressed originals).", cv, r.elaHotRatio * 100), 25);
            } else {
                r.add(Level.INFO, "ELA", String.format(Locale.US, "Mean error %.2f, max %.0f, CV=%.2f – %s",
                        mean, max, cv, "uniform error level"), 0);
            }
            if (mean < 0.6) {
                r.add(Level.INFO, "Very low ELA energy",
                        "Image is very smooth or was already recompressed repeatedly; ELA has limited power here.", 0);
            }
        } catch (Throwable t) {
            // OOM or decode failure – ELA is best-effort
        } finally {
            if (src != null) src.recycle();
        }
    }

    // ------------------------------------------------------------------ helpers

    private static byte[] readHead(File f, int max) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            int len = (int) Math.min(f.length(), max);
            byte[] b = new byte[len];
            int off = 0, n;
            while (off < len && (n = in.read(b, off, len - off)) > 0) off += n;
            return b;
        }
    }

    private static int lum(int p) {
        return (int) (0.299 * ((p >> 16) & 255) + 0.587 * ((p >> 8) & 255) + 0.114 * (p & 255));
    }

    private static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.US); }

    private static boolean containsAny(String s, String[] keys) {
        for (String k : keys) if (s.contains(k)) return true;
        return false;
    }

    private static String join(List<String> l) {
        StringBuilder sb = new StringBuilder();
        for (String s : l) { if (sb.length() > 0) sb.append(", "); sb.append(s); }
        return sb.toString();
    }
}
