# Forensic Capture
**Developed by Team FORENSIC ACADEMY**

Android (Java + XML) forensic evidence camera with signed integrity sealing, GPS capture, chain of custody and image analysis.
Supports Android 10 (API 29) through Android 16 (API 36).

## Build
1. Open the `ForensicCapture` folder in **Android Studio Ladybug (2024.2) or newer** (JDK 17).
2. Let Gradle sync (needs internet once). Android Studio creates the Gradle wrapper jar automatically.
3. Run on a **real device**. Emulators lack GPS/StrongBox and are flagged "DEGRADED" in sealed records.
4. Release: *Build → Generate Signed Bundle / APK* (R8 shrinking is already enabled).

## Features
| Area | What it does |
|---|---|
| Forensic camera | CameraX photo (max quality JPEG) + FHD video, flash/torch, front/back, grid, live HUD (lat, lon, alt, accuracy, satellites, fix age, heading, UTC) |
| Sealing | On every capture: SHA-256 + SHA-512, signed JSON manifest (ECDSA P-256, Android Keystore / StrongBox, key attestation where supported) |
| GPS | Exact fix written to the signed manifest **and** to JPEG EXIF (before hashing) and MP4 location atom; mock-location flag; optional "require fresh GPS fix" gate |
| Environment | Root/emulator/debug/test-keys indicators, auto-time setting, developer options, NTP offset, battery, network, sensor snapshot (accel, gyro, magnetometer, barometer, light, orientation) |
| Integrity check | Re-hash, size, manifest↔record, signature, "sealed by this device", custody chain verification |
| Chain of custody | Hash-linked, individually signed log (captured, sealed, verified, notes, exports) |
| Image analyzer | Pick any image → is it a byte-identical original captured by this app? + EXIF logic, editor/AI markers (C2PA, IPTC DigitalSourceType, XMP history, diffusion params), JPEG structure, trailing data, thumbnail mismatch, Error Level Analysis, risk score |
| Reports | Multi-page PDF report; ZIP verification package checkable with `openssl` / `sha256sum` without the app |
| Security | FLAG_SECURE, biometric/device-credential lock, no cloud backup/device transfer, private storage only, no gallery writes, TLS-only manifest, R8 |

## Secure-coding notes
- Evidence lives in app-private storage (`filesDir/vault`), made read-only after sealing; never written to shared storage.
- `allowBackup=false` + data-extraction rules exclude everything.
- Only network use: optional NTP time check (UDP/123). INTERNET is the only network permission.
- Constant-time hash comparison; streaming hashing (constant memory).
- All FileProvider shares use one-time URI grants and fixed path roots.

## Important limits (read before relying on it in court)
- The app proves a file is **unchanged since it was sealed on this device**. It cannot prove what the camera was pointed at.
- AI-generated / edited image detection is **indicator based** (metadata, structure, compression). Absence of indicators is not proof of authenticity; a clean-metadata fake can pass the analyzer. The strongest evidence is capturing with this app and keeping the signed package.
- A rooted or instrumented device can defeat on-device checks; this is recorded as an indicator, not prevented.
- Deleting evidence also erases its custody log (export the verification package first).
- Source was written statically and **has not been compiled or run on a device in this session** – expect to fix minor build errors on first sync, and test on hardware.
