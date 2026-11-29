package com.forensicacademy.forensiccapture.data;

import androidx.annotation.NonNull;
import androidx.room.Entity;
import androidx.room.Index;
import androidx.room.PrimaryKey;

/** One sealed piece of evidence (photo or video). */
@Entity(tableName = "evidence", indices = {@Index(value = "uuid", unique = true), @Index("sha256")})
public class EvidenceEntity {
    @PrimaryKey(autoGenerate = true) public long id;
    @NonNull public String uuid = "";
    @NonNull public String type = "PHOTO";          // PHOTO | VIDEO
    @NonNull public String fileName = "";
    @NonNull public String filePath = "";
    public String mime;
    public long sizeBytes;
    public String sha256;
    public String sha512;
    public long capturedAtUtcMs;

    public boolean hasLocation;
    public double latitude;
    public double longitude;
    public double altitude;
    public float accuracyM;
    public float speedMps;
    public float bearingDeg;
    public String locationProvider;
    public boolean mockSuspected;

    public String manifestJson;
    public String signatureB64;
    public String certChainPem;

    public String title;
    public String notes;
    public String caseId;
    public String examiner;

    public String lastVerifyStatus;   // PASS | FAIL | WARN | null
    public long lastVerifyAt;
}
