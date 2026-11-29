package com.forensicacademy.forensiccapture.data;

import androidx.annotation.NonNull;
import androidx.room.Entity;
import androidx.room.Index;
import androidx.room.PrimaryKey;

/** One link in the signed, hash-chained chain-of-custody log of an evidence item. */
@Entity(tableName = "custody", indices = {@Index("evidenceUuid")})
public class CustodyEntity {
    @PrimaryKey(autoGenerate = true) public long id;
    @NonNull public String evidenceUuid = "";
    public int seq;
    @NonNull public String action = "";
    public String detail;
    public long timestampUtcMs;
    @NonNull public String prevHash = "";
    @NonNull public String entryHash = "";
    public String signatureB64;
}
