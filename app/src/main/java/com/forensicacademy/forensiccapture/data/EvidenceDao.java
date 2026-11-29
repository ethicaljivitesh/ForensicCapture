package com.forensicacademy.forensiccapture.data;

import androidx.room.Dao;
import androidx.room.Delete;
import androidx.room.Insert;
import androidx.room.Query;
import androidx.room.Update;

import java.util.List;

@Dao
public interface EvidenceDao {
    @Insert long insert(EvidenceEntity e);
    @Update void update(EvidenceEntity e);
    @Delete void delete(EvidenceEntity e);

    @Query("SELECT * FROM evidence ORDER BY capturedAtUtcMs DESC")
    List<EvidenceEntity> all();

    @Query("SELECT * FROM evidence WHERE type = :type ORDER BY capturedAtUtcMs DESC")
    List<EvidenceEntity> byType(String type);

    @Query("SELECT * FROM evidence WHERE id = :id LIMIT 1")
    EvidenceEntity byId(long id);

    @Query("SELECT * FROM evidence WHERE sha256 = :sha LIMIT 1")
    EvidenceEntity bySha256(String sha);

    @Query("SELECT COUNT(*) FROM evidence")
    int count();

    @Query("SELECT COUNT(*) FROM evidence WHERE type = :type")
    int countType(String type);

    @Insert long insertCustody(CustodyEntity c);

    @Query("SELECT * FROM custody WHERE evidenceUuid = :uuid ORDER BY seq ASC")
    List<CustodyEntity> custody(String uuid);

    @Query("DELETE FROM custody WHERE evidenceUuid = :uuid")
    void deleteCustody(String uuid);
}
