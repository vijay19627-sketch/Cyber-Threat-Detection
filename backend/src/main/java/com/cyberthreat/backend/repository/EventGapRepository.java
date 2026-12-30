package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.EventGap;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface EventGapRepository extends JpaRepository<EventGap, Long> {

    List<EventGap> findAllByOrderByCreatedAtDesc();

    Optional<EventGap> findBySourceIdAndMissingSequence(String sourceId, Long missingSequence);

    @Modifying
    @Query(value = "INSERT IGNORE INTO event_gaps (source_id, missing_sequence, status) "
            + "VALUES (:sourceId, :missingSequence, 'DETECTED')", nativeQuery = true)
    int insertDetectedIfAbsent(@Param("sourceId") String sourceId,
                               @Param("missingSequence") Long missingSequence);

    @Modifying
    @Query(value = "UPDATE event_gaps SET status = 'RECOVERED', "
            + "resolved_at = CURRENT_TIMESTAMP(3), updated_at = CURRENT_TIMESTAMP(3) "
            + "WHERE source_id = :sourceId AND missing_sequence = :missingSequence "
            + "AND status <> 'RECOVERED'", nativeQuery = true)
    int markRecovered(@Param("sourceId") String sourceId,
                      @Param("missingSequence") Long missingSequence);
}
