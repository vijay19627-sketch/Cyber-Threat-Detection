package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.SecurityEvent;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {

    @EntityGraph(attributePaths = "account")
    List<SecurityEvent> findAllByOrderByReceivedAtDesc();

    @EntityGraph(attributePaths = "account")
    List<SecurityEvent> findAllByOrderByOccurredAtAsc();

    @EntityGraph(attributePaths = "account")
    List<SecurityEvent> findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
            String accountId, java.time.Instant startTime, java.time.Instant endTime);

    boolean existsBySourceIdAndEventId(String sourceId, String eventId);

    boolean existsBySourceIdAndSequenceNumber(String sourceId, Long sequenceNumber);

    @Query("select max(event.sequenceNumber) from SecurityEvent event "
            + "where event.sourceId = :sourceId and event.sequenceNumber < :sequenceNumber")
    Optional<Long> findNearestPreviousSequence(@Param("sourceId") String sourceId,
                                               @Param("sequenceNumber") Long sequenceNumber);

    @Query("select min(event.sequenceNumber) from SecurityEvent event "
            + "where event.sourceId = :sourceId and event.sequenceNumber > :sequenceNumber")
    Optional<Long> findNearestNextSequence(@Param("sourceId") String sourceId,
                                           @Param("sequenceNumber") Long sequenceNumber);
}
