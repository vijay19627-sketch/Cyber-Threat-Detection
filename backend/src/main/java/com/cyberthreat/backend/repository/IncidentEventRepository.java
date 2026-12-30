package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.IncidentEvent;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface IncidentEventRepository extends JpaRepository<IncidentEvent, Long> {

    @Query("select link from IncidentEvent link join fetch link.event event "
            + "join fetch event.account where link.incident.id = :incidentId "
            + "order by event.occurredAt asc, event.id asc")
    List<IncidentEvent> findAllForIncident(@Param("incidentId") Long incidentId);

    boolean existsByIncident_IdAndEvent_Id(Long incidentId, Long eventId);

    @Modifying
    @Query(value = "INSERT IGNORE INTO incident_events (incident_pk, event_pk) "
            + "VALUES (:incidentId, :eventId)", nativeQuery = true)
    int insertLinkIfAbsent(@Param("incidentId") Long incidentId,
                           @Param("eventId") Long eventId);
}
