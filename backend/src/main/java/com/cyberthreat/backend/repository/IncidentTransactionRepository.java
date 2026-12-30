package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.IncidentTransaction;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface IncidentTransactionRepository extends JpaRepository<IncidentTransaction, Long> {

    @Query("select link from IncidentTransaction link join fetch link.transaction transaction "
            + "join fetch transaction.account join fetch transaction.destinationAccount "
            + "where link.incident.id = :incidentId "
            + "order by transaction.timestamp asc, transaction.id asc")
    List<IncidentTransaction> findAllForIncident(@Param("incidentId") Long incidentId);

    boolean existsByIncident_IdAndTransaction_Id(Long incidentId, Long transactionId);

    @Modifying
    @Query(value = "INSERT IGNORE INTO incident_transactions (incident_pk, transaction_pk) "
            + "VALUES (:incidentId, :transactionId)", nativeQuery = true)
    int insertLinkIfAbsent(@Param("incidentId") Long incidentId,
                           @Param("transactionId") Long transactionId);
}
