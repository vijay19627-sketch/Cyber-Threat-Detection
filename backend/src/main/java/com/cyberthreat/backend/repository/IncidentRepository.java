package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.Incident;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IncidentRepository extends JpaRepository<Incident, Long> {

    Optional<Incident> findByIncidentId(String incidentId);

    List<Incident> findAllByOrderByLastDetectedAtDesc();
}
