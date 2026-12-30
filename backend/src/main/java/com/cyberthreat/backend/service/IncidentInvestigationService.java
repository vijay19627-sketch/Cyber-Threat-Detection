package com.cyberthreat.backend.service;

import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.IncidentEvent;
import com.cyberthreat.backend.domain.IncidentTransaction;
import com.cyberthreat.backend.repository.IncidentEventRepository;
import com.cyberthreat.backend.repository.IncidentRepository;
import com.cyberthreat.backend.repository.IncidentTransactionRepository;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IncidentInvestigationService {

    private final IncidentCorrelationService incidentCorrelationService;
    private final IncidentRepository incidentRepository;
    private final IncidentEventRepository incidentEventRepository;
    private final IncidentTransactionRepository incidentTransactionRepository;

    public IncidentInvestigationService(IncidentCorrelationService incidentCorrelationService,
                                        IncidentRepository incidentRepository,
                                        IncidentEventRepository incidentEventRepository,
                                        IncidentTransactionRepository incidentTransactionRepository) {
        this.incidentCorrelationService = incidentCorrelationService;
        this.incidentRepository = incidentRepository;
        this.incidentEventRepository = incidentEventRepository;
        this.incidentTransactionRepository = incidentTransactionRepository;
    }

    public List<Incident> getIncidents() {
        incidentCorrelationService.correlate();
        return incidentRepository.findAllByOrderByLastDetectedAtDesc();
    }

    public Incident getIncident(Long id) {
        incidentCorrelationService.correlate();
        return incidentRepository.findById(id).orElseThrow(() -> new IncidentNotFoundException(id));
    }

    @Transactional
    public Incident updateStatus(Long id, String status) {
        if (!"OPEN".equals(status)
                && !"INVESTIGATING".equals(status)
                && !"RESOLVED".equals(status)) {
            throw new InvalidIncidentStatusException(
                    "status must be one of: OPEN, INVESTIGATING, RESOLVED.");
        }
        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        incident.updateStatus(status);
        return incident;
    }

    public IncidentTimelineData getTimeline(Long id) {
        incidentCorrelationService.correlate();
        Incident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        return new IncidentTimelineData(incident,
                incidentEventRepository.findAllForIncident(id),
                incidentTransactionRepository.findAllForIncident(id));
    }

    public record IncidentTimelineData(Incident incident, List<IncidentEvent> events,
                                       List<IncidentTransaction> transactions) {
    }

    public static class IncidentNotFoundException extends RuntimeException {
        public IncidentNotFoundException(Long id) {
            super("Incident not found: " + id);
        }
    }

    public static class InvalidIncidentStatusException extends RuntimeException {
        public InvalidIncidentStatusException(String message) {
            super(message);
        }
    }
}
