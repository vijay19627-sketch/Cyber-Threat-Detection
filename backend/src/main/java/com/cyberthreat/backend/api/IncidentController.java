package com.cyberthreat.backend.api;

import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.IncidentEvent;
import com.cyberthreat.backend.domain.IncidentTransaction;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.service.IncidentInvestigationService;
import com.cyberthreat.backend.service.IncidentInvestigationService.InvalidIncidentStatusException;
import com.cyberthreat.backend.service.IncidentInvestigationService.IncidentNotFoundException;
import com.fasterxml.jackson.databind.JsonNode;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/incidents")
public class IncidentController {

    private final IncidentInvestigationService incidentService;

    public IncidentController(IncidentInvestigationService incidentService) {
        this.incidentService = incidentService;
    }

    @GetMapping
    public List<IncidentResponse> getIncidents() {
        return incidentService.getIncidents().stream()
                .map(this::toIncidentResponse)
                .toList();
    }

    @GetMapping("/{id}")
    public IncidentResponse getIncident(@PathVariable Long id) {
        return toIncidentResponse(incidentService.getIncident(id));
    }

    @PatchMapping("/{id}/status")
    public IncidentResponse updateStatus(@PathVariable Long id,
                                         @RequestBody IncidentStatusRequest request) {
        String status = request == null ? null : request.status();
        return toIncidentResponse(incidentService.updateStatus(id, status));
    }

    @GetMapping("/{id}/timeline")
    public IncidentTimelineResponse getTimeline(@PathVariable Long id) {
        IncidentInvestigationService.IncidentTimelineData timeline = incidentService.getTimeline(id);
        List<TimelineEntry> entries = new ArrayList<>();
        for (IncidentEvent link : timeline.events()) {
            var event = link.getEvent();
            entries.add(new TimelineEntry(event.getOccurredAt(), "SECURITY_EVENT",
                    event.getEventId(), event.getAccount().getAccountId(), null,
                    event.getEventType(), event.getSourceId(), event.getSequenceNumber(),
                    null, null, null, event.getEventStatus()));
        }
        for (IncidentTransaction link : timeline.transactions()) {
            var transaction = link.getTransaction();
            entries.add(new TimelineEntry(transaction.getTimestamp(), "TRANSACTION",
                    transaction.getTransactionId(), transaction.getAccount().getAccountId(),
                    transaction.getDestinationAccount().getAccountId(), null, null, null,
                    transaction.getAmount(), transaction.getCurrency(),
                    transaction.getRiskLevel(), transaction.getStatus()));
        }
        entries.sort(Comparator.comparing(TimelineEntry::timestamp)
                .thenComparing(TimelineEntry::recordType)
                .thenComparing(TimelineEntry::recordId));
        return new IncidentTimelineResponse(timeline.incident().getId(),
                timeline.incident().getIncidentId(), entries);
    }

    @ExceptionHandler(IncidentNotFoundException.class)
    public ResponseEntity<IncidentError> handleIncidentNotFound(
            IncidentNotFoundException exception) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(new IncidentError(exception.getMessage()));
    }

    @ExceptionHandler(InvalidIncidentStatusException.class)
    public ResponseEntity<IncidentError> handleInvalidIncidentStatus(
            InvalidIncidentStatusException exception) {
        return ResponseEntity.badRequest().body(new IncidentError(exception.getMessage()));
    }

    private IncidentResponse toIncidentResponse(Incident incident) {
        return new IncidentResponse(incident.getId(), incident.getIncidentId(), incident.getTitle(),
                incident.getDescription(), incident.getSeverity(), incident.getStatus(),
                incident.getFirstDetectedAt(), incident.getLastDetectedAt(),
                incident.getInvestigationRecommendations());
    }

    public record IncidentResponse(
            Long id,
            String incidentId,
            String title,
            String description,
            RiskLevel severity,
            String status,
            Instant firstDetectedAt,
            Instant lastDetectedAt,
            JsonNode investigationRecommendations) {
    }

    public record IncidentTimelineResponse(
            Long id,
            String incidentId,
            List<TimelineEntry> entries) {
    }

    public record TimelineEntry(
            Instant timestamp,
            String recordType,
            String recordId,
            String accountId,
            String relatedAccountId,
            String eventType,
            String sourceId,
            Long sequenceNumber,
            BigDecimal amount,
            String currency,
            RiskLevel riskLevel,
            String status) {
    }

    public record IncidentError(String error) {
    }
}
