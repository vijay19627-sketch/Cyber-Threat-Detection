package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.repository.IncidentEventRepository;
import com.cyberthreat.backend.repository.IncidentRepository;
import com.cyberthreat.backend.repository.IncidentTransactionRepository;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class IncidentInvestigationServiceTest {

    @Mock
    private IncidentCorrelationService incidentCorrelationService;

    @Mock
    private IncidentRepository incidentRepository;

    @Mock
    private IncidentEventRepository incidentEventRepository;

    @Mock
    private IncidentTransactionRepository incidentTransactionRepository;

    @InjectMocks
    private IncidentInvestigationService incidentService;

    @Test
    void updatesIncidentStatusWithoutChangingSeverity() {
        Incident incident = incident();
        when(incidentRepository.findById(12L)).thenReturn(Optional.of(incident));

        Incident updated = incidentService.updateStatus(12L, "INVESTIGATING");

        assertEquals("INVESTIGATING", updated.getStatus());
        assertEquals(RiskLevel.HIGH, updated.getSeverity());
        verify(incidentRepository).findById(12L);
        verify(incidentCorrelationService, never()).correlate();
    }

    @Test
    void rejectsUnsupportedStatus() {
        assertThrows(IncidentInvestigationService.InvalidIncidentStatusException.class,
                () -> incidentService.updateStatus(12L, "CLOSED"));

        verify(incidentRepository, never()).findById(12L);
    }

    @Test
    void reportsMissingIncidentWhenUpdatingStatus() {
        when(incidentRepository.findById(999L)).thenReturn(Optional.empty());

        IncidentInvestigationService.IncidentNotFoundException exception = assertThrows(
                IncidentInvestigationService.IncidentNotFoundException.class,
                () -> incidentService.updateStatus(999L, "RESOLVED"));

        assertEquals("Incident not found: 999", exception.getMessage());
    }

    private Incident incident() {
        return new Incident("INC-TX-12", "Title", "Description", RiskLevel.HIGH,
                Instant.parse("2026-12-28T10:00:00Z"),
                Instant.parse("2026-12-28T10:15:00Z"),
                JsonNodeFactory.instance.arrayNode());
    }
}
