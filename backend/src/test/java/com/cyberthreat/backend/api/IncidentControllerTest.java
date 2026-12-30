package com.cyberthreat.backend.api;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.IncidentEvent;
import com.cyberthreat.backend.domain.IncidentTransaction;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.service.IncidentInvestigationService;
import com.cyberthreat.backend.service.IncidentInvestigationService.InvalidIncidentStatusException;
import com.cyberthreat.backend.service.IncidentInvestigationService.IncidentNotFoundException;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(IncidentController.class)
class IncidentControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private IncidentInvestigationService incidentService;

    @Test
    void getIncidentsReturnsEmptyArray() throws Exception {
        when(incidentService.getIncidents()).thenReturn(List.of());

        mockMvc.perform(get("/api/v1/incidents"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void getIncidentReturnsInvestigationSummary() throws Exception {
        Incident incident = mock(Incident.class);
        when(incidentService.getIncident(12L)).thenReturn(incident);
        when(incident.getId()).thenReturn(12L);
        when(incident.getIncidentId()).thenReturn("INC-TX-20");
        when(incident.getTitle()).thenReturn("Correlated transaction and security activity");
        when(incident.getDescription()).thenReturn("Review lead; not a fraud determination.");
        when(incident.getSeverity()).thenReturn(RiskLevel.HIGH);
        when(incident.getStatus()).thenReturn("OPEN");
        when(incident.getFirstDetectedAt()).thenReturn(Instant.parse("2026-12-28T10:00:00Z"));
        when(incident.getLastDetectedAt()).thenReturn(Instant.parse("2026-12-28T10:15:00Z"));

        mockMvc.perform(get("/api/v1/incidents/12"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.incidentId").value("INC-TX-20"))
                .andExpect(jsonPath("$.severity").value("HIGH"))
                .andExpect(jsonPath("$.status").value("OPEN"));
    }

    @Test
    void missingIncidentReturnsNotFound() throws Exception {
        when(incidentService.getIncident(999L)).thenThrow(new IncidentNotFoundException(999L));

        mockMvc.perform(get("/api/v1/incidents/999"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Incident not found: 999"));
    }

    @Test
    void patchIncidentStatusReturnsUpdatedIncident() throws Exception {
        Incident incident = incidentWithStatus("INVESTIGATING");
        when(incidentService.updateStatus(12L, "INVESTIGATING")).thenReturn(incident);

        mockMvc.perform(patch("/api/v1/incidents/12/status")
                        .contentType("application/json")
                        .content("{\"status\":\"INVESTIGATING\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("INVESTIGATING"))
                .andExpect(jsonPath("$.severity").value("HIGH"));
    }

    @Test
    void patchIncidentStatusReturnsBadRequestForUnsupportedStatus() throws Exception {
        when(incidentService.updateStatus(12L, "CLOSED"))
                .thenThrow(new InvalidIncidentStatusException(
                        "status must be one of: OPEN, INVESTIGATING, RESOLVED."));

        mockMvc.perform(patch("/api/v1/incidents/12/status")
                        .contentType("application/json")
                        .content("{\"status\":\"CLOSED\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(
                        "status must be one of: OPEN, INVESTIGATING, RESOLVED."));
    }

    @Test
    void patchIncidentStatusReturnsNotFoundForUnknownIncident() throws Exception {
        when(incidentService.updateStatus(999L, "RESOLVED"))
                .thenThrow(new IncidentNotFoundException(999L));

        mockMvc.perform(patch("/api/v1/incidents/999/status")
                        .contentType("application/json")
                        .content("{\"status\":\"RESOLVED\"}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Incident not found: 999"));
    }

    @Test
    void timelineIncludesEventsAndTransactionsInChronologicalOrder() throws Exception {
        Incident incident = mock(Incident.class);
        when(incident.getId()).thenReturn(12L);
        when(incident.getIncidentId()).thenReturn("INC-TX-20");

        Account eventAccount = mock(Account.class);
        when(eventAccount.getAccountId()).thenReturn("ACC001");
        SecurityEvent event = mock(SecurityEvent.class);
        when(event.getOccurredAt()).thenReturn(Instant.parse("2026-12-28T10:15:00Z"));
        when(event.getEventId()).thenReturn("EVT001");
        when(event.getAccount()).thenReturn(eventAccount);
        when(event.getEventType()).thenReturn("LOGIN");
        when(event.getSourceId()).thenReturn("source-1");
        when(event.getSequenceNumber()).thenReturn(5L);
        when(event.getEventStatus()).thenReturn("RECEIVED");

        Account sourceAccount = mock(Account.class);
        Account destinationAccount = mock(Account.class);
        when(sourceAccount.getAccountId()).thenReturn("ACC001");
        when(destinationAccount.getAccountId()).thenReturn("ACC002");
        BankTransaction transaction = mock(BankTransaction.class);
        when(transaction.getTimestamp()).thenReturn(Instant.parse("2026-12-28T10:10:00Z"));
        when(transaction.getTransactionId()).thenReturn("TXN001");
        when(transaction.getAccount()).thenReturn(sourceAccount);
        when(transaction.getDestinationAccount()).thenReturn(destinationAccount);
        when(transaction.getAmount()).thenReturn(new java.math.BigDecimal("125.00"));
        when(transaction.getCurrency()).thenReturn("USD");
        when(transaction.getRiskLevel()).thenReturn(RiskLevel.HIGH);
        when(transaction.getStatus()).thenReturn("COMPLETED");

        IncidentEvent eventLink = new IncidentEvent(incident, event);
        IncidentTransaction transactionLink = new IncidentTransaction(incident, transaction);
        when(incidentService.getTimeline(12L)).thenReturn(
                new IncidentInvestigationService.IncidentTimelineData(
                        incident, List.of(eventLink), List.of(transactionLink)));

        mockMvc.perform(get("/api/v1/incidents/12/timeline"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.incidentId").value("INC-TX-20"))
                .andExpect(jsonPath("$.entries[0].recordType").value("TRANSACTION"))
                .andExpect(jsonPath("$.entries[0].recordId").value("TXN001"))
                .andExpect(jsonPath("$.entries[1].recordType").value("SECURITY_EVENT"))
                .andExpect(jsonPath("$.entries[1].recordId").value("EVT001"));
    }

    private Incident incidentWithStatus(String status) {
        Incident incident = mock(Incident.class);
        when(incident.getId()).thenReturn(12L);
        when(incident.getIncidentId()).thenReturn("INC-TX-20");
        when(incident.getTitle()).thenReturn("Correlated transaction and security activity");
        when(incident.getDescription()).thenReturn("Review lead; not a fraud determination.");
        when(incident.getSeverity()).thenReturn(RiskLevel.HIGH);
        when(incident.getStatus()).thenReturn(status);
        when(incident.getFirstDetectedAt()).thenReturn(Instant.parse("2026-12-28T10:00:00Z"));
        when(incident.getLastDetectedAt()).thenReturn(Instant.parse("2026-12-28T10:15:00Z"));
        return incident;
    }
}
