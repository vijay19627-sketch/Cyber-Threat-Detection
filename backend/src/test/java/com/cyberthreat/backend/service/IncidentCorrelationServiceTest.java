package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.IncidentEventRepository;
import com.cyberthreat.backend.repository.IncidentRepository;
import com.cyberthreat.backend.repository.IncidentTransactionRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class IncidentCorrelationServiceTest {

    @Mock
    private BankTransactionRepository bankTransactionRepository;

    @Mock
    private SecurityEventRepository securityEventRepository;

    @Mock
    private IncidentRepository incidentRepository;

    @Mock
    private IncidentEventRepository incidentEventRepository;

    @Mock
    private IncidentTransactionRepository incidentTransactionRepository;

    @InjectMocks
    private IncidentCorrelationService incidentCorrelationService;

    @Test
    void createsHighIncidentFromRiskTransactionAndRelatedAccountEvent() {
        BankTransaction transaction = transaction(10L, 1L, 2L, RiskLevel.HIGH,
                "2026-12-28T10:00:00Z");
        SecurityEvent event = event(20L, 1L, "2026-12-28T10:15:00Z");
        when(bankTransactionRepository.findAllByOrderByTimestampAsc())
                .thenReturn(List.of(transaction));
        when(securityEventRepository.findAllByOrderByOccurredAtAsc()).thenReturn(List.of(event));
        when(incidentRepository.findByIncidentId("INC-TX-10")).thenReturn(Optional.empty());
        when(incidentRepository.saveAndFlush(any(Incident.class))).thenAnswer(invocation -> {
            Incident incident = invocation.getArgument(0);
            ReflectionTestUtils.setField(incident, "id", 30L);
            return incident;
        });
        when(incidentTransactionRepository.existsByIncident_IdAndTransaction_Id(30L, 10L))
                .thenReturn(false);
        when(incidentEventRepository.existsByIncident_IdAndEvent_Id(30L, 20L))
                .thenReturn(false);

        incidentCorrelationService.correlate();

        var captor = org.mockito.ArgumentCaptor.forClass(Incident.class);
        verify(incidentRepository).saveAndFlush(captor.capture());
        Incident incident = captor.getValue();
        assertEquals("INC-TX-10", incident.getIncidentId());
        assertEquals(RiskLevel.HIGH, incident.getSeverity());
        assertEquals(Instant.parse("2026-12-28T10:00:00Z"), incident.getFirstDetectedAt());
        assertEquals(Instant.parse("2026-12-28T10:15:00Z"), incident.getLastDetectedAt());
        verify(incidentTransactionRepository).insertLinkIfAbsent(30L, 10L);
        verify(incidentEventRepository).insertLinkIfAbsent(30L, 20L);
    }

    @Test
    void doesNotCreateIncidentWithoutRelatedSecurityEvent() {
        BankTransaction transaction = mock(BankTransaction.class);
        when(transaction.getId()).thenReturn(10L);
        when(transaction.getRiskLevel()).thenReturn(RiskLevel.HIGH);
        when(bankTransactionRepository.findAllByOrderByTimestampAsc())
                .thenReturn(List.of(transaction));
        when(securityEventRepository.findAllByOrderByOccurredAtAsc()).thenReturn(List.of());

        incidentCorrelationService.correlate();

        verify(incidentRepository, never()).saveAndFlush(any(Incident.class));
    }

    @Test
    void ignoresEventsWithUnrelatedAccountsOrOutsideTheTimeWindow() {
        BankTransaction transaction = transaction(10L, 1L, 2L, RiskLevel.HIGH,
                "2026-12-28T10:00:00Z");
        Account unrelatedAccount = mock(Account.class);
        when(unrelatedAccount.getId()).thenReturn(3L);
        SecurityEvent unrelatedAccountEvent = mock(SecurityEvent.class);
        when(unrelatedAccountEvent.getAccount()).thenReturn(unrelatedAccount);
        Account relatedAccount = mock(Account.class);
        when(relatedAccount.getId()).thenReturn(1L);
        SecurityEvent distantEvent = mock(SecurityEvent.class);
        when(distantEvent.getAccount()).thenReturn(relatedAccount);
        when(distantEvent.getOccurredAt()).thenReturn(Instant.parse("2026-12-28T12:00:00Z"));
        when(bankTransactionRepository.findAllByOrderByTimestampAsc())
                .thenReturn(List.of(transaction));
        when(securityEventRepository.findAllByOrderByOccurredAtAsc())
                .thenReturn(List.of(unrelatedAccountEvent, distantEvent));

        incidentCorrelationService.correlate();

        verify(incidentRepository, never()).saveAndFlush(any(Incident.class));
    }

    @Test
    void ignoresAnomalyWithoutRecordedRiskLevel() {
        BankTransaction transaction = mock(BankTransaction.class);
        when(bankTransactionRepository.findAllByOrderByTimestampAsc())
                .thenReturn(List.of(transaction));

        incidentCorrelationService.correlate();

        verify(securityEventRepository, never()).findAllByOrderByOccurredAtAsc();
        verify(incidentRepository, never()).saveAndFlush(any(Incident.class));
    }

    @Test
    void repeatedCorrelationKeepsSingleIncidentAndSinglePairOfLinks() {
        BankTransaction transaction = transaction(10L, 1L, 2L, RiskLevel.MEDIUM,
                "2026-12-28T10:00:00Z");
        SecurityEvent event = event(20L, 1L, "2026-12-28T10:15:00Z");
        when(bankTransactionRepository.findAllByOrderByTimestampAsc())
                .thenReturn(List.of(transaction));
        when(securityEventRepository.findAllByOrderByOccurredAtAsc()).thenReturn(List.of(event));
        AtomicReference<Incident> persistedIncident = new AtomicReference<>();
        when(incidentRepository.findByIncidentId("INC-TX-10"))
                .thenAnswer(invocation -> Optional.ofNullable(persistedIncident.get()));
        when(incidentRepository.saveAndFlush(any(Incident.class))).thenAnswer(invocation -> {
            Incident incident = invocation.getArgument(0);
            ReflectionTestUtils.setField(incident, "id", 30L);
            persistedIncident.set(incident);
            return incident;
        });
        Set<String> transactionLinks = new HashSet<>();
        Set<String> eventLinks = new HashSet<>();
        when(incidentTransactionRepository.existsByIncident_IdAndTransaction_Id(30L, 10L))
                .thenAnswer(invocation -> !transactionLinks.add("30:10"));
        when(incidentEventRepository.existsByIncident_IdAndEvent_Id(30L, 20L))
                .thenAnswer(invocation -> !eventLinks.add("30:20"));

        incidentCorrelationService.correlate();
        persistedIncident.get().updateStatus("INVESTIGATING");
        incidentCorrelationService.correlate();

        assertEquals("INVESTIGATING", persistedIncident.get().getStatus());
        verify(incidentRepository).saveAndFlush(any(Incident.class));
        verify(incidentTransactionRepository).insertLinkIfAbsent(30L, 10L);
        verify(incidentEventRepository).insertLinkIfAbsent(30L, 20L);
    }

    private BankTransaction transaction(Long id, Long accountId, Long destinationAccountId,
                                        RiskLevel riskLevel, String timestamp) {
        Account account = mock(Account.class);
        Account destinationAccount = mock(Account.class);
        when(account.getId()).thenReturn(accountId);
        when(destinationAccount.getId()).thenReturn(destinationAccountId);
        BankTransaction transaction = mock(BankTransaction.class);
        when(transaction.getId()).thenReturn(id);
        when(transaction.getAccount()).thenReturn(account);
        when(transaction.getDestinationAccount()).thenReturn(destinationAccount);
        when(transaction.getRiskLevel()).thenReturn(riskLevel);
        when(transaction.getTimestamp()).thenReturn(Instant.parse(timestamp));
        return transaction;
    }

    private SecurityEvent event(Long id, Long accountId, String occurredAt) {
        Account account = mock(Account.class);
        when(account.getId()).thenReturn(accountId);
        SecurityEvent event = mock(SecurityEvent.class);
        when(event.getId()).thenReturn(id);
        when(event.getAccount()).thenReturn(account);
        when(event.getOccurredAt()).thenReturn(Instant.parse(occurredAt));
        return event;
    }
}
