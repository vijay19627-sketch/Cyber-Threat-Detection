package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.api.MultiStepAttackAnalysisRequest;
import com.cyberthreat.backend.api.MultiStepAttackAnalysisResponse;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.MultiStepAttackResult;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.MultiStepAttackResultRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class MultiStepAttackAnalysisServiceTest {

    private static final Instant START = Instant.parse("2026-12-29T10:00:00Z");
    private static final Instant END = Instant.parse("2026-12-29T16:00:00Z");

    @Mock private AccountRepository accountRepository;
    @Mock private SecurityEventRepository eventRepository;
    @Mock private BankTransactionRepository transactionRepository;
    @Mock private MultiStepAttackResultRepository resultRepository;

    private MultiStepAttackAnalysisService service;
    private Account account;
    private Account destination;
    private MultiStepAttackAnalysisRequest request;

    @BeforeEach
    void setUp() {
        service = new MultiStepAttackAnalysisService(accountRepository, eventRepository,
                transactionRepository, resultRepository,
                new ObjectMapper().findAndRegisterModules(), Duration.ofHours(1),
                new BigDecimal("50000.00"));
        account = mock(Account.class);
        destination = mock(Account.class);
        request = new MultiStepAttackAnalysisRequest("AN-001", "ACC001", START, END);
    }

    @Test
    void completeUnknownDeviceSequenceIsHighRiskAndChronological() {
        SecurityEvent login = event("E1", "LOGIN", START.plusSeconds(30),
                "{\"deviceId\":\"DEV-NEW\",\"deviceKnown\":false}");
        SecurityEvent reset = event("E2", "PASSWORD_RESET", START.plusSeconds(60), "{}");
        SecurityEvent beneficiary = event("E3", "BENEFICIARY_ADDED", START.plusSeconds(90),
                "{\"relatedAccountId\":\"ACC002\"}");
        when(eventRepository.findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
                "ACC001", START, END)).thenReturn(List.of(beneficiary, login, reset));
        when(destination.getAccountId()).thenReturn("ACC002");
        BankTransaction transaction = transaction(START.plusSeconds(120), new BigDecimal("75000.00"));
        when(destination.getAccountId()).thenReturn("ACC002");
        stubContext(List.of(beneficiary, login, reset), List.of(transaction));

        MultiStepAttackAnalysisResponse response = service.analyze(request);

        assertEquals("COMPLETE", response.sequenceStatus());
        assertEquals("HIGH", response.riskLevel());
        assertEquals(List.of("ACC001", "ACC002"), response.involvedAccounts());
        assertEquals(3, response.correlatedEvents().size());
        assertEquals(4, response.timeline().size());
        assertEquals("E1", response.timeline().get(0).recordId());
        assertEquals("TX-1", response.timeline().get(3).recordId());
        assertEquals(List.of(), response.missingEvidence());
        ArgumentCaptor<MultiStepAttackResult> captor = ArgumentCaptor.forClass(MultiStepAttackResult.class);
        verify(resultRepository).saveAndFlush(captor.capture());
        assertEquals("COMPLETE", captor.getValue().getSequenceStatus());
        assertEquals("ACC001", captor.getValue().getAccount().getAccountId());
    }

    @Test
    void threeEventsWithoutTransactionAreIncompleteAndMediumRisk() {
        stubContext(List.of(
                event("E1", "LOGIN", START.plusSeconds(1), "{\"deviceKnown\":true}"),
                event("E2", "PASSWORD_RESET", START.plusSeconds(2), "{}"),
                event("E3", "BENEFICIARY_ADDED", START.plusSeconds(3), "{}")), List.of());

        MultiStepAttackAnalysisResponse response = service.analyze(request);

        assertEquals("INCOMPLETE", response.sequenceStatus());
        assertEquals("MEDIUM", response.riskLevel());
        assertEquals(List.of("TRANSACTION"), response.missingEvidence());
        verify(resultRepository).saveAndFlush(any(MultiStepAttackResult.class));
    }

    @Test
    void normalLoginOnlyDoesNotBecomeAnAttackSequence() {
        stubContext(List.of(event("E1", "LOGIN", START.plusSeconds(1),
                "{\"deviceKnown\":true}")), List.of());

        MultiStepAttackAnalysisResponse response = service.analyze(request);

        assertEquals("NO_SEQUENCE", response.sequenceStatus());
        assertEquals("LOW", response.riskLevel());
        assertEquals(1, response.timeline().size());
        assertEquals("E1", response.timeline().getFirst().recordId());
    }

    @Test
    void accountScopedQueriesPreventCrossAccountCorrelation() {
        stubContext(List.of(event("E1", "LOGIN", START.plusSeconds(1), "{}")), List.of());

        MultiStepAttackAnalysisResponse response = service.analyze(request);

        assertEquals(List.of("ACC001"), response.involvedAccounts());
        assertEquals(1, response.correlatedEvents().size());
        verify(eventRepository).findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
                "ACC001", START, END);
    }

    @Test
    void eventsOutsideCorrelationWindowDoNotFormASequence() {
        stubContext(List.of(
                event("E1", "LOGIN", START.plusSeconds(1), "{}"),
                event("E2", "PASSWORD_RESET", START.plus(Duration.ofHours(2)), "{}"),
                event("E3", "BENEFICIARY_ADDED", START.plus(Duration.ofHours(4)), "{}")), List.of());

        MultiStepAttackAnalysisResponse response = service.analyze(request);

        assertEquals("NO_SEQUENCE", response.sequenceStatus());
        assertEquals("LOW", response.riskLevel());
        assertEquals(1, response.correlatedEvents().size());
    }

    @Test
    void duplicateAnalysisIdReturnsConflictBeforeReadingEvidence() {
        when(resultRepository.existsByAnalysisId("AN-001")).thenReturn(true);

        assertThrows(DuplicateAttackAnalysisException.class, () -> service.analyze(request));

        verify(accountRepository, never()).findByAccountId("ACC001");
        verify(eventRepository, never()).findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
                "ACC001", START, END);
    }

    @Test
    void missingAccountReturnsNotFound() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.empty());

        assertThrows(AttackAccountNotFoundException.class, () -> service.analyze(request));
    }

    @Test
    void invalidRangeIsRejected() {
        MultiStepAttackAnalysisRequest invalid = new MultiStepAttackAnalysisRequest(
                "AN-001", "ACC001", END, START);

        assertThrows(InvalidAttackAnalysisRequestException.class, () -> service.analyze(invalid));

        verify(resultRepository, never()).existsByAnalysisId("AN-001");
    }

    private SecurityEvent event(String id, String type, Instant timestamp, String payload) {
        try {
            return new SecurityEvent(id, account, "source-1", (long) id.charAt(1), type,
                    timestamp, new ObjectMapper().readTree(payload));
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    private BankTransaction transaction(Instant timestamp, BigDecimal amount) {
        return new BankTransaction("TX-1", account, destination, amount, "USD", timestamp,
                null, null, 1);
    }

    private void stubContext(List<SecurityEvent> events, List<BankTransaction> transactions) {
        when(account.getAccountId()).thenReturn("ACC001");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(eventRepository.findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
                "ACC001", START, END)).thenReturn(events);
        when(transactionRepository.findAllByAccount_AccountIdAndTimestampBetweenOrderByTimestampAsc(
                "ACC001", START, END)).thenReturn(transactions);
    }
}
