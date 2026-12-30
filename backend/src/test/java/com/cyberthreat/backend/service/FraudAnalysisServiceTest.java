package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.api.FraudAnalysisRequest;
import com.cyberthreat.backend.api.FraudAnalysisResponse;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class FraudAnalysisServiceTest {

    private static final Instant TIME = Instant.parse("2026-12-28T10:30:00Z");

    @Mock private AccountRepository accountRepository;
    @Mock private BankTransactionRepository transactionRepository;
    @Mock private PythonAiClient pythonAiClient;

    private FraudAnalysisService service;
    private Account source;
    private Account destination;
    private BankTransaction transaction;
    private FraudAnalysisRequest request;

    @BeforeEach
    void setUp() {
        service = new FraudAnalysisService(accountRepository, transactionRepository,
                pythonAiClient, new ObjectMapper().findAndRegisterModules());
        source = mock(Account.class);
        destination = mock(Account.class);
        transaction = new BankTransaction("TXN001", source, destination,
                new BigDecimal("75.00"), "USD", TIME, null, "Chennai", 2);
        request = new FraudAnalysisRequest("TXN001", "ACC001", new BigDecimal("75.00"),
                TIME, null, "ACC002", "Chennai", 2);
    }

    @Test
    void successfulAnalysisPersistsPythonResultOnTransaction() {
        stubStoredTransaction();
        FraudAnalysisResponse response = new FraudAnalysisResponse("TXN001",
                new BigDecimal("0.9100"), "HIGH", List.of("Unusual amount"));
        when(pythonAiClient.analyzeFraud(request)).thenReturn(response);

        assertEquals(response, service.analyze(request));

        assertEquals("COMPLETED", transaction.getAnalysisStatus());
        assertEquals(new BigDecimal("0.9100"), transaction.getAnomalyScore());
        assertEquals(RiskLevel.HIGH, transaction.getRiskLevel());
        assertEquals("Unusual amount", transaction.getAnalysisReasons().get(0).asText());
        verify(transactionRepository).save(transaction);
    }

    @Test
    void pythonFailureMarksTransactionFailedAndDoesNotInventResult() {
        stubStoredTransaction();
        when(pythonAiClient.analyzeFraud(request)).thenThrow(
                new AiIntegrationException("Python unavailable", true, new RuntimeException()));

        assertThrows(AiIntegrationException.class, () -> service.analyze(request));

        assertEquals("FAILED", transaction.getAnalysisStatus());
        assertEquals(null, transaction.getAnomalyScore());
        assertEquals(null, transaction.getRiskLevel());
        assertEquals(null, transaction.getAnalysisReasons());
        verify(transactionRepository).save(transaction);
    }

    @Test
    void invalidPythonResponseMarksTransactionFailed() {
        stubStoredTransaction();
        when(pythonAiClient.analyzeFraud(request)).thenReturn(
                new FraudAnalysisResponse("OTHER", new BigDecimal("0.5"), "LOW", List.of()));

        assertThrows(InvalidAiResponseException.class, () -> service.analyze(request));

        assertEquals("FAILED", transaction.getAnalysisStatus());
        verify(transactionRepository).save(transaction);
    }

    @Test
    void unknownTransactionReturnsNotFoundBeforeCallingPython() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(source));
        when(accountRepository.findByAccountId("ACC002")).thenReturn(Optional.of(destination));
        when(transactionRepository.findByTransactionId("TXN001")).thenReturn(Optional.empty());

        assertThrows(AnalysisTargetNotFoundException.class, () -> service.analyze(request));

        verifyNoInteractions(pythonAiClient);
    }

    @Test
    void unknownAccountReturnsNotFoundBeforeCallingPython() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.empty());

        assertThrows(AnalysisTargetNotFoundException.class, () -> service.analyze(request));

        verifyNoInteractions(pythonAiClient);
    }

    @Test
    void invalidRequestIsRejectedBeforeRepositoryOrPythonAccess() {
        FraudAnalysisRequest invalid = new FraudAnalysisRequest("TXN001", "ACC001",
                BigDecimal.ZERO, TIME, null, "ACC002", "Chennai", 2);

        assertThrows(InvalidAnalysisRequestException.class, () -> service.analyze(invalid));

        verifyNoInteractions(accountRepository, transactionRepository, pythonAiClient);
    }

    private void stubStoredTransaction() {
        when(source.getId()).thenReturn(1L);
        when(destination.getId()).thenReturn(2L);
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(source));
        when(accountRepository.findByAccountId("ACC002")).thenReturn(Optional.of(destination));
        when(transactionRepository.findByTransactionId("TXN001"))
                .thenReturn(Optional.of(transaction));
    }
}
