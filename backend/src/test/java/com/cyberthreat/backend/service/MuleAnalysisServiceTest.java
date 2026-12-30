package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.api.MuleAnalysisRequest;
import com.cyberthreat.backend.api.MuleAnalysisResponse;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.MuleAnalysisResult;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.MuleAnalysisResultRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.dao.DataAccessResourceFailureException;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class MuleAnalysisServiceTest {

    private static final Instant TIME = Instant.parse("2026-12-28T10:30:00Z");

    @Mock private AccountRepository accountRepository;
    @Mock private BankTransactionRepository transactionRepository;
    @Mock private MuleAnalysisResultRepository resultRepository;
    @Mock private PythonAiClient pythonAiClient;

    private MuleAnalysisService service;
    private MuleAnalysisRequest request;
    private Account source;
    private Account destination;

    @BeforeEach
    void setUp() {
        service = new MuleAnalysisService(accountRepository, transactionRepository,
                resultRepository, pythonAiClient, new ObjectMapper().findAndRegisterModules());
        request = new MuleAnalysisRequest("MULE001", "ACC001", List.of(
                new MuleAnalysisRequest.Transfer("TXN001", "ACC001", "ACC002",
                        new BigDecimal("75.00"), TIME)));
    }

    @Test
    void successfulAnalysisPersistsRequestAndResponse() {
        stubAccountIds();
        when(source.getAccountId()).thenReturn("ACC001");
        MuleAnalysisResponse response = new MuleAnalysisResponse("MULE001", List.of(
                new MuleAnalysisResponse.SuspiciousAccount("ACC002", "HIGH",
                        List.of("Multiple suspicious incoming transfers"))));
        when(pythonAiClient.analyzeMule(request)).thenReturn(response);

        assertEquals(response, service.analyze(request));

        ArgumentCaptor<MuleAnalysisResult> saved = ArgumentCaptor.forClass(MuleAnalysisResult.class);
        verify(resultRepository).saveAndFlush(saved.capture());
        assertEquals("MULE001", saved.getValue().getAnalysisId());
        assertEquals("ACC001", saved.getValue().getSourceAccountId());
        assertEquals("ACC002", saved.getValue().getSuspiciousAccounts().get(0).get("accountId").asText());
        assertEquals("TXN001", saved.getValue().getRequestPayload().get("transfers").get(0)
                .get("transactionId").asText());
        assertEquals("MULE001", saved.getValue().getResponsePayload().get("analysisId").asText());
    }

    @Test
    void duplicateAnalysisIdReturnsConflictWithoutCallingPython() {
        when(resultRepository.existsByAnalysisId("MULE001")).thenReturn(true);

        assertThrows(DuplicateMuleAnalysisException.class, () -> service.analyze(request));

        verify(pythonAiClient, never()).analyzeMule(request);
        verify(resultRepository, never()).saveAndFlush(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void pythonFailureDoesNotPersistAnInventedResult() {
        stubAccountIds();
        when(pythonAiClient.analyzeMule(request)).thenThrow(
                new AiIntegrationException("Python unavailable", true, new RuntimeException()));

        assertThrows(AiIntegrationException.class, () -> service.analyze(request));

        verify(resultRepository, never()).saveAndFlush(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void unknownTransactionIsRejectedBeforeCallingPython() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(mock(Account.class)));
        when(accountRepository.findByAccountId("ACC002")).thenReturn(Optional.of(mock(Account.class)));
        when(transactionRepository.findByTransactionId("TXN001")).thenReturn(Optional.empty());

        assertThrows(AnalysisTargetNotFoundException.class, () -> service.analyze(request));

        verify(pythonAiClient, never()).analyzeMule(request);
    }

    @Test
    void unknownSourceAccountReturnsNotFoundBeforeCallingPython() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.empty());

        assertThrows(AnalysisTargetNotFoundException.class, () -> service.analyze(request));

        verify(pythonAiClient, never()).analyzeMule(request);
    }

    @Test
    void persistenceFailurePropagatesWithoutReportingSuccess() {
        stubAccountIds();
        MuleAnalysisResponse response = new MuleAnalysisResponse("MULE001", List.of());
        when(pythonAiClient.analyzeMule(request)).thenReturn(response);
        when(resultRepository.saveAndFlush(org.mockito.ArgumentMatchers.any()))
                .thenThrow(new DataAccessResourceFailureException("database unavailable"));

        assertThrows(DataAccessResourceFailureException.class, () -> service.analyze(request));
    }

    @Test
    void malformedTransferIsRejected() {
        MuleAnalysisRequest invalid = new MuleAnalysisRequest("MULE001", "ACC001", List.of());

        assertThrows(InvalidAnalysisRequestException.class, () -> service.analyze(invalid));

        verify(resultRepository, never()).existsByAnalysisId("MULE001");
        verify(pythonAiClient, never()).analyzeMule(invalid);
    }

    private Account account(String id, long databaseId) {
        Account account = mock(Account.class);
        when(account.getId()).thenReturn(databaseId);
        return account;
    }

    private void stubAccountIds() {
        source = account("ACC001", 1L);
        destination = account("ACC002", 2L);
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(source));
        when(accountRepository.findByAccountId("ACC002")).thenReturn(Optional.of(destination));
        when(transactionRepository.findByTransactionId("TXN001")).thenReturn(Optional.of(
                new BankTransaction("TXN001", source, destination,
                        new BigDecimal("75.00"), "USD", TIME, null, null, 1)));
    }
}
