package com.cyberthreat.backend.service;

import com.cyberthreat.backend.api.MuleAnalysisRequest;
import com.cyberthreat.backend.api.MuleAnalysisResponse;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.domain.MuleAnalysisResult;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.MuleAnalysisResultRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.Set;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MuleAnalysisService {

    private final AccountRepository accountRepository;
    private final BankTransactionRepository transactionRepository;
    private final MuleAnalysisResultRepository resultRepository;
    private final PythonAiClient pythonAiClient;
    private final ObjectMapper objectMapper;

    public MuleAnalysisService(AccountRepository accountRepository,
                               BankTransactionRepository transactionRepository,
                               MuleAnalysisResultRepository resultRepository,
                               PythonAiClient pythonAiClient,
                               ObjectMapper objectMapper) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
        this.resultRepository = resultRepository;
        this.pythonAiClient = pythonAiClient;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public MuleAnalysisResponse analyze(MuleAnalysisRequest request) {
        validate(request);
        if (resultRepository.existsByAnalysisId(request.analysisId())) {
            throw new DuplicateMuleAnalysisException(request.analysisId());
        }

        Account sourceAccount = findAccount(request.sourceAccountId());
        Set<String> knownAccounts = new HashSet<>();
        knownAccounts.add(request.sourceAccountId());
        for (MuleAnalysisRequest.Transfer transfer : request.transfers()) {
            validateTransferAgainstDatabase(transfer, knownAccounts);
        }

        MuleAnalysisResponse response = pythonAiClient.analyzeMule(request);
        validateResponse(response, request.analysisId(), knownAccounts);
        JsonNode requestPayload = objectMapper.valueToTree(request);
        JsonNode responsePayload = objectMapper.valueToTree(response);
        JsonNode suspiciousAccounts = objectMapper.valueToTree(response.suspiciousAccounts());
        try {
            resultRepository.saveAndFlush(new MuleAnalysisResult(
                    request.analysisId(), sourceAccount, suspiciousAccounts,
                    requestPayload, responsePayload));
        } catch (DataIntegrityViolationException exception) {
            throw new DuplicateMuleAnalysisException(request.analysisId());
        }
        return response;
    }

    private void validate(MuleAnalysisRequest request) {
        if (request == null) {
            throw new InvalidAnalysisRequestException("Request body is required.");
        }
        requireText(request.analysisId(), "analysisId", 128);
        requireText(request.sourceAccountId(), "sourceAccountId", 64);
        if (request.transfers() == null || request.transfers().isEmpty()) {
            throw new InvalidAnalysisRequestException("transfers must contain at least one transfer.");
        }
        Set<String> transactionIds = new HashSet<>();
        for (MuleAnalysisRequest.Transfer transfer : request.transfers()) {
            if (transfer == null) {
                throw new InvalidAnalysisRequestException("transfers cannot contain null entries.");
            }
            requireText(transfer.transactionId(), "transfer.transactionId", 128);
            requireText(transfer.fromAccountId(), "transfer.fromAccountId", 64);
            requireText(transfer.toAccountId(), "transfer.toAccountId", 64);
            if (transfer.amount() == null || transfer.amount().signum() <= 0
                    || transfer.amount().precision() > 15 || transfer.amount().scale() > 2) {
                throw new InvalidAnalysisRequestException(
                        "transfer.amount must be positive and fit DECIMAL(15,2).");
            }
            if (transfer.timestamp() == null) {
                throw new InvalidAnalysisRequestException("transfer.timestamp is required.");
            }
            if (!transactionIds.add(transfer.transactionId())) {
                throw new InvalidAnalysisRequestException(
                        "A transaction can appear only once in transfers.");
            }
        }
    }

    private void validateTransferAgainstDatabase(MuleAnalysisRequest.Transfer transfer,
                                                 Set<String> knownAccounts) {
        Account fromAccount = findAccount(transfer.fromAccountId());
        Account toAccount = findAccount(transfer.toAccountId());
        knownAccounts.add(transfer.fromAccountId());
        knownAccounts.add(transfer.toAccountId());
        BankTransaction transaction = transactionRepository.findByTransactionId(
                        transfer.transactionId())
                .orElseThrow(() -> new AnalysisTargetNotFoundException(
                        "Transaction not found: " + transfer.transactionId()));
        boolean matches = transaction.getAccount().getId().equals(fromAccount.getId())
                && transaction.getDestinationAccount().getId().equals(toAccount.getId())
                && transaction.getAmount().compareTo(transfer.amount()) == 0
                && transaction.getTimestamp().truncatedTo(ChronoUnit.MILLIS)
                .equals(transfer.timestamp().truncatedTo(ChronoUnit.MILLIS));
        if (!matches) {
            throw new InvalidAnalysisRequestException("Transfer details do not match transaction: "
                    + transfer.transactionId());
        }
    }

    private void validateResponse(MuleAnalysisResponse response, String analysisId,
                                  Set<String> knownAccounts) {
        if (response == null || !analysisId.equals(response.analysisId())
                || response.suspiciousAccounts() == null) {
            throw new InvalidAiResponseException(
                    "Python AI service returned invalid MuleSignal analysis data.");
        }
        for (MuleAnalysisResponse.SuspiciousAccount suspiciousAccount
                : response.suspiciousAccounts()) {
            if (suspiciousAccount == null || suspiciousAccount.accountId() == null
                    || !knownAccounts.contains(suspiciousAccount.accountId())
                    || suspiciousAccount.reasons() == null
                    || suspiciousAccount.reasons().stream()
                    .anyMatch(reason -> reason == null || reason.isBlank())) {
                throw new InvalidAiResponseException(
                        "Python AI service returned invalid suspicious account data.");
            }
            try {
                RiskLevel.valueOf(suspiciousAccount.riskLevel());
            } catch (IllegalArgumentException | NullPointerException exception) {
                throw new InvalidAiResponseException(
                        "Python AI service returned an unsupported riskLevel.");
            }
        }
    }

    private Account findAccount(String accountId) {
        return accountRepository.findByAccountId(accountId)
                .orElseThrow(() -> new AnalysisTargetNotFoundException(
                        "Account not found: " + accountId));
    }

    private void requireText(String value, String fieldName, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength) {
            throw new InvalidAnalysisRequestException(
                    fieldName + " is required and must be at most " + maxLength + " characters.");
        }
    }
}
