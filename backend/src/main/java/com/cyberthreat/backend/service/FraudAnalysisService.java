package com.cyberthreat.backend.service;

import com.cyberthreat.backend.api.FraudAnalysisRequest;
import com.cyberthreat.backend.api.FraudAnalysisResponse;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class FraudAnalysisService {

    private final AccountRepository accountRepository;
    private final BankTransactionRepository transactionRepository;
    private final PythonAiClient pythonAiClient;
    private final ObjectMapper objectMapper;

    public FraudAnalysisService(AccountRepository accountRepository,
                                BankTransactionRepository transactionRepository,
                                PythonAiClient pythonAiClient,
                                ObjectMapper objectMapper) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
        this.pythonAiClient = pythonAiClient;
        this.objectMapper = objectMapper;
    }

    @Transactional(noRollbackFor = {AiIntegrationException.class,
            InvalidAiResponseException.class})
    public FraudAnalysisResponse analyze(FraudAnalysisRequest request) {
        validate(request);
        Account sourceAccount = accountRepository.findByAccountId(request.accountId())
                .orElseThrow(() -> new AnalysisTargetNotFoundException(
                        "Account not found: " + request.accountId()));
        Account destinationAccount = accountRepository.findByAccountId(request.destinationAccountId())
                .orElseThrow(() -> new AnalysisTargetNotFoundException(
                        "Account not found: " + request.destinationAccountId()));
        BankTransaction transaction = transactionRepository.findByTransactionId(request.transactionId())
                .orElseThrow(() -> new AnalysisTargetNotFoundException(
                        "Transaction not found: " + request.transactionId()));
        validateMatchesStoredTransaction(request, transaction, sourceAccount, destinationAccount);

        transaction.markAnalysisStarted();
        try {
            FraudAnalysisResponse response = pythonAiClient.analyzeFraud(request);
            RiskLevel riskLevel = validateResponse(response, request.transactionId());
            transaction.completeAnalysis(response.anomalyScore(), riskLevel,
                    objectMapper.valueToTree(response.reasons()));
            transactionRepository.save(transaction);
            return response;
        } catch (AiIntegrationException | InvalidAiResponseException exception) {
            transaction.markAnalysisFailed();
            transactionRepository.save(transaction);
            throw exception;
        } catch (DataAccessException exception) {
            throw exception;
        }
    }

    private void validate(FraudAnalysisRequest request) {
        if (request == null) {
            throw new InvalidAnalysisRequestException("Request body is required.");
        }
        requireText(request.transactionId(), "transactionId", 128);
        requireText(request.accountId(), "accountId", 64);
        requireText(request.destinationAccountId(), "destinationAccountId", 64);
        if (request.deviceId() != null && request.deviceId().length() > 128) {
            throw new InvalidAnalysisRequestException("deviceId must be at most 128 characters.");
        }
        if (request.location() != null && request.location().length() > 255) {
            throw new InvalidAnalysisRequestException("location must be at most 255 characters.");
        }
        if (request.amount() == null || request.amount().signum() <= 0
                || request.amount().precision() > 15 || request.amount().scale() > 2) {
            throw new InvalidAnalysisRequestException(
                    "amount must be positive and fit DECIMAL(15,2).");
        }
        if (request.timestamp() == null) {
            throw new InvalidAnalysisRequestException("timestamp is required.");
        }
        if (request.transactionFrequency1h() == null || request.transactionFrequency1h() < 0) {
            throw new InvalidAnalysisRequestException(
                    "transactionFrequency1h must be a non-negative integer.");
        }
    }

    private void validateMatchesStoredTransaction(FraudAnalysisRequest request,
                                                  BankTransaction transaction,
                                                  Account sourceAccount,
                                                  Account destinationAccount) {
        boolean matches = transaction.getAccount().getId().equals(sourceAccount.getId())
                && transaction.getDestinationAccount().getId().equals(destinationAccount.getId())
                && transaction.getAmount().compareTo(request.amount()) == 0
                && transaction.getTimestamp().truncatedTo(ChronoUnit.MILLIS)
                .equals(request.timestamp().truncatedTo(ChronoUnit.MILLIS))
                && Objects.equals(transaction.getDeviceId(), request.deviceId())
                && Objects.equals(transaction.getLocation(), request.location())
                && Objects.equals(transaction.getTransactionFrequency1h(),
                request.transactionFrequency1h());
        if (!matches) {
            throw new InvalidAnalysisRequestException(
                    "Transaction details do not match the stored transaction.");
        }
    }

    private RiskLevel validateResponse(FraudAnalysisResponse response, String transactionId) {
        if (response == null || !transactionId.equals(response.transactionId())
                || response.anomalyScore() == null
                || response.anomalyScore().compareTo(BigDecimal.ZERO) < 0
                || response.anomalyScore().compareTo(BigDecimal.ONE) > 0
                || response.anomalyScore().scale() > 4
                || response.reasons() == null
                || response.reasons().stream().anyMatch(reason -> reason == null || reason.isBlank())) {
            throw new InvalidAiResponseException(
                    "Python AI service returned invalid fraud analysis data.");
        }
        try {
            return RiskLevel.valueOf(response.riskLevel());
        } catch (IllegalArgumentException | NullPointerException exception) {
            throw new InvalidAiResponseException(
                    "Python AI service returned an unsupported riskLevel.");
        }
    }

    private void requireText(String value, String fieldName, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength) {
            throw new InvalidAnalysisRequestException(
                    fieldName + " is required and must be at most " + maxLength + " characters.");
        }
    }
}
