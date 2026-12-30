package com.cyberthreat.backend.api;

import java.math.BigDecimal;
import java.time.Instant;

public record FraudAnalysisRequest(
        String transactionId,
        String accountId,
        BigDecimal amount,
        Instant timestamp,
        String deviceId,
        String destinationAccountId,
        String location,
        Integer transactionFrequency1h) {
}
