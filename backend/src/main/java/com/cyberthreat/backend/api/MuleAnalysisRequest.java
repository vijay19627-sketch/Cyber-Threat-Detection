package com.cyberthreat.backend.api;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

public record MuleAnalysisRequest(
        String analysisId,
        String sourceAccountId,
        List<Transfer> transfers) {

    public record Transfer(
            String transactionId,
            String fromAccountId,
            String toAccountId,
            BigDecimal amount,
            Instant timestamp) {
    }
}
