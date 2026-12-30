package com.cyberthreat.backend.api;

import java.math.BigDecimal;
import java.util.List;

public record FraudAnalysisResponse(
        String transactionId,
        BigDecimal anomalyScore,
        String riskLevel,
        List<String> reasons) {
}
