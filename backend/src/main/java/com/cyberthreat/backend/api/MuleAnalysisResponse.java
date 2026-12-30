package com.cyberthreat.backend.api;

import java.util.List;

public record MuleAnalysisResponse(
        String analysisId,
        List<SuspiciousAccount> suspiciousAccounts) {

    public record SuspiciousAccount(
            String accountId,
            String riskLevel,
            List<String> reasons) {
    }
}
