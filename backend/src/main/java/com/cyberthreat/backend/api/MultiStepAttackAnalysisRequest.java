package com.cyberthreat.backend.api;

import java.time.Instant;

public record MultiStepAttackAnalysisRequest(
        String analysisId,
        String accountId,
        Instant startTime,
        Instant endTime) {
}
