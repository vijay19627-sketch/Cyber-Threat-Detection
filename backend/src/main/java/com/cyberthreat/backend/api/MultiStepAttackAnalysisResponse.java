package com.cyberthreat.backend.api;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

public record MultiStepAttackAnalysisResponse(
        String analysisId,
        String accountId,
        Instant startTime,
        Instant endTime,
        String sequenceStatus,
        String riskLevel,
        BigDecimal highValueThreshold,
        List<String> involvedAccounts,
        List<CorrelatedEvent> correlatedEvents,
        List<String> missingEvidence,
        List<String> detectionReasons,
        List<TimelineEntry> timeline,
        Instant createdAt) {

    public record CorrelatedEvent(
            String eventId,
            String accountId,
            String eventType,
            Instant timestamp,
            String deviceId,
            Boolean unknownDevice) {
    }

    public record TimelineEntry(
            Instant timestamp,
            String recordType,
            String recordId,
            String accountId,
            String eventType,
            String deviceId,
            Boolean unknownDevice,
            BigDecimal amount,
            String relatedAccountId) {
    }
}
