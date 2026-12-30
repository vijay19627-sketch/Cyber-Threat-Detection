package com.cyberthreat.backend.api;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;

public record EventRequest(
        String eventId,
        String accountId,
        String sourceId,
        Long sequenceNumber,
        String eventType,
        Instant occurredAt,
        JsonNode payload) {
}
