package com.cyberthreat.backend.api;

import com.cyberthreat.backend.domain.EventGap;
import com.cyberthreat.backend.domain.EventGapStatus;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.service.EventService;
import com.cyberthreat.backend.service.EventService.DuplicateEventException;
import com.cyberthreat.backend.service.EventService.InvalidEventRequestException;
import com.cyberthreat.backend.service.EventService.UnknownAccountException;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/events")
public class EventController {

    private final EventService eventService;

    public EventController(EventService eventService) {
        this.eventService = eventService;
    }

    @PostMapping
    public ResponseEntity<EventResponse> ingest(@RequestBody EventRequest request) {
        SecurityEvent event = eventService.ingest(request);
        EventResponse response = new EventResponse(
                event.getId(), event.getEventId(), event.getAccount().getAccountId(),
                event.getSourceId(), event.getSequenceNumber(), event.getEventType(),
                event.getOccurredAt(), event.getReceivedAt(), event.getEventStatus());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping
    public List<EventResponse> getEvents() {
        return eventService.getEvents().stream()
                .map(this::toEventResponse)
                .toList();
    }

    @GetMapping("/gaps")
    public List<EventGapResponse> getEventGaps() {
        return eventService.getEventGaps().stream()
                .map(this::toEventGapResponse)
                .toList();
    }

    private EventResponse toEventResponse(SecurityEvent event) {
        return new EventResponse(
                event.getId(), event.getEventId(), event.getAccount().getAccountId(),
                event.getSourceId(), event.getSequenceNumber(), event.getEventType(),
                event.getOccurredAt(), event.getReceivedAt(), event.getEventStatus());
    }

    private EventGapResponse toEventGapResponse(EventGap gap) {
        return new EventGapResponse(
                gap.getId(), gap.getSourceId(), gap.getMissingSequence(), gap.getStatus(),
                gap.getRecoveryAttempts(), gap.getCreatedAt(), gap.getResolvedAt());
    }

    @ExceptionHandler(InvalidEventRequestException.class)
    public ResponseEntity<EventError> handleInvalidRequest(InvalidEventRequestException exception) {
        return error(HttpStatus.BAD_REQUEST, exception.getMessage());
    }

    @ExceptionHandler(UnknownAccountException.class)
    public ResponseEntity<EventError> handleUnknownAccount(UnknownAccountException exception) {
        return error(HttpStatus.NOT_FOUND, exception.getMessage());
    }

    @ExceptionHandler(DuplicateEventException.class)
    public ResponseEntity<EventError> handleDuplicate(DuplicateEventException exception) {
        return error(HttpStatus.CONFLICT, exception.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<EventError> handleUnreadableRequest() {
        return error(HttpStatus.BAD_REQUEST,
                "Request body is invalid JSON or contains an invalid field value.");
    }

    private ResponseEntity<EventError> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(new EventError(message));
    }

    public record EventResponse(
            Long id,
            String eventId,
            String accountId,
            String sourceId,
            Long sequenceNumber,
            String eventType,
            java.time.Instant occurredAt,
            java.time.Instant receivedAt,
            String eventStatus) {
    }

    public record EventError(String error) {
    }

    public record EventGapResponse(
            Long id,
            String sourceId,
            Long missingSequence,
            EventGapStatus status,
            Integer recoveryAttempts,
            Instant detectedAt,
            Instant resolvedAt) {
    }
}
