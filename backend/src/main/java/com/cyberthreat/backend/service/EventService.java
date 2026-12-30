package com.cyberthreat.backend.service;

import com.cyberthreat.backend.api.EventRequest;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.EventGap;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.EventGapRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import java.util.List;
import java.util.Optional;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EventService {

    private final AccountRepository accountRepository;
    private final SecurityEventRepository securityEventRepository;
    private final EventGapRepository eventGapRepository;

    public EventService(AccountRepository accountRepository,
                        SecurityEventRepository securityEventRepository,
                        EventGapRepository eventGapRepository) {
        this.accountRepository = accountRepository;
        this.securityEventRepository = securityEventRepository;
        this.eventGapRepository = eventGapRepository;
    }

    @Transactional
    public SecurityEvent ingest(EventRequest request) {
        validate(request);

        Account account = accountRepository.findByAccountId(request.accountId())
                .orElseThrow(() -> new UnknownAccountException(request.accountId()));

        if (securityEventRepository.existsBySourceIdAndEventId(
                request.sourceId(), request.eventId())
                || securityEventRepository.existsBySourceIdAndSequenceNumber(
                request.sourceId(), request.sequenceNumber())) {
            throw new DuplicateEventException();
        }

        SecurityEvent event = new SecurityEvent(
                request.eventId(), account, request.sourceId(), request.sequenceNumber(),
                request.eventType(), request.occurredAt(), request.payload());
        SecurityEvent savedEvent;
        try {
            savedEvent = securityEventRepository.saveAndFlush(event);
        } catch (DataIntegrityViolationException exception) {
            // The unique constraints remain the final guard if concurrent requests race.
            throw new DuplicateEventException();
        }

        eventGapRepository.markRecovered(request.sourceId(), request.sequenceNumber());
        detectGapsAroundReceivedSequence(request.sourceId(), request.sequenceNumber());
        return savedEvent;
    }

    @Transactional(readOnly = true)
    public List<SecurityEvent> getEvents() {
        return securityEventRepository.findAllByOrderByReceivedAtDesc();
    }

    @Transactional(readOnly = true)
    public List<EventGap> getEventGaps() {
        return eventGapRepository.findAllByOrderByCreatedAtDesc();
    }

    private void detectGapsAroundReceivedSequence(String sourceId, long sequenceNumber) {
        Optional<Long> previousSequence = securityEventRepository
                .findNearestPreviousSequence(sourceId, sequenceNumber);
        previousSequence.ifPresent(previous ->
                insertDetectedGaps(sourceId, previous + 1, sequenceNumber));

        Optional<Long> nextSequence = securityEventRepository
                .findNearestNextSequence(sourceId, sequenceNumber);
        nextSequence.ifPresent(next -> insertDetectedGaps(sourceId, sequenceNumber + 1, next));
    }

    private void insertDetectedGaps(String sourceId, long firstMissing, long endExclusive) {
        for (long missingSequence = firstMissing; missingSequence < endExclusive; missingSequence++) {
            eventGapRepository.insertDetectedIfAbsent(sourceId, missingSequence);
        }
    }

    private void validate(EventRequest request) {
        if (request == null) {
            throw new InvalidEventRequestException("Request body is required.");
        }
        if (isBlank(request.eventId()) || request.eventId().length() > 128) {
            throw new InvalidEventRequestException("eventId is required and must be at most 128 characters.");
        }
        if (isBlank(request.accountId()) || request.accountId().length() > 64) {
            throw new InvalidEventRequestException("accountId is required and must be at most 64 characters.");
        }
        if (isBlank(request.sourceId()) || request.sourceId().length() > 128) {
            throw new InvalidEventRequestException("sourceId is required and must be at most 128 characters.");
        }
        if (request.sequenceNumber() == null) {
            throw new InvalidEventRequestException("sequenceNumber is required.");
        }
        if (isBlank(request.eventType()) || request.eventType().length() > 64) {
            throw new InvalidEventRequestException("eventType is required and must be at most 64 characters.");
        }
        if (request.occurredAt() == null) {
            throw new InvalidEventRequestException("occurredAt is required and must be an ISO-8601 timestamp.");
        }
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public static class InvalidEventRequestException extends RuntimeException {
        public InvalidEventRequestException(String message) {
            super(message);
        }
    }

    public static class UnknownAccountException extends RuntimeException {
        public UnknownAccountException(String accountId) {
            super("Account not found: " + accountId);
        }
    }

    public static class DuplicateEventException extends RuntimeException {
        public DuplicateEventException() {
            super("An event with this sourceId and eventId or sequenceNumber already exists.");
        }
    }
}
