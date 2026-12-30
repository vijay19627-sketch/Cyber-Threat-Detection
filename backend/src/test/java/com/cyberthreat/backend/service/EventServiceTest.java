package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.cyberthreat.backend.api.EventRequest;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.EventGapRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;

@ExtendWith(MockitoExtension.class)
class EventServiceTest {

    @Mock
    private AccountRepository accountRepository;

    @Mock
    private SecurityEventRepository securityEventRepository;

    @Mock
    private EventGapRepository eventGapRepository;

    @InjectMocks
    private EventService eventService;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void savesEventForExistingAccount() throws Exception {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        JsonNode payload = objectMapper.readTree("{\"action\":\"login\"}");
        EventRequest request = request(payload);

        SecurityEvent saved = eventService.ingest(request);

        assertEquals("event-1", saved.getEventId());
        assertEquals(account, saved.getAccount());
        assertEquals(payload, saved.getPayload());
        verify(securityEventRepository).saveAndFlush(any(SecurityEvent.class));
    }

    @Test
    void rejectsUnknownAccountWithoutSaving() {
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.empty());

        EventService.UnknownAccountException exception = assertThrows(
                EventService.UnknownAccountException.class,
                () -> eventService.ingest(request(null)));

        assertEquals("Account not found: ACC001", exception.getMessage());
        verify(securityEventRepository, never()).saveAndFlush(any(SecurityEvent.class));
    }

    @Test
    void rejectsDuplicateSourceAndEventId() {
        when(accountRepository.findByAccountId("ACC001"))
                .thenReturn(Optional.of(new Account("ACC001", "ACTIVE")));
        when(securityEventRepository.existsBySourceIdAndEventId("source-1", "event-1"))
                .thenReturn(true);

        assertThrows(EventService.DuplicateEventException.class,
                () -> eventService.ingest(request(null)));

        verify(securityEventRepository, never()).saveAndFlush(any(SecurityEvent.class));
    }

    @Test
    void sequentialEventsDoNotCreateGaps() {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestPreviousSequence("source-1", 2L))
                .thenReturn(Optional.of(1L));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 3L))
                .thenReturn(Optional.of(2L));
        when(securityEventRepository.findNearestNextSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 2L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 3L))
                .thenReturn(Optional.empty());

        eventService.ingest(request("event-1", "source-1", 1L));
        eventService.ingest(request("event-2", "source-1", 2L));
        eventService.ingest(request("event-3", "source-1", 3L));

        verify(eventGapRepository, never()).insertDetectedIfAbsent(any(), any());
    }

    @Test
    void recordsEachSkippedSequence() {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestPreviousSequence("source-1", 2L))
                .thenReturn(Optional.of(1L));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 4L))
                .thenReturn(Optional.of(2L));
        when(securityEventRepository.findNearestNextSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 2L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 4L))
                .thenReturn(Optional.empty());

        eventService.ingest(request("event-1", "source-1", 1L));
        eventService.ingest(request("event-2", "source-1", 2L));
        eventService.ingest(request("event-4", "source-1", 4L));

        verify(eventGapRepository).insertDetectedIfAbsent("source-1", 3L);
    }

    @Test
    void lateArrivalRecoversExistingGap() {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestPreviousSequence("source-1", 2L))
                .thenReturn(Optional.of(1L));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 4L))
                .thenReturn(Optional.of(2L));
        when(securityEventRepository.findNearestPreviousSequence("source-1", 3L))
                .thenReturn(Optional.of(2L));
        when(securityEventRepository.findNearestNextSequence("source-1", 1L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 2L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 4L))
                .thenReturn(Optional.empty());
        when(securityEventRepository.findNearestNextSequence("source-1", 3L))
                .thenReturn(Optional.of(4L));

        eventService.ingest(request("event-1", "source-1", 1L));
        eventService.ingest(request("event-2", "source-1", 2L));
        eventService.ingest(request("event-4", "source-1", 4L));
        eventService.ingest(request("event-3", "source-1", 3L));

        verify(eventGapRepository).markRecovered("source-1", 3L);
    }

    @Test
    void firstObservedSequenceDoesNotCreateEarlierGaps() {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        eventService.ingest(request("event-5", "source-1", 5L));

        verify(eventGapRepository, never()).insertDetectedIfAbsent(any(), any());
    }

    @Test
    void doesNotMixSequencesFromDifferentSources() {
        Account account = new Account("ACC001", "ACTIVE");
        when(accountRepository.findByAccountId("ACC001")).thenReturn(Optional.of(account));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        eventService.ingest(request("source-a-event-1", "source-a", 1L));
        eventService.ingest(request("source-b-event-4", "source-b", 4L));

        verify(securityEventRepository).findNearestPreviousSequence("source-b", 4L);
        verify(eventGapRepository, never()).insertDetectedIfAbsent(any(), any());
    }

    @Test
    void rejectsDuplicateSourceAndSequenceNumber() {
        when(accountRepository.findByAccountId("ACC001"))
                .thenReturn(Optional.of(new Account("ACC001", "ACTIVE")));
        when(securityEventRepository.existsBySourceIdAndEventId("source-1", "event-1"))
                .thenReturn(false);
        when(securityEventRepository.existsBySourceIdAndSequenceNumber("source-1", 1L))
                .thenReturn(true);

        assertThrows(EventService.DuplicateEventException.class,
                () -> eventService.ingest(request(null)));

        verify(securityEventRepository, never()).saveAndFlush(any(SecurityEvent.class));
    }

    @Test
    void rejectsMissingRequiredFields() {
        EventRequest invalidRequest = new EventRequest(
                "event-1", "ACC001", "source-1", null, "LOGIN",
                Instant.parse("2026-12-28T10:15:30Z"), null);

        EventService.InvalidEventRequestException exception = assertThrows(
                EventService.InvalidEventRequestException.class,
                () -> eventService.ingest(invalidRequest));

        assertEquals("sequenceNumber is required.", exception.getMessage());
        verify(accountRepository, never()).findByAccountId(any());
    }

    @Test
    void convertsConcurrentUniqueConstraintViolationToDuplicateError() {
        when(accountRepository.findByAccountId("ACC001"))
                .thenReturn(Optional.of(new Account("ACC001", "ACTIVE")));
        when(securityEventRepository.saveAndFlush(any(SecurityEvent.class)))
                .thenThrow(new DataIntegrityViolationException("unique constraint"));

        assertThrows(EventService.DuplicateEventException.class,
                () -> eventService.ingest(request("event-1", "source-1", 1L)));
    }

    private EventRequest request(JsonNode payload) {
        return new EventRequest("event-1", "ACC001", "source-1", 1L, "LOGIN",
                Instant.parse("2026-12-28T10:15:30Z"), payload);
    }

    private EventRequest request(String eventId, String sourceId, Long sequenceNumber) {
        return new EventRequest(eventId, "ACC001", sourceId, sequenceNumber, "LOGIN",
                Instant.parse("2026-12-28T10:15:30Z"), null);
    }
}
