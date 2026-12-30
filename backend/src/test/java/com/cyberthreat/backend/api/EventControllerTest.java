package com.cyberthreat.backend.api;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cyberthreat.backend.service.EventService;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.EventGap;
import com.cyberthreat.backend.domain.EventGapStatus;
import com.cyberthreat.backend.domain.SecurityEvent;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(EventController.class)
class EventControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private EventService eventService;

    @Test
    void returnsConflictForDuplicateEvent() throws Exception {
        doThrow(new EventService.DuplicateEventException())
                .when(eventService).ingest(any(EventRequest.class));

        mockMvc.perform(post("/api/v1/events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "eventId": "event-1",
                                  "accountId": "ACC001",
                                  "sourceId": "source-1",
                                  "sequenceNumber": 1,
                                  "eventType": "LOGIN",
                                  "occurredAt": "2026-12-28T10:15:30Z"
                                }
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value(
                        "An event with this sourceId and eventId or sequenceNumber already exists."));
    }

    @Test
    void getEventsReturnsEmptyArrayWhenNoEventsExist() throws Exception {
        when(eventService.getEvents()).thenReturn(List.of());

        mockMvc.perform(get("/api/v1/events"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void getEventsReturnsEventFieldsWhenEventsExist() throws Exception {
        Account account = mock(Account.class);
        SecurityEvent event = mock(SecurityEvent.class);
        when(account.getAccountId()).thenReturn("ACC001");
        when(event.getId()).thenReturn(1L);
        when(event.getEventId()).thenReturn("EVT001");
        when(event.getAccount()).thenReturn(account);
        when(event.getSourceId()).thenReturn("source-1");
        when(event.getSequenceNumber()).thenReturn(4L);
        when(event.getEventType()).thenReturn("LOGIN");
        when(event.getOccurredAt()).thenReturn(Instant.parse("2026-12-28T10:15:30Z"));
        when(event.getReceivedAt()).thenReturn(Instant.parse("2026-12-28T10:15:31Z"));
        when(event.getEventStatus()).thenReturn("RECEIVED");
        when(eventService.getEvents()).thenReturn(List.of(event));

        mockMvc.perform(get("/api/v1/events"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].eventId").value("EVT001"))
                .andExpect(jsonPath("$[0].accountId").value("ACC001"))
                .andExpect(jsonPath("$[0].sourceId").value("source-1"))
                .andExpect(jsonPath("$[0].sequenceNumber").value(4))
                .andExpect(jsonPath("$[0].eventType").value("LOGIN"))
                .andExpect(jsonPath("$[0].occurredAt").value("2026-12-28T10:15:30Z"))
                .andExpect(jsonPath("$[0].receivedAt").value("2026-12-28T10:15:31Z"))
                .andExpect(jsonPath("$[0].eventStatus").value("RECEIVED"));
    }

    @Test
    void getEventGapsReturnsEmptyArrayWhenNoGapsExist() throws Exception {
        when(eventService.getEventGaps()).thenReturn(List.of());

        mockMvc.perform(get("/api/v1/events/gaps"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void getEventGapsReturnsGapFieldsWhenGapsExist() throws Exception {
        EventGap gap = mock(EventGap.class);
        when(gap.getId()).thenReturn(2L);
        when(gap.getSourceId()).thenReturn("source-2");
        when(gap.getMissingSequence()).thenReturn(8L);
        when(gap.getStatus()).thenReturn(EventGapStatus.RECOVERED);
        when(gap.getRecoveryAttempts()).thenReturn(1);
        when(gap.getCreatedAt()).thenReturn(Instant.parse("2026-12-28T10:10:00Z"));
        when(gap.getResolvedAt()).thenReturn(Instant.parse("2026-12-28T10:20:00Z"));
        when(eventService.getEventGaps()).thenReturn(List.of(gap));

        mockMvc.perform(get("/api/v1/events/gaps"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].sourceId").value("source-2"))
                .andExpect(jsonPath("$[0].missingSequence").value(8))
                .andExpect(jsonPath("$[0].status").value("RECOVERED"))
                .andExpect(jsonPath("$[0].recoveryAttempts").value(1))
                .andExpect(jsonPath("$[0].detectedAt").value("2026-12-28T10:10:00Z"))
                .andExpect(jsonPath("$[0].resolvedAt").value("2026-12-28T10:20:00Z"));
    }

    @Test
    void corsAllowsReactOriginAndGetPreflight() throws Exception {
        mockMvc.perform(options("/api/v1/events")
                        .header("Origin", "http://localhost:5173")
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "content-type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:5173"))
                .andExpect(header().string("Access-Control-Allow-Methods", containsString("GET")));
    }
}
