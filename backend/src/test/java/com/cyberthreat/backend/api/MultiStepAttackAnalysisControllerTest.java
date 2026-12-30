package com.cyberthreat.backend.api;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cyberthreat.backend.service.AttackAccountNotFoundException;
import com.cyberthreat.backend.service.DuplicateAttackAnalysisException;
import com.cyberthreat.backend.service.MultiStepAttackAnalysisService;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(MultiStepAttackAnalysisController.class)
class MultiStepAttackAnalysisControllerTest {

    @Autowired private MockMvc mockMvc;
    @MockitoBean private MultiStepAttackAnalysisService service;

    @Test
    void validAnalysisReturnsResult() throws Exception {
        Instant created = Instant.parse("2026-12-29T12:00:00Z");
        when(service.analyze(any())).thenReturn(new MultiStepAttackAnalysisResponse(
                "AN-001", "ACC001", Instant.parse("2026-12-29T10:00:00Z"),
                Instant.parse("2026-12-29T13:00:00Z"), "INCOMPLETE", "MEDIUM",
                new java.math.BigDecimal("50000.00"), List.of("ACC001"), List.of(),
                List.of("TRANSACTION"), List.of("Sequence incomplete."), List.of(), created));

        mockMvc.perform(post("/api/v1/attacks/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"analysisId":"AN-001","accountId":"ACC001",
                                 "startTime":"2026-12-29T10:00:00Z",
                                 "endTime":"2026-12-29T13:00:00Z"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sequenceStatus").value("INCOMPLETE"))
                .andExpect(jsonPath("$.riskLevel").value("MEDIUM"))
                .andExpect(jsonPath("$.missingEvidence[0]").value("TRANSACTION"));
    }

    @Test
    void missingAccountReturnsNotFound() throws Exception {
        when(service.analyze(any())).thenThrow(new AttackAccountNotFoundException("ACC404"));

        mockMvc.perform(post("/api/v1/attacks/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"analysisId":"AN-001","accountId":"ACC404",
                                 "startTime":"2026-12-29T10:00:00Z",
                                 "endTime":"2026-12-29T13:00:00Z"}
                                """))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Account not found: ACC404"));
    }

    @Test
    void duplicateAnalysisIdReturnsConflict() throws Exception {
        when(service.analyze(any())).thenThrow(new DuplicateAttackAnalysisException("AN-001"));

        mockMvc.perform(post("/api/v1/attacks/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"analysisId":"AN-001","accountId":"ACC001",
                                 "startTime":"2026-12-29T10:00:00Z",
                                 "endTime":"2026-12-29T13:00:00Z"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("Attack analysis ID already exists: AN-001"));
    }
}
