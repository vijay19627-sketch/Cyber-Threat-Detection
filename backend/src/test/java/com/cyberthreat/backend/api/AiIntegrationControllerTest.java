package com.cyberthreat.backend.api;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cyberthreat.backend.service.AiIntegrationException;
import com.cyberthreat.backend.service.AnalysisTargetNotFoundException;
import com.cyberthreat.backend.service.FraudAnalysisService;
import com.cyberthreat.backend.service.MuleAnalysisService;
import com.cyberthreat.backend.service.PythonAiClient;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest({FraudAnalysisController.class, MuleAnalysisController.class,
        PythonAiHealthController.class})
class AiIntegrationControllerTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @MockitoBean private FraudAnalysisService fraudAnalysisService;
    @MockitoBean private MuleAnalysisService muleAnalysisService;
    @MockitoBean private PythonAiClient pythonAiClient;

    @Test
    void fraudEndpointReturnsAnalysisResponse() throws Exception {
        FraudAnalysisRequest request = new FraudAnalysisRequest("TXN001", "ACC001",
                new BigDecimal("75000.00"), Instant.parse("2026-12-28T10:30:00Z"),
                "DEV101", "ACC002", "Chennai", 8);
        when(fraudAnalysisService.analyze(request)).thenReturn(new FraudAnalysisResponse(
                "TXN001", new BigDecimal("0.91"), "HIGH", List.of("Unusual amount")));

        mockMvc.perform(post("/api/v1/transactions/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsBytes(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transactionId").value("TXN001"))
                .andExpect(jsonPath("$.riskLevel").value("HIGH"))
                .andExpect(jsonPath("$.reasons[0]").value("Unusual amount"));
        verify(fraudAnalysisService).analyze(request);
    }

    @Test
    void muleEndpointReturnsPersistedAnalysisResponse() throws Exception {
        MuleAnalysisRequest request = new MuleAnalysisRequest("MULE001", "ACC001", List.of(
                new MuleAnalysisRequest.Transfer("TXN001", "ACC001", "ACC002",
                        new BigDecimal("75000.00"), Instant.parse("2026-12-28T10:30:00Z"))));
        when(muleAnalysisService.analyze(request)).thenReturn(new MuleAnalysisResponse("MULE001",
                List.of(new MuleAnalysisResponse.SuspiciousAccount("ACC002", "HIGH",
                        List.of("Multiple suspicious incoming transfers")))));

        mockMvc.perform(post("/api/v1/money-flows/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsBytes(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisId").value("MULE001"))
                .andExpect(jsonPath("$.suspiciousAccounts[0].accountId").value("ACC002"));
        verify(muleAnalysisService).analyze(request);
    }

    @Test
    void pythonHealthEndpointReturnsConnectivityResponse() throws Exception {
        when(pythonAiClient.health()).thenReturn(JsonNodeFactory.instance.objectNode()
                .put("status", "ok"));

        mockMvc.perform(get("/api/v1/ai/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.python.status").value("ok"));
    }

    @Test
    void unknownTransactionMapsToNotFound() throws Exception {
        when(fraudAnalysisService.analyze(org.mockito.ArgumentMatchers.any()))
                .thenThrow(new AnalysisTargetNotFoundException("Transaction not found: TXN404"));

        mockMvc.perform(post("/api/v1/transactions/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"transactionId\":\"TXN404\"}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Transaction not found: TXN404"));
    }

    @Test
    void unavailablePythonMapsToServiceUnavailable() throws Exception {
        when(pythonAiClient.health()).thenThrow(new AiIntegrationException(
                "Python AI service is unavailable or timed out.", true, new RuntimeException()));

        mockMvc.perform(get("/api/v1/ai/health"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("Python AI service is unavailable or timed out."));
    }

    @Test
    void malformedJsonMapsToBadRequest() throws Exception {
        mockMvc.perform(post("/api/v1/money-flows/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
    }

    @Test
    void persistenceErrorMapsToInternalServerError() throws Exception {
        when(muleAnalysisService.analyze(org.mockito.ArgumentMatchers.any()))
                .thenThrow(new DataAccessResourceFailureException("database unavailable"));

        mockMvc.perform(post("/api/v1/money-flows/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"analysisId\":\"MULE001\"}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error").value("Database persistence failed."));
    }
}
