package com.cyberthreat.backend.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.cyberthreat.backend.api.FraudAnalysisRequest;
import com.cyberthreat.backend.api.FraudAnalysisResponse;
import com.cyberthreat.backend.api.MuleAnalysisRequest;
import com.cyberthreat.backend.api.MuleAnalysisResponse;
import java.math.BigDecimal;
import java.time.Instant;
import java.io.IOException;
import java.util.List;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.web.client.ResourceAccessException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class PythonAiClientTest {

    private MockRestServiceServer server;
    private PythonAiClient client;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper().findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        RestClient.Builder builder = RestClient.builder().messageConverters(converters -> {
            converters.clear();
            converters.add(new MappingJackson2HttpMessageConverter(objectMapper));
        });
        server = MockRestServiceServer.bindTo(builder).build();
        client = new PythonAiClient(builder.baseUrl("http://localhost:8000").build());
    }

    @Test
    void healthCallsPythonHealthEndpoint() {
        server.expect(requestTo("http://localhost:8000/health"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"status\":\"ok\"}", MediaType.APPLICATION_JSON));

        assertEquals("ok", client.health().get("status").asText());
        server.verify();
    }

    @Test
    void fraudCallUsesExactContractAndDecodesResponse() {
        FraudAnalysisRequest request = new FraudAnalysisRequest("TXN001", "ACC001",
                new BigDecimal("75000.0"), Instant.parse("2026-12-28T10:30:00Z"),
                "DEV101", "ACC002", "Chennai", 8);
        server.expect(requestTo("http://localhost:8000/ai/fraud/analyze"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(content().json("""
                        {"transactionId":"TXN001","accountId":"ACC001","amount":75000.0,
                         "timestamp":"2026-12-28T10:30:00Z","deviceId":"DEV101",
                         "destinationAccountId":"ACC002","location":"Chennai",
                         "transactionFrequency1h":8}
                        """))
                .andRespond(withSuccess("""
                        {"transactionId":"TXN001","anomalyScore":0.91,"riskLevel":"HIGH",
                         "reasons":["Unusual transaction amount"]}
                        """, MediaType.APPLICATION_JSON));

        FraudAnalysisResponse result = client.analyzeFraud(request);

        assertEquals("TXN001", result.transactionId());
        assertEquals("HIGH", result.riskLevel());
        server.verify();
    }

    @Test
    void muleCallUsesExactContractAndDecodesResponse() {
        MuleAnalysisRequest request = new MuleAnalysisRequest("MULE001", "ACC001", List.of(
                new MuleAnalysisRequest.Transfer("TXN001", "ACC001", "ACC002",
                        new BigDecimal("75000.00"), Instant.parse("2026-12-28T10:30:00Z"))));
        server.expect(requestTo("http://localhost:8000/ai/mule/analyze"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(content().json("""
                        {"analysisId":"MULE001","sourceAccountId":"ACC001","transfers":[
                          {"transactionId":"TXN001","fromAccountId":"ACC001","toAccountId":"ACC002",
                           "amount":75000.00,"timestamp":"2026-12-28T10:30:00Z"}]}
                        """))
                .andRespond(withSuccess("""
                        {"analysisId":"MULE001","suspiciousAccounts":[
                          {"accountId":"ACC002","riskLevel":"HIGH","reasons":["Flow pattern"]}]}
                        """, MediaType.APPLICATION_JSON));

        MuleAnalysisResponse result = client.analyzeMule(request);

        assertEquals("MULE001", result.analysisId());
        assertEquals("ACC002", result.suspiciousAccounts().get(0).accountId());
        server.verify();
    }

    @Test
    void pythonServerErrorIsReturnedAsIntegrationFailure() {
        server.expect(requestTo("http://localhost:8000/health"))
                .andRespond(withServerError().body("unavailable"));

        AiIntegrationException error = assertThrows(AiIntegrationException.class, client::health);

        assertEquals(false, error.isServiceUnavailable());
        org.junit.jupiter.api.Assertions.assertTrue(error.getMessage().contains("HTTP 500"));
        server.verify();
    }

    @Test
    void invalidHealthPayloadIsRejected() {
        server.expect(requestTo("http://localhost:8000/health"))
                .andRespond(withSuccess("[]", MediaType.APPLICATION_JSON));

        assertThrows(InvalidAiResponseException.class, client::health);
        server.verify();
    }

    @Test
    void connectionFailureIsReportedAsServiceUnavailable() {
        server.expect(requestTo("http://localhost:8000/health"))
                .andRespond(request -> {
                    throw new IOException("connection timed out");
                });

        AiIntegrationException error = assertThrows(AiIntegrationException.class, client::health);

        assertEquals(true, error.isServiceUnavailable());
        org.junit.jupiter.api.Assertions.assertTrue(error.getCause() instanceof ResourceAccessException);
        server.verify();
    }
}
