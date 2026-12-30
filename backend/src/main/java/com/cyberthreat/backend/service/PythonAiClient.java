package com.cyberthreat.backend.service;

import com.cyberthreat.backend.api.FraudAnalysisRequest;
import com.cyberthreat.backend.api.FraudAnalysisResponse;
import com.cyberthreat.backend.api.MuleAnalysisRequest;
import com.cyberthreat.backend.api.MuleAnalysisResponse;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.function.Supplier;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

@Service
public class PythonAiClient {

    private final RestClient restClient;

    public PythonAiClient(RestClient pythonAiRestClient) {
        this.restClient = pythonAiRestClient;
    }

    public JsonNode health() {
        JsonNode response = execute(() -> restClient.get()
                .uri("/health")
                .retrieve()
                .body(JsonNode.class), "health");
        if (!response.isObject()) {
            throw new InvalidAiResponseException(
                    "Python AI service returned an invalid health response.");
        }
        return response;
    }

    public FraudAnalysisResponse analyzeFraud(FraudAnalysisRequest request) {
        return execute(() -> restClient.post()
                .uri("/ai/fraud/analyze")
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .retrieve()
                .body(FraudAnalysisResponse.class), "fraud analysis");
    }

    public MuleAnalysisResponse analyzeMule(MuleAnalysisRequest request) {
        return execute(() -> restClient.post()
                .uri("/ai/mule/analyze")
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .retrieve()
                .body(MuleAnalysisResponse.class), "MuleSignal analysis");
    }

    private <T> T execute(Supplier<T> call, String operation) {
        try {
            T response = call.get();
            if (response == null) {
                throw new InvalidAiResponseException(
                        "Python AI service returned an empty response for " + operation + ".");
            }
            return response;
        } catch (RestClientResponseException exception) {
            String body = exception.getResponseBodyAsString();
            if (body.length() > 300) {
                body = body.substring(0, 300);
            }
            String detail = body.isBlank() ? "no response body" : body;
            throw new AiIntegrationException("Python AI service returned HTTP "
                    + exception.getStatusCode().value() + " for " + operation + ": " + detail,
                    false, exception);
        } catch (ResourceAccessException exception) {
            throw new AiIntegrationException("Python AI service is unavailable or timed out during "
                    + operation + ".", true, exception);
        } catch (RestClientException exception) {
            throw new AiIntegrationException("Python AI service returned an invalid response for "
                    + operation + ".", false, exception);
        }
    }
}
