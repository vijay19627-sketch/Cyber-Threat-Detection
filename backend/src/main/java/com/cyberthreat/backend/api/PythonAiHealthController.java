package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.PythonAiClient;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/ai")
public class PythonAiHealthController {

    private final PythonAiClient pythonAiClient;

    public PythonAiHealthController(PythonAiClient pythonAiClient) {
        this.pythonAiClient = pythonAiClient;
    }

    @GetMapping("/health")
    public PythonHealthResponse checkPythonHealth() {
        return new PythonHealthResponse("UP", pythonAiClient.health());
    }

    public record PythonHealthResponse(String status, JsonNode python) {
    }
}
