package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.FraudAnalysisService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/transactions")
public class FraudAnalysisController {

    private final FraudAnalysisService fraudAnalysisService;

    public FraudAnalysisController(FraudAnalysisService fraudAnalysisService) {
        this.fraudAnalysisService = fraudAnalysisService;
    }

    @PostMapping("/analyze")
    public FraudAnalysisResponse analyze(@RequestBody FraudAnalysisRequest request) {
        return fraudAnalysisService.analyze(request);
    }
}
