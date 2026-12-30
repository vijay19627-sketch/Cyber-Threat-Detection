package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.MultiStepAttackAnalysisService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/attacks")
public class MultiStepAttackAnalysisController {

    private final MultiStepAttackAnalysisService service;

    public MultiStepAttackAnalysisController(MultiStepAttackAnalysisService service) {
        this.service = service;
    }

    @PostMapping("/analyze")
    public MultiStepAttackAnalysisResponse analyze(
            @RequestBody MultiStepAttackAnalysisRequest request) {
        return service.analyze(request);
    }
}
