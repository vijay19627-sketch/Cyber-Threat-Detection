package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.MuleAnalysisService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/money-flows")
public class MuleAnalysisController {

    private final MuleAnalysisService muleAnalysisService;

    public MuleAnalysisController(MuleAnalysisService muleAnalysisService) {
        this.muleAnalysisService = muleAnalysisService;
    }

    @PostMapping("/analyze")
    public MuleAnalysisResponse analyze(@RequestBody MuleAnalysisRequest request) {
        return muleAnalysisService.analyze(request);
    }
}
