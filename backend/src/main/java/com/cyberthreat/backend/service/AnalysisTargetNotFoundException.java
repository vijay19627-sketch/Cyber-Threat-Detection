package com.cyberthreat.backend.service;

public class AnalysisTargetNotFoundException extends RuntimeException {

    public AnalysisTargetNotFoundException(String message) {
        super(message);
    }
}
