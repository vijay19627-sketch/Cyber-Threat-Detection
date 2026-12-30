package com.cyberthreat.backend.service;

public class DuplicateMuleAnalysisException extends RuntimeException {

    public DuplicateMuleAnalysisException(String analysisId) {
        super("Mule analysis already exists: " + analysisId);
    }
}
