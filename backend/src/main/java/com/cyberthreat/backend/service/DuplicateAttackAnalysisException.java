package com.cyberthreat.backend.service;

public class DuplicateAttackAnalysisException extends RuntimeException {
    public DuplicateAttackAnalysisException(String analysisId) {
        super("Attack analysis ID already exists: " + analysisId);
    }
}
