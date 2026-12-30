package com.cyberthreat.backend.service;

public class InvalidAttackAnalysisRequestException extends RuntimeException {
    public InvalidAttackAnalysisRequestException(String message) {
        super(message);
    }
}
