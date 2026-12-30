package com.cyberthreat.backend.service;

public class AiIntegrationException extends RuntimeException {

    private final boolean serviceUnavailable;

    public AiIntegrationException(String message, boolean serviceUnavailable, Throwable cause) {
        super(message, cause);
        this.serviceUnavailable = serviceUnavailable;
    }

    public boolean isServiceUnavailable() {
        return serviceUnavailable;
    }
}
