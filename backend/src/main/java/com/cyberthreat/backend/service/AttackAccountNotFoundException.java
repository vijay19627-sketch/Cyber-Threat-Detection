package com.cyberthreat.backend.service;

public class AttackAccountNotFoundException extends RuntimeException {
    public AttackAccountNotFoundException(String accountId) {
        super("Account not found: " + accountId);
    }
}
