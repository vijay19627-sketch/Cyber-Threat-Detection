package com.cyberthreat.backend.service;

import com.cyberthreat.backend.api.MultiStepAttackAnalysisRequest;
import com.cyberthreat.backend.api.MultiStepAttackAnalysisResponse;
import com.cyberthreat.backend.api.MultiStepAttackAnalysisResponse.CorrelatedEvent;
import com.cyberthreat.backend.api.MultiStepAttackAnalysisResponse.TimelineEntry;
import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.MultiStepAttackResult;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.AccountRepository;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.MultiStepAttackResultRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MultiStepAttackAnalysisService {

    private static final List<String> REQUIRED_EVENT_STEPS = List.of(
            "LOGIN", "PASSWORD_RESET", "BENEFICIARY_ADDED");
    private static final Comparator<SecurityEvent> EVENT_ORDER =
            Comparator.comparing(SecurityEvent::getOccurredAt)
                    .thenComparing(SecurityEvent::getEventId);

    private final AccountRepository accountRepository;
    private final SecurityEventRepository securityEventRepository;
    private final BankTransactionRepository transactionRepository;
    private final MultiStepAttackResultRepository resultRepository;
    private final ObjectMapper objectMapper;
    private final Duration correlationWindow;
    private final BigDecimal highValueThreshold;

    public MultiStepAttackAnalysisService(
            AccountRepository accountRepository,
            SecurityEventRepository securityEventRepository,
            BankTransactionRepository transactionRepository,
            MultiStepAttackResultRepository resultRepository,
            ObjectMapper objectMapper,
            @Value("${attack.detection.correlation-window:1h}") Duration correlationWindow,
            @Value("${attack.detection.high-value-threshold:50000.00}")
            BigDecimal highValueThreshold) {
        if (correlationWindow == null || correlationWindow.isZero() || correlationWindow.isNegative()) {
            throw new IllegalArgumentException("Attack correlation window must be positive.");
        }
        if (highValueThreshold == null || highValueThreshold.signum() <= 0
                || highValueThreshold.scale() > 2 || highValueThreshold.precision() > 15) {
            throw new IllegalArgumentException(
                    "High-value transaction threshold must be positive and fit DECIMAL(15,2).");
        }
        this.accountRepository = accountRepository;
        this.securityEventRepository = securityEventRepository;
        this.transactionRepository = transactionRepository;
        this.resultRepository = resultRepository;
        this.objectMapper = objectMapper;
        this.correlationWindow = correlationWindow;
        this.highValueThreshold = highValueThreshold;
    }

    @Transactional
    public MultiStepAttackAnalysisResponse analyze(MultiStepAttackAnalysisRequest request) {
        validate(request);
        if (resultRepository.existsByAnalysisId(request.analysisId())) {
            throw new DuplicateAttackAnalysisException(request.analysisId());
        }

        Account account = accountRepository.findByAccountId(request.accountId())
                .orElseThrow(() -> new AttackAccountNotFoundException(request.accountId()));
        List<SecurityEvent> events = new ArrayList<>(
                securityEventRepository.findAllByAccount_AccountIdAndOccurredAtBetweenOrderByOccurredAtAsc(
                        request.accountId(), request.startTime(), request.endTime()));
        events.sort(EVENT_ORDER);
        List<BankTransaction> transactions = transactionRepository
                .findAllByAccount_AccountIdAndTimestampBetweenOrderByTimestampAsc(
                        request.accountId(), request.startTime(), request.endTime());

        AnalysisEvidence evidence = analyzeEvidence(events, transactions);
        Instant createdAt = Instant.now();
        MultiStepAttackAnalysisResponse response = toResponse(request, evidence, createdAt);
        MultiStepAttackResult result = new MultiStepAttackResult(
                response.analysisId(), account, response.startTime(), response.endTime(),
                response.sequenceStatus(), response.riskLevel(), response.highValueThreshold(),
                objectMapper.valueToTree(response.involvedAccounts()),
                objectMapper.valueToTree(response.detectionReasons()),
                objectMapper.valueToTree(response.missingEvidence()),
                objectMapper.valueToTree(response.correlatedEvents()),
                objectMapper.valueToTree(response.timeline()), createdAt);
        try {
            resultRepository.saveAndFlush(result);
        } catch (DataIntegrityViolationException exception) {
            throw new DuplicateAttackAnalysisException(request.analysisId());
        }
        return response;
    }

    private AnalysisEvidence analyzeEvidence(List<SecurityEvent> events,
                                             List<BankTransaction> transactions) {
        List<SecurityEvent> relevantEvents = events.stream()
                .filter(event -> REQUIRED_EVENT_STEPS.contains(normalizedType(event)))
                .toList();
        List<Chain> candidates = buildChains(relevantEvents);

        for (Chain chain : candidates) {
            if (chain.hasAllEventSteps()) {
                List<BankTransaction> matchingTransactions = highValueTransactionsAfter(
                        transactions, chain.events().get(2).getOccurredAt(), chain.startTime());
                if (!matchingTransactions.isEmpty()) {
                    String risk = chain.hasUnknownDeviceLogin() ? "HIGH" : "MEDIUM";
                    return createEvidence(chain, matchingTransactions, "COMPLETE", risk);
                }
            }
        }

        Chain bestChain = candidates.stream()
                .max(Comparator.comparingInt((Chain chain) -> chain.events().size())
                        .thenComparing(chain -> chain.hasUnknownDeviceLogin() ? 1 : 0)
                        .thenComparing(Chain::startTime, Comparator.reverseOrder()))
                .orElseGet(() -> Chain.empty());
        List<BankTransaction> matchingTransactions = bestChain.events().isEmpty()
                ? List.of()
                : highValueTransactionsAfter(transactions, bestChain.endTime(), bestChain.startTime());
        boolean enoughSupportingEvidence = bestChain.events().size() >= 2
                || (bestChain.events().size() >= 1 && !matchingTransactions.isEmpty());

        if (!enoughSupportingEvidence) {
            List<SecurityEvent> loneEvidence = bestChain.events();
            return createEvidence(new Chain(loneEvidence), List.of(), "NO_SEQUENCE", "LOW");
        }
        return createEvidence(bestChain, matchingTransactions, "INCOMPLETE", "MEDIUM");
    }

    private List<Chain> buildChains(List<SecurityEvent> events) {
        List<Chain> chains = new ArrayList<>();
        for (SecurityEvent login : events) {
            if (!isType(login, "LOGIN")) {
                continue;
            }
            for (SecurityEvent reset : events) {
                if (!isType(reset, "PASSWORD_RESET") || !withinWindow(login, reset)) {
                    continue;
                }
                chains.add(new Chain(List.of(login, reset)));
                for (SecurityEvent beneficiary : events) {
                    if (isType(beneficiary, "BENEFICIARY_ADDED")
                            && withinWindow(login, beneficiary)
                            && beneficiary.getOccurredAt().isAfter(reset.getOccurredAt())) {
                        chains.add(new Chain(List.of(login, reset, beneficiary)));
                    }
                }
            }
            for (SecurityEvent beneficiary : events) {
                if (isType(beneficiary, "BENEFICIARY_ADDED") && withinWindow(login, beneficiary)
                        && beneficiary.getOccurredAt().isAfter(login.getOccurredAt())) {
                    chains.add(new Chain(List.of(login, beneficiary)));
                }
            }
        }
        for (SecurityEvent reset : events) {
            if (!isType(reset, "PASSWORD_RESET")) {
                continue;
            }
            for (SecurityEvent beneficiary : events) {
                if (isType(beneficiary, "BENEFICIARY_ADDED") && withinWindow(reset, beneficiary)
                        && beneficiary.getOccurredAt().isAfter(reset.getOccurredAt())) {
                    chains.add(new Chain(List.of(reset, beneficiary)));
                }
            }
        }
        if (chains.isEmpty()) {
            events.forEach(event -> chains.add(new Chain(List.of(event))));
        }
        chains.sort(Comparator.comparingInt((Chain chain) -> chain.events().size()).reversed()
                .thenComparing(chain -> chain.hasUnknownDeviceLogin() ? 0 : 1)
                .thenComparing(Chain::startTime));
        return chains;
    }

    private AnalysisEvidence createEvidence(Chain chain, List<BankTransaction> transactions,
                                            String sequenceStatus, String riskLevel) {
        List<SecurityEvent> chainEvents = chain.events().stream().sorted(EVENT_ORDER).toList();
        List<String> missing = new ArrayList<>();
        Set<String> observedTypes = new LinkedHashSet<>();
        chainEvents.forEach(event -> observedTypes.add(normalizedType(event)));
        for (String required : REQUIRED_EVENT_STEPS) {
            if (!observedTypes.contains(required)) {
                missing.add(required);
            }
        }
        if (transactions.isEmpty()) {
            missing.add("TRANSACTION");
        }

        List<String> reasons = new ArrayList<>();
        if (chainEvents.isEmpty()) {
            reasons.add("No supported multi-step security event sequence was found in the requested time range.");
        } else {
            reasons.add("Correlated " + chainEvents.stream().map(this::normalizedType).toList()
                    + " for the requested account in chronological order.");
            if (chainEvents.size() > 1) {
                long spanSeconds = Duration.between(chainEvents.getFirst().getOccurredAt(),
                        chainEvents.getLast().getOccurredAt()).toSeconds();
                reasons.add("The correlated event sequence spans " + spanSeconds
                        + " second(s), within the configured " + correlationWindow + " window.");
            }
            if (chain.hasUnknownDeviceLogin()) {
                reasons.add("The persisted LOGIN payload explicitly marks deviceKnown as false.");
            } else if (chainEvents.stream().anyMatch(event -> isType(event, "LOGIN"))) {
                reasons.add("No explicit unknown-device flag was present for the correlated login.");
            }
        }
        if (transactions.isEmpty()) {
            reasons.add("No persisted transaction at or above the configured high-value threshold followed the correlated sequence within the correlation window.");
        } else {
            reasons.add("Found " + transactions.size() + " persisted transaction(s) at or above the configured high-value threshold after the correlated event evidence.");
        }
        if ("COMPLETE".equals(sequenceStatus)) {
            reasons.add("All required event stages and high-value transaction evidence are present; this is a risk signal, not a confirmed attack.");
        } else if ("INCOMPLETE".equals(sequenceStatus)) {
            reasons.add("The available evidence supports an incomplete sequence; missing stages are listed and were not fabricated.");
        } else {
            reasons.add("Available evidence does not support a multi-step attack sequence.");
        }
        return new AnalysisEvidence(chainEvents, transactions, sequenceStatus, riskLevel,
                List.copyOf(missing), List.copyOf(reasons));
    }

    private MultiStepAttackAnalysisResponse toResponse(MultiStepAttackAnalysisRequest request,
                                                       AnalysisEvidence evidence,
                                                       Instant createdAt) {
        List<CorrelatedEvent> correlatedEvents = evidence.events().stream()
                .map(event -> new CorrelatedEvent(event.getEventId(), event.getAccount().getAccountId(),
                        normalizedType(event), event.getOccurredAt(), deviceId(event), unknownDevice(event)))
                .toList();
        List<TimelineEntry> timeline = new ArrayList<>();
        for (SecurityEvent event : evidence.events()) {
            timeline.add(new TimelineEntry(event.getOccurredAt(), "SECURITY_EVENT", event.getEventId(),
                    event.getAccount().getAccountId(), normalizedType(event), deviceId(event),
                    unknownDevice(event), null, relatedAccountId(event)));
        }
        for (BankTransaction transaction : evidence.transactions()) {
            timeline.add(new TimelineEntry(transaction.getTimestamp(), "TRANSACTION",
                    transaction.getTransactionId(), transaction.getAccount().getAccountId(),
                    "TRANSACTION", transaction.getDeviceId(), null, transaction.getAmount(),
                    transaction.getDestinationAccount().getAccountId()));
        }
        timeline.sort(Comparator.comparing(TimelineEntry::timestamp)
                .thenComparing(TimelineEntry::recordType)
                .thenComparing(TimelineEntry::recordId));

        Set<String> involved = new java.util.TreeSet<>();
        involved.add(request.accountId());
        evidence.transactions().forEach(transaction ->
                involved.add(transaction.getDestinationAccount().getAccountId()));
        return new MultiStepAttackAnalysisResponse(request.analysisId(), request.accountId(),
                request.startTime(), request.endTime(), evidence.sequenceStatus(), evidence.riskLevel(),
                highValueThreshold, List.copyOf(involved), correlatedEvents,
                evidence.missingEvidence(), evidence.detectionReasons(), List.copyOf(timeline), createdAt);
    }

    private List<BankTransaction> highValueTransactionsAfter(List<BankTransaction> transactions,
                                                             Instant after,
                                                             Instant sequenceStart) {
        if (after == null || sequenceStart == null) {
            return List.of();
        }
        return transactions.stream()
                .filter(transaction -> transaction.getAmount().compareTo(highValueThreshold) >= 0)
                .filter(transaction -> transaction.getTimestamp().isAfter(after)
                        && Duration.between(sequenceStart, transaction.getTimestamp())
                        .compareTo(correlationWindow) <= 0)
                .sorted(Comparator.comparing(BankTransaction::getTimestamp)
                        .thenComparing(BankTransaction::getTransactionId))
                .toList();
    }

    private boolean withinWindow(SecurityEvent first, SecurityEvent second) {
        Duration distance = Duration.between(first.getOccurredAt(), second.getOccurredAt());
        return !distance.isNegative() && distance.compareTo(correlationWindow) <= 0;
    }

    private boolean isType(SecurityEvent event, String type) {
        return type.equals(normalizedType(event));
    }

    private String normalizedType(SecurityEvent event) {
        return event.getEventType().trim().toUpperCase(Locale.ROOT);
    }

    private String deviceId(SecurityEvent event) {
        JsonNode node = event.getPayload();
        return node != null && node.path("deviceId").isTextual()
                ? node.path("deviceId").asText() : null;
    }

    private Boolean unknownDevice(SecurityEvent event) {
        JsonNode node = event.getPayload();
        JsonNode deviceKnown = node == null ? null : node.get("deviceKnown");
        return isType(event, "LOGIN") && deviceKnown != null && deviceKnown.isBoolean()
                ? !deviceKnown.booleanValue() : null;
    }

    private String relatedAccountId(SecurityEvent event) {
        JsonNode node = event.getPayload();
        return node != null && node.path("relatedAccountId").isTextual()
                ? node.path("relatedAccountId").asText() : null;
    }

    private void validate(MultiStepAttackAnalysisRequest request) {
        if (request == null) {
            throw new InvalidAttackAnalysisRequestException("Request body is required.");
        }
        if (blank(request.analysisId()) || request.analysisId().length() > 128) {
            throw new InvalidAttackAnalysisRequestException(
                    "analysisId is required and must be at most 128 characters.");
        }
        if (blank(request.accountId()) || request.accountId().length() > 64) {
            throw new InvalidAttackAnalysisRequestException(
                    "accountId is required and must be at most 64 characters.");
        }
        if (request.startTime() == null || request.endTime() == null) {
            throw new InvalidAttackAnalysisRequestException("startTime and endTime are required.");
        }
        if (request.endTime().isBefore(request.startTime())) {
            throw new InvalidAttackAnalysisRequestException("endTime must be on or after startTime.");
        }
    }

    private boolean blank(String value) {
        return value == null || value.isBlank();
    }

    private record Chain(List<SecurityEvent> events) {
        private Chain {
            events = List.copyOf(events);
        }

        static Chain empty() { return new Chain(List.of()); }
        boolean hasAllEventSteps() { return events.size() == 3; }
        Instant startTime() { return events.isEmpty() ? null : events.getFirst().getOccurredAt(); }
        Instant endTime() { return events.isEmpty() ? null : events.getLast().getOccurredAt(); }
        boolean hasUnknownDeviceLogin() {
            return events.stream().anyMatch(event -> event.getEventType().equalsIgnoreCase("LOGIN")
                    && event.getPayload() != null
                    && event.getPayload().path("deviceKnown").isBoolean()
                    && !event.getPayload().path("deviceKnown").booleanValue());
        }
    }

    private record AnalysisEvidence(List<SecurityEvent> events, List<BankTransaction> transactions,
                                    String sequenceStatus, String riskLevel,
                                    List<String> missingEvidence, List<String> detectionReasons) {
    }

}
