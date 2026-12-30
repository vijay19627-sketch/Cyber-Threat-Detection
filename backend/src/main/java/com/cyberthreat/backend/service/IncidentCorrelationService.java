package com.cyberthreat.backend.service;

import com.cyberthreat.backend.domain.Account;
import com.cyberthreat.backend.domain.BankTransaction;
import com.cyberthreat.backend.domain.Incident;
import com.cyberthreat.backend.domain.RiskLevel;
import com.cyberthreat.backend.domain.SecurityEvent;
import com.cyberthreat.backend.repository.BankTransactionRepository;
import com.cyberthreat.backend.repository.IncidentEventRepository;
import com.cyberthreat.backend.repository.IncidentRepository;
import com.cyberthreat.backend.repository.IncidentTransactionRepository;
import com.cyberthreat.backend.repository.SecurityEventRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IncidentCorrelationService {

    static final Duration CORRELATION_WINDOW = Duration.ofHours(1);

    private final BankTransactionRepository bankTransactionRepository;
    private final SecurityEventRepository securityEventRepository;
    private final IncidentRepository incidentRepository;
    private final IncidentEventRepository incidentEventRepository;
    private final IncidentTransactionRepository incidentTransactionRepository;

    public IncidentCorrelationService(BankTransactionRepository bankTransactionRepository,
                                      SecurityEventRepository securityEventRepository,
                                      IncidentRepository incidentRepository,
                                      IncidentEventRepository incidentEventRepository,
                                      IncidentTransactionRepository incidentTransactionRepository) {
        this.bankTransactionRepository = bankTransactionRepository;
        this.securityEventRepository = securityEventRepository;
        this.incidentRepository = incidentRepository;
        this.incidentEventRepository = incidentEventRepository;
        this.incidentTransactionRepository = incidentTransactionRepository;
    }

    @Transactional
    public void correlate() {
        List<BankTransaction> allTransactions = new ArrayList<>(
                bankTransactionRepository.findAllByOrderByTimestampAsc());
        List<BankTransaction> candidates = allTransactions.stream()
                .filter(transaction -> transaction.getRiskLevel() == RiskLevel.MEDIUM
                        || transaction.getRiskLevel() == RiskLevel.HIGH)
                .toList();
        if (candidates.isEmpty()) {
            return;
        }
        allTransactions.sort(Comparator.comparing(BankTransaction::getId));
        List<SecurityEvent> events = securityEventRepository.findAllByOrderByOccurredAtAsc();

        Set<Long> visitedTransactionIds = new HashSet<>();
        for (BankTransaction seed : candidates) {
            if (!visitedTransactionIds.add(seed.getId())) {
                continue;
            }

            List<BankTransaction> cluster = collectTransactionCluster(
                    seed, allTransactions, visitedTransactionIds);
            List<SecurityEvent> relatedEvents = findRelatedEvents(cluster, events);
            if (!relatedEvents.isEmpty()) {
                createOrRefreshIncident(cluster, relatedEvents);
            }
        }
    }

    private List<BankTransaction> collectTransactionCluster(
            BankTransaction seed, List<BankTransaction> candidates,
            Set<Long> visitedTransactionIds) {
        List<BankTransaction> cluster = new ArrayList<>();
        ArrayDeque<BankTransaction> pending = new ArrayDeque<>();
        pending.add(seed);

        while (!pending.isEmpty()) {
            BankTransaction current = pending.removeFirst();
            cluster.add(current);
            for (BankTransaction candidate : candidates) {
                if (visitedTransactionIds.contains(candidate.getId())) {
                    continue;
                }
                if (transactionsAreRelated(current, candidate)) {
                    visitedTransactionIds.add(candidate.getId());
                    pending.addLast(candidate);
                }
            }
        }
        return cluster;
    }

    private boolean transactionsAreRelated(BankTransaction first, BankTransaction second) {
        return withinWindow(first.getTimestamp(), second.getTimestamp())
                && !java.util.Collections.disjoint(accountIds(first), accountIds(second));
    }

    private List<SecurityEvent> findRelatedEvents(
            List<BankTransaction> transactions, List<SecurityEvent> events) {
        return events.stream()
                .filter(event -> transactions.stream().anyMatch(transaction ->
                        accountIds(transaction).contains(event.getAccount().getId())
                                && withinWindow(transaction.getTimestamp(), event.getOccurredAt())))
                .toList();
    }

    private void createOrRefreshIncident(List<BankTransaction> transactions,
                                         List<SecurityEvent> events) {
        BankTransaction anchor = transactions.stream()
                .min(Comparator.comparing(BankTransaction::getId))
                .orElseThrow();
        String incidentId = "INC-TX-" + anchor.getId();
        RiskLevel severity = transactions.stream()
                .map(BankTransaction::getRiskLevel)
                .filter(riskLevel -> riskLevel == RiskLevel.MEDIUM || riskLevel == RiskLevel.HIGH)
                .max(Comparator.comparingInt(RiskLevel::ordinal))
                .orElse(RiskLevel.LOW);
        Instant firstDetectedAt = transactions.stream()
                .map(BankTransaction::getTimestamp)
                .min(Instant::compareTo)
                .orElseThrow();
        Instant lastDetectedAt = transactions.stream()
                .map(BankTransaction::getTimestamp)
                .max(Instant::compareTo)
                .orElseThrow();
        for (SecurityEvent event : events) {
            if (event.getOccurredAt().isBefore(firstDetectedAt)) {
                firstDetectedAt = event.getOccurredAt();
            }
            if (event.getOccurredAt().isAfter(lastDetectedAt)) {
                lastDetectedAt = event.getOccurredAt();
            }
        }
        Instant incidentFirstDetectedAt = firstDetectedAt;
        Instant incidentLastDetectedAt = lastDetectedAt;

        String description = "Correlated " + events.size() + " security event(s) with "
                + transactions.size() + " transaction(s) through shared account relationships "
                + "and one-hour timestamp windows. Highest recorded transaction risk: " + severity
                + ". This correlation is an investigation lead, not a fraud determination.";
        JsonNode recommendations = JsonNodeFactory.instance.arrayNode()
                .add("Review the linked security events and transactions in chronological order.")
                .add("Validate the account activity and recorded transaction risk assessment.");

        Incident incident = incidentRepository.findByIncidentId(incidentId)
                .map(existing -> {
                    existing.refreshEvidence("Correlated transaction and security activity",
                            description, severity, incidentFirstDetectedAt,
                            incidentLastDetectedAt, recommendations);
                    return existing;
                })
                .orElseGet(() -> incidentRepository.saveAndFlush(new Incident(
                        incidentId, "Correlated transaction and security activity", description,
                        severity, incidentFirstDetectedAt, incidentLastDetectedAt,
                        recommendations)));

        for (BankTransaction transaction : transactions) {
            if (!incidentTransactionRepository.existsByIncident_IdAndTransaction_Id(
                    incident.getId(), transaction.getId())) {
                incidentTransactionRepository.insertLinkIfAbsent(
                        incident.getId(), transaction.getId());
            }
        }
        for (SecurityEvent event : events) {
            if (!incidentEventRepository.existsByIncident_IdAndEvent_Id(
                    incident.getId(), event.getId())) {
                incidentEventRepository.insertLinkIfAbsent(incident.getId(), event.getId());
            }
        }
    }

    private Set<Long> accountIds(BankTransaction transaction) {
        Set<Long> accountIds = new HashSet<>();
        accountIds.add(transaction.getAccount().getId());
        accountIds.add(transaction.getDestinationAccount().getId());
        return accountIds;
    }

    private boolean withinWindow(Instant first, Instant second) {
        return first != null && second != null
                && Duration.between(first, second).abs().compareTo(CORRELATION_WINDOW) <= 0;
    }
}
