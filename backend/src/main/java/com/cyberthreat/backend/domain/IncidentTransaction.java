package com.cyberthreat.backend.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import org.hibernate.annotations.CreationTimestamp;

@Entity
@Table(name = "incident_transactions",
        uniqueConstraints = @UniqueConstraint(name = "uk_incident_transactions_pair",
                columnNames = {"incident_pk", "transaction_pk"}),
        indexes = @Index(name = "idx_incident_transactions_transaction",
                columnList = "transaction_pk"))
public class IncidentTransaction {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "incident_pk", nullable = false)
    private Incident incident;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "transaction_pk", nullable = false)
    private BankTransaction transaction;

    @CreationTimestamp
    @Column(name = "linked_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant linkedAt;

    protected IncidentTransaction() {
    }

    public IncidentTransaction(Incident incident, BankTransaction transaction) {
        this.incident = incident;
        this.transaction = transaction;
    }

    public Long getId() {
        return id;
    }

    public Incident getIncident() {
        return incident;
    }

    public BankTransaction getTransaction() {
        return transaction;
    }

    public Instant getLinkedAt() {
        return linkedAt;
    }
}
