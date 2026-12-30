package com.cyberthreat.backend.domain;

import com.fasterxml.jackson.databind.JsonNode;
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
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "security_events",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_security_events_source_event",
                        columnNames = {"source_id", "event_id"}),
                @UniqueConstraint(name = "uk_security_events_source_sequence",
                        columnNames = {"source_id", "sequence_number"})
        },
        indexes = {
                @Index(name = "idx_security_events_account_occurred",
                        columnList = "account_pk, occurred_at"),
                @Index(name = "idx_security_events_status_received",
                        columnList = "event_status, received_at")
        })
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "event_id", nullable = false, length = 128)
    private String eventId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "account_pk", nullable = false)
    private Account account;

    @Column(name = "source_id", nullable = false, length = 128)
    private String sourceId;

    @Column(name = "sequence_number", nullable = false)
    private Long sequenceNumber;

    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(name = "occurred_at", nullable = false, columnDefinition = "DATETIME(3)")
    private Instant occurredAt;

    @CreationTimestamp
    @Column(name = "received_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant receivedAt;

    @Column(name = "event_status", nullable = false, length = 32)
    private String eventStatus = "RECEIVED";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "payload", columnDefinition = "JSON")
    private JsonNode payload;

    protected SecurityEvent() {
    }

    public SecurityEvent(String eventId, Account account, String sourceId, Long sequenceNumber,
                         String eventType, Instant occurredAt, JsonNode payload) {
        this.eventId = eventId;
        this.account = account;
        this.sourceId = sourceId;
        this.sequenceNumber = sequenceNumber;
        this.eventType = eventType;
        this.occurredAt = occurredAt;
        this.payload = payload;
    }

    public Long getId() {
        return id;
    }

    public String getEventId() {
        return eventId;
    }

    public Account getAccount() {
        return account;
    }

    public String getSourceId() {
        return sourceId;
    }

    public Long getSequenceNumber() {
        return sequenceNumber;
    }

    public String getEventType() {
        return eventType;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public Instant getReceivedAt() {
        return receivedAt;
    }

    public String getEventStatus() {
        return eventStatus;
    }

    public JsonNode getPayload() {
        return payload;
    }
}
