package com.cyberthreat.backend.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import org.hibernate.annotations.Check;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

@Entity
@Table(name = "event_gaps",
        uniqueConstraints = @UniqueConstraint(name = "uk_event_gaps_source_sequence",
                columnNames = {"source_id", "missing_sequence"}),
        indexes = @Index(name = "idx_event_gaps_status_created",
                columnList = "status, created_at"))
@Check(constraints = "status IN ('DETECTED', 'RECOVERED', 'UNRESOLVED')")
public class EventGap {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "source_id", nullable = false, length = 128)
    private String sourceId;

    @Column(name = "missing_sequence", nullable = false)
    private Long missingSequence;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private EventGapStatus status = EventGapStatus.DETECTED;

    @Column(name = "recovery_attempts", nullable = false,
            columnDefinition = "INT UNSIGNED DEFAULT 0")
    private Integer recoveryAttempts = 0;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME(3)")
    private Instant updatedAt;

    @Column(name = "resolved_at", columnDefinition = "DATETIME(3)")
    private Instant resolvedAt;

    protected EventGap() {
    }

    public EventGap(String sourceId, Long missingSequence) {
        this.sourceId = sourceId;
        this.missingSequence = missingSequence;
    }

    public Long getId() {
        return id;
    }

    public String getSourceId() {
        return sourceId;
    }

    public Long getMissingSequence() {
        return missingSequence;
    }

    public EventGapStatus getStatus() {
        return status;
    }

    public Integer getRecoveryAttempts() {
        return recoveryAttempts;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public Instant getResolvedAt() {
        return resolvedAt;
    }
}
