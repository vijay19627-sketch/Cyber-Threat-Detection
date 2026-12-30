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
import java.math.BigDecimal;
import java.time.Instant;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "multi_step_attack_results",
        uniqueConstraints = @UniqueConstraint(name = "uk_attack_results_analysis_id",
                columnNames = "analysis_id"),
        indexes = @Index(name = "idx_attack_results_account_created",
                columnList = "account_pk, created_at"))
public class MultiStepAttackResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "analysis_id", nullable = false, length = 128)
    private String analysisId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "account_pk", nullable = false)
    private Account account;

    @Column(name = "range_start", nullable = false, columnDefinition = "DATETIME(3)")
    private Instant rangeStart;

    @Column(name = "range_end", nullable = false, columnDefinition = "DATETIME(3)")
    private Instant rangeEnd;

    @Column(name = "sequence_status", nullable = false, length = 16)
    private String sequenceStatus;

    @Column(name = "risk_level", nullable = false, length = 6)
    private String riskLevel;

    @Column(name = "high_value_threshold", nullable = false, precision = 15, scale = 2)
    private BigDecimal highValueThreshold;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "involved_accounts", nullable = false, columnDefinition = "JSON")
    private JsonNode involvedAccounts;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "detection_reasons", nullable = false, columnDefinition = "JSON")
    private JsonNode detectionReasons;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "missing_evidence", nullable = false, columnDefinition = "JSON")
    private JsonNode missingEvidence;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "correlated_events", nullable = false, columnDefinition = "JSON")
    private JsonNode correlatedEvents;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "timeline", nullable = false, columnDefinition = "JSON")
    private JsonNode timeline;

    @Column(name = "created_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant createdAt;

    protected MultiStepAttackResult() {
    }

    public MultiStepAttackResult(String analysisId, Account account, Instant rangeStart,
                                 Instant rangeEnd, String sequenceStatus, String riskLevel,
                                 BigDecimal highValueThreshold, JsonNode involvedAccounts,
                                 JsonNode detectionReasons, JsonNode missingEvidence,
                                 JsonNode correlatedEvents, JsonNode timeline, Instant createdAt) {
        this.analysisId = analysisId;
        this.account = account;
        this.rangeStart = rangeStart;
        this.rangeEnd = rangeEnd;
        this.sequenceStatus = sequenceStatus;
        this.riskLevel = riskLevel;
        this.highValueThreshold = highValueThreshold;
        this.involvedAccounts = involvedAccounts;
        this.detectionReasons = detectionReasons;
        this.missingEvidence = missingEvidence;
        this.correlatedEvents = correlatedEvents;
        this.timeline = timeline;
        this.createdAt = createdAt;
    }

    public Long getId() { return id; }
    public String getAnalysisId() { return analysisId; }
    public Account getAccount() { return account; }
    public Instant getRangeStart() { return rangeStart; }
    public Instant getRangeEnd() { return rangeEnd; }
    public String getSequenceStatus() { return sequenceStatus; }
    public String getRiskLevel() { return riskLevel; }
    public BigDecimal getHighValueThreshold() { return highValueThreshold; }
    public JsonNode getInvolvedAccounts() { return involvedAccounts; }
    public JsonNode getDetectionReasons() { return detectionReasons; }
    public JsonNode getMissingEvidence() { return missingEvidence; }
    public JsonNode getCorrelatedEvents() { return correlatedEvents; }
    public JsonNode getTimeline() { return timeline; }
    public Instant getCreatedAt() { return createdAt; }
}
