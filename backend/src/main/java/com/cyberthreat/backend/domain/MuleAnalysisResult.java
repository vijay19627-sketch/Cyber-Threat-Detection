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
import org.hibernate.annotations.Check;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "mule_analysis_results",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_mule_analysis_results_analysis_id", columnNames = "analysis_id"),
        indexes = @Index(name = "idx_mule_results_source_analyzed",
                columnList = "source_account_pk, analyzed_at"))
@Check(constraints = "JSON_TYPE(suspicious_accounts) = 'ARRAY'")
@Check(constraints = "JSON_TYPE(request_payload) = 'OBJECT'")
@Check(constraints = "response_payload IS NULL OR JSON_TYPE(response_payload) = 'OBJECT'")
public class MuleAnalysisResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "analysis_id", nullable = false, length = 128)
    private String analysisId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "source_account_pk", nullable = false)
    private Account sourceAccount;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "suspicious_accounts", nullable = false, columnDefinition = "JSON")
    private JsonNode suspiciousAccounts;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "request_payload", nullable = false, columnDefinition = "JSON")
    private JsonNode requestPayload;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "response_payload", columnDefinition = "JSON")
    private JsonNode responsePayload;

    @CreationTimestamp
    @Column(name = "analyzed_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant analyzedAt;

    protected MuleAnalysisResult() {
    }

    public MuleAnalysisResult(String analysisId, Account sourceAccount,
                              JsonNode suspiciousAccounts, JsonNode requestPayload,
                              JsonNode responsePayload) {
        this.analysisId = analysisId;
        this.sourceAccount = sourceAccount;
        this.suspiciousAccounts = suspiciousAccounts;
        this.requestPayload = requestPayload;
        this.responsePayload = responsePayload;
    }

    public Long getId() {
        return id;
    }

    public String getAnalysisId() {
        return analysisId;
    }

    public Account getSourceAccount() {
        return sourceAccount;
    }

    public String getSourceAccountId() {
        return sourceAccount.getAccountId();
    }

    public JsonNode getSuspiciousAccounts() {
        return suspiciousAccounts;
    }

    public JsonNode getRequestPayload() {
        return requestPayload;
    }

    public JsonNode getResponsePayload() {
        return responsePayload;
    }

    public Instant getAnalyzedAt() {
        return analyzedAt;
    }
}
