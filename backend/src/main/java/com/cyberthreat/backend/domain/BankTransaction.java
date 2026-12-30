package com.cyberthreat.backend.domain;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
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
import org.hibernate.annotations.Check;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "`transactions`",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_transactions_transaction_id", columnNames = "transaction_id"),
        indexes = {
                @Index(name = "idx_transactions_account_time",
                        columnList = "account_pk, transaction_timestamp"),
                @Index(name = "idx_transactions_destination",
                        columnList = "destination_account_pk"),
                @Index(name = "idx_transactions_analysis_time",
                        columnList = "analysis_status, transaction_timestamp")
        })
@Check(constraints = "anomaly_score IS NULL OR (anomaly_score >= 0 AND anomaly_score <= 1)")
@Check(constraints = "risk_level IS NULL OR risk_level IN ('LOW', 'MEDIUM', 'HIGH')")
@Check(constraints = "analysis_reasons IS NULL OR JSON_TYPE(analysis_reasons) = 'ARRAY'")
public class BankTransaction {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "transaction_id", nullable = false, length = 128)
    private String transactionId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "account_pk", nullable = false)
    private Account account;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "destination_account_pk", nullable = false)
    private Account destinationAccount;

    @Column(nullable = false, precision = 15, scale = 2)
    private BigDecimal amount;

    @Column(nullable = false, length = 3, columnDefinition = "CHAR(3)")
    private String currency;

    @Column(name = "transaction_timestamp", nullable = false,
            columnDefinition = "DATETIME(3)")
    private Instant timestamp;

    @Column(name = "device_id", length = 128)
    private String deviceId;

    @Column(length = 255)
    private String location;

    @Column(name = "transaction_frequency_1h", nullable = false,
            columnDefinition = "INT UNSIGNED DEFAULT 0")
    private Integer transactionFrequency1h = 0;

    @Column(nullable = false, length = 16)
    private String status = "PENDING";

    @Column(name = "analysis_status", nullable = false, length = 16)
    private String analysisStatus = "PENDING";

    @Column(name = "anomaly_score", precision = 5, scale = 4)
    private BigDecimal anomalyScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", length = 6)
    private RiskLevel riskLevel;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "analysis_reasons", columnDefinition = "JSON")
    private JsonNode analysisReasons;

    protected BankTransaction() {
    }

    public BankTransaction(String transactionId, Account account, Account destinationAccount,
                           BigDecimal amount, String currency, Instant timestamp,
                           String deviceId, String location, Integer transactionFrequency1h) {
        this.transactionId = transactionId;
        this.account = account;
        this.destinationAccount = destinationAccount;
        this.amount = amount;
        this.currency = currency;
        this.timestamp = timestamp;
        this.deviceId = deviceId;
        this.location = location;
        this.transactionFrequency1h = transactionFrequency1h;
    }

    public Long getId() {
        return id;
    }

    public String getTransactionId() {
        return transactionId;
    }

    public Account getAccount() {
        return account;
    }

    public String getAccountId() {
        return account.getAccountId();
    }

    public Account getDestinationAccount() {
        return destinationAccount;
    }

    public String getDestinationAccountId() {
        return destinationAccount.getAccountId();
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public String getCurrency() {
        return currency;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getDeviceId() {
        return deviceId;
    }

    public String getLocation() {
        return location;
    }

    public Integer getTransactionFrequency1h() {
        return transactionFrequency1h;
    }

    public String getStatus() {
        return status;
    }

    public String getAnalysisStatus() {
        return analysisStatus;
    }

    public BigDecimal getAnomalyScore() {
        return anomalyScore;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public JsonNode getAnalysisReasons() {
        return analysisReasons;
    }

    public void markAnalysisStarted() {
        this.analysisStatus = "ANALYZING";
    }

    public void completeAnalysis(BigDecimal anomalyScore, RiskLevel riskLevel,
                                 JsonNode analysisReasons) {
        this.anomalyScore = anomalyScore;
        this.riskLevel = riskLevel;
        this.analysisReasons = analysisReasons;
        this.analysisStatus = "COMPLETED";
    }

    public void markAnalysisFailed() {
        this.anomalyScore = null;
        this.riskLevel = null;
        this.analysisReasons = null;
        this.analysisStatus = "FAILED";
    }
}
