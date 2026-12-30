package com.cyberthreat.backend.domain;

import com.fasterxml.jackson.databind.JsonNode;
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
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "incidents",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_incidents_incident_id", columnNames = "incident_id"),
        indexes = @Index(name = "idx_incidents_status_severity_time",
                columnList = "status, severity, last_detected_at"))
@Check(constraints = "severity IN ('LOW', 'MEDIUM', 'HIGH')")
@Check(constraints = "last_detected_at >= first_detected_at")
@Check(constraints = "investigation_recommendations IS NULL OR "
        + "JSON_TYPE(investigation_recommendations) = 'ARRAY'")
public class Incident {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "incident_id", nullable = false, length = 128)
    private String incidentId;

    @Column(nullable = false, length = 255)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 6)
    private RiskLevel severity;

    @Column(nullable = false, length = 16)
    private String status = "OPEN";

    @Column(name = "first_detected_at", nullable = false,
            columnDefinition = "DATETIME(3)")
    private Instant firstDetectedAt;

    @Column(name = "last_detected_at", nullable = false,
            columnDefinition = "DATETIME(3)")
    private Instant lastDetectedAt;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "investigation_recommendations", columnDefinition = "JSON")
    private JsonNode investigationRecommendations;

    protected Incident() {
    }

    public Incident(String incidentId, String title, String description, RiskLevel severity,
                    Instant firstDetectedAt, Instant lastDetectedAt,
                    JsonNode investigationRecommendations) {
        this.incidentId = incidentId;
        this.title = title;
        this.description = description;
        this.severity = severity;
        this.firstDetectedAt = firstDetectedAt;
        this.lastDetectedAt = lastDetectedAt;
        this.investigationRecommendations = investigationRecommendations;
    }

    public void refreshEvidence(String title, String description, RiskLevel severity,
                                Instant firstDetectedAt, Instant lastDetectedAt,
                                JsonNode investigationRecommendations) {
        this.title = title;
        this.description = description;
        this.severity = severity;
        this.firstDetectedAt = firstDetectedAt;
        this.lastDetectedAt = lastDetectedAt;
        this.investigationRecommendations = investigationRecommendations;
    }

    public void updateStatus(String status) {
        this.status = status;
    }

    public Long getId() {
        return id;
    }

    public String getIncidentId() {
        return incidentId;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public RiskLevel getSeverity() {
        return severity;
    }

    public String getStatus() {
        return status;
    }

    public Instant getFirstDetectedAt() {
        return firstDetectedAt;
    }

    public Instant getLastDetectedAt() {
        return lastDetectedAt;
    }

    public JsonNode getInvestigationRecommendations() {
        return investigationRecommendations;
    }
}
