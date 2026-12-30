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
@Table(name = "incident_events",
        uniqueConstraints = @UniqueConstraint(name = "uk_incident_events_pair",
                columnNames = {"incident_pk", "event_pk"}),
        indexes = @Index(name = "idx_incident_events_event", columnList = "event_pk"))
public class IncidentEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "incident_pk", nullable = false)
    private Incident incident;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "event_pk", nullable = false)
    private SecurityEvent event;

    @CreationTimestamp
    @Column(name = "linked_at", nullable = false, updatable = false,
            columnDefinition = "DATETIME(3)")
    private Instant linkedAt;

    protected IncidentEvent() {
    }

    public IncidentEvent(Incident incident, SecurityEvent event) {
        this.incident = incident;
        this.event = event;
    }

    public Long getId() {
        return id;
    }

    public Incident getIncident() {
        return incident;
    }

    public SecurityEvent getEvent() {
        return event;
    }

    public Instant getLinkedAt() {
        return linkedAt;
    }
}
