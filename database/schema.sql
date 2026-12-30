CREATE DATABASE IF NOT EXISTS cyber_threat_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE cyber_threat_db;
SET time_zone = '+00:00';

CREATE TABLE accounts (
    id              BIGINT NOT NULL AUTO_INCREMENT,
    account_id      VARCHAR(64) NOT NULL,
    account_status  VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
                    ON UPDATE CURRENT_TIMESTAMP(3),

    CONSTRAINT pk_accounts PRIMARY KEY (id),
    CONSTRAINT uk_accounts_account_id UNIQUE (account_id),
    KEY idx_accounts_account_status (account_status)
) ENGINE=InnoDB;

CREATE TABLE security_events (
    id              BIGINT NOT NULL AUTO_INCREMENT,
    event_id        VARCHAR(128) NOT NULL,
    account_pk      BIGINT NOT NULL,
    source_id       VARCHAR(128) NOT NULL,
    sequence_number BIGINT NOT NULL,
    event_type      VARCHAR(64) NOT NULL,
    occurred_at     DATETIME(3) NOT NULL,
    received_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    event_status    VARCHAR(32) NOT NULL DEFAULT 'RECEIVED',
    payload         JSON NULL,

    CONSTRAINT pk_security_events PRIMARY KEY (id),
    CONSTRAINT uk_security_events_source_event
        UNIQUE (source_id, event_id),
    CONSTRAINT uk_security_events_source_sequence
        UNIQUE (source_id, sequence_number),
    CONSTRAINT fk_security_events_account
        FOREIGN KEY (account_pk) REFERENCES accounts (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    KEY idx_security_events_account_occurred (account_pk, occurred_at),
    KEY idx_security_events_status_received (event_status, received_at)
) ENGINE=InnoDB;

CREATE TABLE `transactions` (
    id                       BIGINT NOT NULL AUTO_INCREMENT,
    transaction_id           VARCHAR(128) NOT NULL,
    account_pk               BIGINT NOT NULL,
    destination_account_pk   BIGINT NOT NULL,
    amount                   DECIMAL(15,2) NOT NULL,
    currency                 CHAR(3) NOT NULL,
    transaction_timestamp    DATETIME(3) NOT NULL,
    device_id                VARCHAR(128) NULL,
    location                 VARCHAR(255) NULL,
    transaction_frequency_1h INT UNSIGNED NOT NULL DEFAULT 0,
    status                   VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    analysis_status          VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    anomaly_score            DECIMAL(5,4) NULL,
    risk_level               VARCHAR(6) NULL,
    analysis_reasons         JSON NULL,

    CONSTRAINT pk_transactions PRIMARY KEY (id),
    CONSTRAINT uk_transactions_transaction_id UNIQUE (transaction_id),
    CONSTRAINT fk_transactions_account
        FOREIGN KEY (account_pk) REFERENCES accounts (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_transactions_destination_account
        FOREIGN KEY (destination_account_pk) REFERENCES accounts (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT chk_transactions_anomaly_score
        CHECK (anomaly_score IS NULL OR (anomaly_score >= 0 AND anomaly_score <= 1)),
    CONSTRAINT chk_transactions_risk_level
        CHECK (risk_level IS NULL OR risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_transactions_analysis_reasons_array
        CHECK (analysis_reasons IS NULL OR JSON_TYPE(analysis_reasons) = 'ARRAY'),
    KEY idx_transactions_account_time (account_pk, transaction_timestamp),
    KEY idx_transactions_destination (destination_account_pk),
    KEY idx_transactions_analysis_time (analysis_status, transaction_timestamp)
) ENGINE=InnoDB;

CREATE TABLE incidents (
    id                            BIGINT NOT NULL AUTO_INCREMENT,
    incident_id                   VARCHAR(128) NOT NULL,
    title                         VARCHAR(255) NOT NULL,
    description                   TEXT NULL,
    severity                      VARCHAR(6) NOT NULL,
    status                        VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    first_detected_at             DATETIME(3) NOT NULL,
    last_detected_at              DATETIME(3) NOT NULL,
    investigation_recommendations JSON NULL,

    CONSTRAINT pk_incidents PRIMARY KEY (id),
    CONSTRAINT uk_incidents_incident_id UNIQUE (incident_id),
    CONSTRAINT chk_incidents_severity
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_incidents_detection_order
        CHECK (last_detected_at >= first_detected_at),
    CONSTRAINT chk_incidents_recommendations_array
        CHECK (
            investigation_recommendations IS NULL
            OR JSON_TYPE(investigation_recommendations) = 'ARRAY'
        ),
    KEY idx_incidents_status_severity_time
        (status, severity, last_detected_at)
) ENGINE=InnoDB;

CREATE TABLE incident_events (
    id          BIGINT NOT NULL AUTO_INCREMENT,
    incident_pk BIGINT NOT NULL,
    event_pk    BIGINT NOT NULL,
    linked_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    CONSTRAINT pk_incident_events PRIMARY KEY (id),
    CONSTRAINT uk_incident_events_pair UNIQUE (incident_pk, event_pk),
    CONSTRAINT fk_incident_events_incident
        FOREIGN KEY (incident_pk) REFERENCES incidents (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_incident_events_event
        FOREIGN KEY (event_pk) REFERENCES security_events (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    KEY idx_incident_events_event (event_pk)
) ENGINE=InnoDB;

CREATE TABLE incident_transactions (
    id             BIGINT NOT NULL AUTO_INCREMENT,
    incident_pk    BIGINT NOT NULL,
    transaction_pk BIGINT NOT NULL,
    linked_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    CONSTRAINT pk_incident_transactions PRIMARY KEY (id),
    CONSTRAINT uk_incident_transactions_pair
        UNIQUE (incident_pk, transaction_pk),
    CONSTRAINT fk_incident_transactions_incident
        FOREIGN KEY (incident_pk) REFERENCES incidents (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_incident_transactions_transaction
        FOREIGN KEY (transaction_pk) REFERENCES `transactions` (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    KEY idx_incident_transactions_transaction (transaction_pk)
) ENGINE=InnoDB;

CREATE TABLE event_gaps (
    id                BIGINT NOT NULL AUTO_INCREMENT,
    source_id         VARCHAR(128) NOT NULL,
    missing_sequence  BIGINT NOT NULL,
    status            VARCHAR(16) NOT NULL DEFAULT 'DETECTED',
    recovery_attempts INT UNSIGNED NOT NULL DEFAULT 0,
    created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
                      ON UPDATE CURRENT_TIMESTAMP(3),
    resolved_at       DATETIME(3) NULL,

    CONSTRAINT pk_event_gaps PRIMARY KEY (id),
    CONSTRAINT uk_event_gaps_source_sequence
        UNIQUE (source_id, missing_sequence),
    CONSTRAINT chk_event_gaps_status
        CHECK (status IN ('DETECTED', 'RECOVERED', 'UNRESOLVED')),
    KEY idx_event_gaps_status_created (status, created_at)
) ENGINE=InnoDB;

CREATE TABLE mule_analysis_results (
    id                  BIGINT NOT NULL AUTO_INCREMENT,
    analysis_id         VARCHAR(128) NOT NULL,
    source_account_pk   BIGINT NOT NULL,
    suspicious_accounts JSON NOT NULL,
    request_payload     JSON NOT NULL,
    response_payload    JSON NULL,
    analyzed_at         DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    CONSTRAINT pk_mule_analysis_results PRIMARY KEY (id),
    CONSTRAINT uk_mule_analysis_results_analysis_id UNIQUE (analysis_id),
    CONSTRAINT fk_mule_analysis_results_source_account
        FOREIGN KEY (source_account_pk) REFERENCES accounts (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT chk_mule_suspicious_accounts_array
        CHECK (JSON_TYPE(suspicious_accounts) = 'ARRAY'),
    CONSTRAINT chk_mule_request_payload_object
        CHECK (JSON_TYPE(request_payload) = 'OBJECT'),
    CONSTRAINT chk_mule_response_payload_object
        CHECK (
            response_payload IS NULL
            OR JSON_TYPE(response_payload) = 'OBJECT'
        ),
    KEY idx_mule_results_source_analyzed (source_account_pk, analyzed_at)
) ENGINE=InnoDB;
