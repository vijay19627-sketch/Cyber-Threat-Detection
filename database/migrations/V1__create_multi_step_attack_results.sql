USE cyber_threat_db;

CREATE TABLE multi_step_attack_results (
    id                    BIGINT NOT NULL AUTO_INCREMENT,
    analysis_id           VARCHAR(128) NOT NULL,
    account_pk            BIGINT NOT NULL,
    range_start           DATETIME(3) NOT NULL,
    range_end             DATETIME(3) NOT NULL,
    sequence_status       VARCHAR(16) NOT NULL,
    risk_level            VARCHAR(6) NOT NULL,
    high_value_threshold  DECIMAL(15,2) NOT NULL,
    involved_accounts     JSON NOT NULL,
    detection_reasons     JSON NOT NULL,
    missing_evidence      JSON NOT NULL,
    correlated_events     JSON NOT NULL,
    timeline              JSON NOT NULL,
    created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    CONSTRAINT pk_multi_step_attack_results PRIMARY KEY (id),
    CONSTRAINT uk_attack_results_analysis_id UNIQUE (analysis_id),
    CONSTRAINT fk_attack_results_account
        FOREIGN KEY (account_pk) REFERENCES accounts (id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT chk_attack_results_range
        CHECK (range_end >= range_start),
    CONSTRAINT chk_attack_results_status
        CHECK (sequence_status IN ('COMPLETE', 'INCOMPLETE', 'NO_SEQUENCE')),
    CONSTRAINT chk_attack_results_risk
        CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_attack_results_threshold
        CHECK (high_value_threshold > 0),
    CONSTRAINT chk_attack_results_involved_accounts
        CHECK (JSON_TYPE(involved_accounts) = 'ARRAY'),
    CONSTRAINT chk_attack_results_detection_reasons
        CHECK (JSON_TYPE(detection_reasons) = 'ARRAY'),
    CONSTRAINT chk_attack_results_missing_evidence
        CHECK (JSON_TYPE(missing_evidence) = 'ARRAY'),
    CONSTRAINT chk_attack_results_correlated_events
        CHECK (JSON_TYPE(correlated_events) = 'ARRAY'),
    CONSTRAINT chk_attack_results_timeline
        CHECK (JSON_TYPE(timeline) = 'ARRAY'),
    KEY idx_attack_results_account_created (account_pk, created_at)
) ENGINE=InnoDB;
