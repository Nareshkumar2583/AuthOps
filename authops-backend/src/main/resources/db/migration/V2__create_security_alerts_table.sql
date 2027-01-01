CREATE TABLE security_alerts (
    id UUID PRIMARY KEY,
    fingerprint VARCHAR(255) NOT NULL,
    active_fingerprint VARCHAR(255),
    rule_id VARCHAR(64) NOT NULL,
    rule_name VARCHAR(255) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description VARCHAR(1000) NOT NULL,
    realm VARCHAR(255) NOT NULL,
    username VARCHAR(255),
    source_ip VARCHAR(45),
    risk_score INTEGER NOT NULL,
    status VARCHAR(32) NOT NULL,
    evidence TEXT,
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    occurrence_count BIGINT NOT NULL,
    acknowledged_at TIMESTAMP WITH TIME ZONE,
    resolved_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_security_alerts_active_fingerprint UNIQUE (active_fingerprint)
);

CREATE INDEX idx_security_alerts_status ON security_alerts (status);
CREATE INDEX idx_security_alerts_severity ON security_alerts (severity);
CREATE INDEX idx_security_alerts_realm ON security_alerts (realm);
CREATE INDEX idx_security_alerts_rule_id ON security_alerts (rule_id);
CREATE INDEX idx_security_alerts_username ON security_alerts (username);
CREATE INDEX idx_security_alerts_source_ip ON security_alerts (source_ip);
CREATE INDEX idx_security_alerts_last_seen_at ON security_alerts (last_seen_at);
