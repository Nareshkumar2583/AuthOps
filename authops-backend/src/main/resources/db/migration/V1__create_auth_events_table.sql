CREATE TABLE auth_events (
    id UUID PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    realm VARCHAR(255) NOT NULL,
    username VARCHAR(255) NOT NULL,
    user_id VARCHAR(255),
    ip_address VARCHAR(45) NOT NULL,
    error VARCHAR(1000),
    event_timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    received_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_auth_events_event_timestamp ON auth_events (event_timestamp);
CREATE INDEX idx_auth_events_username ON auth_events (username);
CREATE INDEX idx_auth_events_realm ON auth_events (realm);
CREATE INDEX idx_auth_events_status ON auth_events (status);
CREATE INDEX idx_auth_events_ip_address ON auth_events (ip_address);
