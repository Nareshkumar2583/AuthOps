CREATE TABLE audit_logs (
    id UUID PRIMARY KEY,
    action VARCHAR(64) NOT NULL,
    actor_id VARCHAR(255) NOT NULL,
    target_resource VARCHAR(255) NOT NULL,
    result VARCHAR(32) NOT NULL,
    details VARCHAR(1000),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX idx_audit_logs_actor_id ON audit_logs (actor_id);
CREATE INDEX idx_audit_logs_action ON audit_logs (action);
