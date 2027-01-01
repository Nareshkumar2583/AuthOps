ALTER TABLE auth_events
    ADD COLUMN external_event_id UUID;

ALTER TABLE auth_events
    ADD CONSTRAINT uq_auth_events_external_event_id UNIQUE (external_event_id);
