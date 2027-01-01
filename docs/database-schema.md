# AuthOps Database Schema

Schema changes are managed exclusively by **Flyway** (`authops-backend/src/main/resources/db/migration/`). Hibernate runs with `ddl-auto: validate`.

## Migrations

1. **`V1__create_auth_events_table.sql`**
   - Table: `auth_events` (`id UUID PK`, `event_type`, `status`, `realm`, `username`, `user_id`, `ip_address`, `error`, `event_timestamp TIMESTAMPTZ`, `received_at TIMESTAMPTZ`).
   - Indexes: `event_timestamp`, `username`, `realm`, `status`, `ip_address`.
2. **`V2__create_security_alerts_table.sql`**
   - Table: `security_alerts` (`id UUID PK`, `fingerprint`, `active_fingerprint UNIQUE`, `rule_id`, `rule_name`, `severity`, `title`, `description`, `realm`, `username`, `source_ip`, `risk_score`, `status`, `evidence TEXT`, `first_seen_at`, `last_seen_at`, `occurrence_count`, `acknowledged_at`, `resolved_at`, `created_at`, `updated_at`).
   - Indexes: `status`, `severity`, `realm`, `rule_id`, `username`, `source_ip`, `last_seen_at`.
3. **`V3__create_audit_logs_table.sql`**
   - Table: `audit_logs` (`id UUID PK`, `action`, `actor_id`, `target_resource`, `result`, `details`, `created_at`).
   - Indexes: `created_at`, `actor_id`, `action`.
4. **`V4__add_event_id_to_auth_events.sql`**
   - Adds `external_event_id UUID UNIQUE` to `auth_events` for idempotent Kafka consumption.
