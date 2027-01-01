# AuthOps Event Collector

The Spring Boot service collects Keycloak `LOGIN` and `LOGIN_ERROR` authentication events, validates payloads, persists them to PostgreSQL via Spring Data JPA and Flyway, and exposes query APIs for retrieval and filtering. Unknown JSON properties are rejected so credential or token fields are never accepted or stored.

## Requirements

- Java 21
- Maven 3.9+
- PostgreSQL 18 (local service running on port `5432`, database `authops`)

## PostgreSQL Setup

Create the `authops` database if it does not already exist:

```sql
CREATE DATABASE authops;
```

Flyway automatically runs `src/main/resources/db/migration/V1__create_auth_events_table.sql` on application startup to create the `auth_events` table and indexes (`event_timestamp`, `username`, `realm`, `status`, `ip_address`). Hibernate is configured with `ddl-auto: validate` so schema changes are strictly controlled by Flyway.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `AUTHOPS_DB_HOST` | `localhost` | PostgreSQL host |
| `AUTHOPS_DB_PORT` | `5432` | PostgreSQL port |
| `AUTHOPS_DB_NAME` | `authops` | PostgreSQL database name |
| `AUTHOPS_DB_USERNAME` | `postgres` | PostgreSQL username |
| `AUTHOPS_DB_PASSWORD` | *(empty)* | PostgreSQL password (required at runtime) |

Set the password in PowerShell before starting the backend:

```powershell
$env:AUTHOPS_DB_PASSWORD = "<your-postgres-password>"
```

## Run

From `authops-backend`:

```powershell
mvn spring-boot:run
```

The service listens on port `8081`. Health is available at `http://localhost:8081/actuator/health`.

## API Endpoints

### `POST /api/v1/events`

Accepts and persists a `LOGIN` or `LOGIN_ERROR` event. Returns `202 Accepted` with the persisted event UUID.

```powershell
$body = @{
    eventType = "LOGIN"
    status = "SUCCESS"
    realm = "authops"
    username = "testuser"
    userId = "test-user-id"
    ipAddress = "127.0.0.1"
    timestamp = "2027-01-01T10:30:00Z"
} | ConvertTo-Json

Invoke-RestMethod `
    -Uri "http://localhost:8081/api/v1/events" `
    -Method Post `
    -ContentType "application/json" `
    -Body $body
```

### `GET /api/v1/events`

Retrieves persisted events with optional filters (`realm`, `status`, `username`, `ipAddress`, `startTime`, `endTime`) and pagination (`page`, `size`, `sort`).

```powershell
Invoke-RestMethod -Uri "http://localhost:8081/api/v1/events?realm=authops&status=SUCCESS&page=0&size=20"
```

### `GET /api/v1/events/{id}`

Retrieves a single persisted event by UUID (`404 Not Found` if missing).

```powershell
Invoke-RestMethod -Uri "http://localhost:8081/api/v1/events/<event-uuid>"
```

## Architecture

1. **Keycloak Event Listener (`authops-keycloak-listener`)**: Captures `LOGIN` and `LOGIN_ERROR` events and sends them asynchronously to `POST /api/v1/events`.
2. **Event Persistence (`auth_events`)**: Validates payloads and persists events in PostgreSQL via Flyway `V1`.
3. **Threat Detection & Risk Scoring**: Evaluates bounded sliding-window rules (`BRUTE_FORCE_001`, `PASSWORD_SPRAY_001`, `FAILURE_SPIKE_001`) and computes a `0–100` risk score (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
4. **Alert & Incident Management (`security_alerts`)**: Converts triggered detections into deduplicated persistent alerts (`OPEN` → `ACKNOWLEDGED` → `RESOLVED`) via Flyway `V2`.

## Alert Lifecycle & APIs

See [docs/api.md](../docs/api.md) for full endpoint documentation and [docs/threat-model.md](../docs/threat-model.md) for detection rules and risk scoring.

- `GET /api/v1/alerts` — Filter (`status`, `severity`, `realm`, `ruleId`, `username`, `sourceIp`, `startTime`, `endTime`) and paginate alerts.
- `GET /api/v1/alerts/{id}` — Retrieve a single alert with structured evidence.
- `PATCH /api/v1/alerts/{id}/status` — Transition alert status (`OPEN` → `ACKNOWLEDGED` / `RESOLVED`, `ACKNOWLEDGED` → `RESOLVED`).

## Database Schema (`auth_events` & `security_alerts`)

- `V1__create_auth_events_table.sql`: `auth_events` table with UUID primary key, UTC timestamps, and indexes.
- `V2__create_security_alerts_table.sql`: `security_alerts` table with UUID primary key, unique `active_fingerprint` constraint for concurrency-safe deduplication of active alerts, and indexes on `status`, `severity`, `realm`, `rule_id`, `username`, `source_ip`, and `last_seen_at`.

## Known Limitations

- Sliding-window detection state is in-memory per JVM instance and resets on restart.
- Alert-management endpoints are currently unauthenticated for local development; production requires authentication and RBAC.

## Test

Automated unit and integration tests use an isolated in-memory H2 database in PostgreSQL compatibility mode with Flyway enabled, so they never modify the development PostgreSQL database:

```powershell
mvn test
```

## Keycloak Listener Integration

Build the provider before starting Keycloak:

```powershell
Set-Location ..\keycloak-extension\authops-keycloak-listener
mvn package
Set-Location ..\..\infrastructure
docker compose up -d
```

The compose configuration mounts the provider JAR and defaults the backend URL to `http://host.docker.internal:8081/api/v1/events`. Override it with `AUTHOPS_BACKEND_URL` before starting Compose if needed. The listener delivers events asynchronously; connection and request timeouts are configurable with `AUTHOPS_CONNECT_TIMEOUT_MILLIS` and `AUTHOPS_REQUEST_TIMEOUT_MILLIS` (milliseconds, 1–10000).
