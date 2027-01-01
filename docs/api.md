# AuthOps Backend REST API Documentation

Base URL: `http://localhost:8081`

> **Security Note:** In local development, endpoints are unauthenticated to simplify integration testing. Production deployment **must** enforce authentication (e.g., OAuth2/JWT) and role-based authorization (RBAC) on all event query and alert-management endpoints.

---

## 1. Health Check

### `GET /actuator/health`
Returns service health (`UP`).

```json
{
  "status": "UP"
}
```

---

## 2. Authentication Events

### `POST /api/v1/events`
Ingests a Keycloak `LOGIN` or `LOGIN_ERROR` event, validates the payload, persists it to PostgreSQL, runs rule-based threat detection + risk scoring, and creates/updates persistent security alerts when rules trigger. Unknown properties (such as passwords or tokens) are rejected with `400 Bad Request`.

**Response (`202 Accepted`):**
```json
{
  "id": "b04fe0f6-12fd-45d5-bf79-e76b0eab2e2c",
  "message": "Authentication event accepted",
  "status": "FAILURE",
  "riskScore": 45,
  "riskLevel": "MEDIUM",
  "triggeredRules": ["BRUTE_FORCE_001"]
}
```

### `GET /api/v1/events`
Queries persisted events with optional filters (`realm`, `status`, `username`, `ipAddress`, `startTime`, `endTime`) and pagination (`page`, `size`, `sort`).

### `GET /api/v1/events/{id}`
Retrieves a single persisted event by UUID (`404 Not Found` if missing).

---

## 3. Security Alerts

### `GET /api/v1/alerts`
Lists persisted security alerts with optional filters and pagination.

**Query Parameters:**
- `status` (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`)
- `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `realm`
- `ruleId` (`BRUTE_FORCE_001`, `PASSWORD_SPRAY_001`, `FAILURE_SPIKE_001`)
- `username`
- `sourceIp`
- `startTime` / `endTime` (ISO-8601 UTC timestamps, filtered against `lastSeenAt`)
- `page`, `size`, `sort` (default `lastSeenAt,desc`)

### `GET /api/v1/alerts/{id}`
Retrieves a single security alert by UUID (`404 Not Found` if missing).

**Response (`200 OK`):**
```json
{
  "id": "8e31c8b0-5d9a-4b4e-9d61-2f4c1f7b8a10",
  "ruleId": "BRUTE_FORCE_001",
  "ruleName": "Account Brute-Force Detection",
  "severity": "HIGH",
  "title": "Repeated failed login attempts",
  "description": "Repeated failed login attempts detected for account testuser",
  "realm": "authops",
  "username": "testuser",
  "sourceIp": "127.0.0.1",
  "riskScore": 65,
  "status": "OPEN",
  "occurrenceCount": 10,
  "firstSeenAt": "2027-01-01T10:30:00Z",
  "lastSeenAt": "2027-01-01T10:32:15Z",
  "acknowledgedAt": null,
  "resolvedAt": null,
  "evidence": {
    "targetUsername": "testuser",
    "realm": "authops",
    "sourceIp": "127.0.0.1",
    "failedAttemptCount": 10,
    "threshold": 10,
    "windowMinutes": 5
  }
}
```

### `PATCH /api/v1/alerts/{id}/status`
Transitions an alert's lifecycle status.

**Valid Transitions:**
- `OPEN` → `ACKNOWLEDGED`
- `OPEN` → `RESOLVED`
- `ACKNOWLEDGED` → `RESOLVED`

Invalid transitions (e.g., `RESOLVED` → `OPEN` or same-state transitions) return `400 Bad Request`.

**Request Body:**
```json
{
  "status": "ACKNOWLEDGED"
}
```

**Error Codes:**
- `400 Bad Request`: Invalid status transition, malformed JSON, or invalid UUID.
- `404 Not Found`: Alert ID does not exist.
- `500 Internal Server Error`: Unexpected server/database failure (no stack traces exposed).
