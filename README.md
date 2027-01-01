# AuthOps — Identity Security Intelligence Platform

AuthOps is an independent Identity Security Intelligence and Authentication Monitoring Platform integrated with **Keycloak 26.2.5**. It captures authentication events, persists telemetry in PostgreSQL, evaluates rule-based threat detections, computes risk scores, manages deduplicated security alerts, and provides a React SOC dashboard.

## Problem Statement

Identity providers like Keycloak emit raw login events, but lack built-in sliding-window threat correlation (brute force, password spraying, failure spikes), risk scoring, deduplicated alert triage, and SOC investigation timelines. AuthOps adds an independent security analytics layer without replacing Keycloak.

## Key Features

- **Keycloak Event Listener SPI (`authops-listener`):** Captures `LOGIN` and `LOGIN_ERROR` events asynchronously without blocking logins.
- **Event Collector & Persistence:** Validated REST ingestion (`POST /api/v1/events`) + PostgreSQL 18 + Flyway (`V1`–`V4`).
- **Rule-Based Threat Detection:** `BRUTE_FORCE_001`, `PASSWORD_SPRAY_001`, `FAILURE_SPIKE_001`, `IMPOSSIBLE_TRAVEL_001`, `SESSION_ANOMALY_001`.
- **Risk Scoring & Alert Lifecycle:** `0–100` risk scoring (`LOW`–`CRITICAL`), database-locked fingerprint deduplication, and `OPEN → ACKNOWLEDGED → RESOLVED` triage.
- **Spring Security OIDC + RBAC:** Keycloak JWT validation with `ADMIN`, `SECURITY_ANALYST`, and `VIEWER` roles + `audit_logs`.
- **Optional Kafka Streaming:** KRaft-mode async event pipeline with retries and dead-letter queue (`authops.dead-letter`).
- **Observability:** Micrometer Prometheus metrics (`/actuator/prometheus`), Grafana dashboard, and correlation IDs.
- **React SOC Dashboard:** Overview, Authentication Events, Security Alerts, Threat Detection, Investigation Timeline, Analytics, and Settings.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full system diagram and design decisions.

## Technology Stack

- **Backend:** Java 21, Spring Boot 3.4.5, Spring Security (OAuth2 Resource Server), Spring Data JPA, Flyway, Spring Kafka, Micrometer Prometheus
- **Database & Streaming:** PostgreSQL 18, Apache Kafka 3.9 (KRaft)
- **Identity Provider:** Keycloak 26.2.5 + Custom Java SPI
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS, Recharts, Vitest
- **Observability & DevOps:** Prometheus, Grafana, Docker Compose, GitHub Actions, k6

## Quick Start

### Option A: Full Docker Compose Stack
See [docs/deployment.md](docs/deployment.md):
```powershell
cd infrastructure
cp .env.example .env
docker compose up -d --build
```

### Option B: Local Development
1. **Backend (`authops-backend`):**
   ```powershell
   $env:AUTHOPS_DB_PASSWORD = "<your-postgres-password>"
   cd authops-backend
   mvn spring-boot:run
   ```
2. **Frontend (`authops-frontend`):**
   ```powershell
   cd authops-frontend
   npm install
   npm run dev
   ```
   Open `http://localhost:5173`.

## API Examples

See [docs/api.md](docs/api.md) for full request/response schemas and [docs/threat-model.md](docs/threat-model.md) for threat modeling.

## Screenshots

### SOC Dashboard — Overview
![AuthOps SOC Overview](docs/screenshots/dashboard-overview.png)

### Security Alerts Triage
![AuthOps Security Alerts](docs/screenshots/dashboard-alerts.png)

### Threat Detection Rules & Risk Weights
![AuthOps Threat Detection](docs/screenshots/dashboard-detection.png)

### Prometheus Targets & Grafana
![AuthOps Prometheus Targets](docs/screenshots/prometheus-targets.png)
![AuthOps Grafana](docs/screenshots/grafana-home.png)

## Testing

```powershell
# Backend (unit, JPA, Security RBAC, EmbeddedKafka, Detection, Alert lifecycle)
cd authops-backend
mvn test

# Frontend (Vitest + React Testing Library)
cd authops-frontend
npm test
npm run build
```

## Security Considerations & Limitations

- See [docs/security.md](docs/security.md) for RBAC, token handling, and production TLS requirements.
- Sliding-window detection state is in-memory per backend instance (Kafka Streams / Redis state stores are planned for horizontal scaling).

## Module Documentation

- [Backend Collector & Detection](authops-backend/README.md)
- [React SOC Dashboard](authops-frontend/README.md)
- [Keycloak Event Listener SPI](keycloak-extension/authops-keycloak-listener/README.md)
- [Infrastructure & Docker Compose](infrastructure/README.md)

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.
