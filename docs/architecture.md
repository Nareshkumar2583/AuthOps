# AuthOps System Architecture

## Overview

AuthOps is an independent Identity Security Intelligence Platform integrated with Keycloak. Keycloak remains the identity provider; AuthOps consumes authentication telemetry (`LOGIN` and `LOGIN_ERROR`), persists events, runs rule-based threat detection, scores risk, manages deduplicated security alerts, and surfaces SOC analytics in a React dashboard.

## Architecture Diagram

```text
Keycloak 26.2.5
    |
    v (Java SPI: authops-listener, async HTTP POST)
Spring Boot Collector (POST /api/v1/events)
    |
    +---> [Kafka Mode: authops.authentication.events] ---> AuthEventKafkaConsumer ---> [DLQ: authops.dead-letter]
    |
    v (Direct or Kafka Consumer, idempotent via external_event_id)
PostgreSQL 18 (auth_events, security_alerts, audit_logs)
    |
    v
Threat Detection Engine (SlidingWindowTracker + DetectionRuleRegistry)
    |
    v
Risk Scoring Service (0-100, LOW/MEDIUM/HIGH/CRITICAL)
    |
    v
Alert & Incident Management (Fingerprint Deduplication + Status Lifecycle)
    |
    v (REST APIs + Spring Security OAuth2 JWT RBAC)
React SOC Dashboard (Vite + TypeScript + Tailwind + Recharts)

Observability:
  Spring Boot Actuator (/actuator/prometheus) ---> Prometheus ---> Grafana
```

## Key Design Decisions

1. **Non-Blocking Keycloak Listener:** `AuthOpsEventListener` uses `java.net.http.HttpClient.sendAsync` with bounded connect/request timeouts (`500ms`/`1000ms` default) so backend outages never block Keycloak logins.
2. **Failure Isolation:** Event persistence (`auth_events`) is isolated from detection/alert failures so telemetry is never silently lost.
3. **Database-Backed Deduplication:** Active alerts use a `UNIQUE (active_fingerprint)` constraint and `PESSIMISTIC_WRITE` row locks to prevent duplicate active alerts under concurrency.
4. **Optional Kafka Pipeline:** Enabled via `AUTHOPS_KAFKA_ENABLED=true` using KRaft (no Zookeeper) with retries and a dead-letter topic (`authops.dead-letter`).
