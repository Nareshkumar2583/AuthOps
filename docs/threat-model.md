# AuthOps Identity Threat Model & Detection Methodology

> **Scope & Disclaimer:** AuthOps Day 4 implements deterministic, rule-based security analytics over Keycloak authentication events (`LOGIN` and `LOGIN_ERROR`). Risk scores and thresholds are initial engineering defaults, not machine-learning models or validated statistical probabilities.

---

## 1. Threat Scenarios

| Scenario | Description | Primary Signal |
| --- | --- | --- |
| **Account Brute-Force** | An attacker repeatedly guesses passwords against a single target account within a short window. | High volume of `FAILURE` events for one `(realm, username)` pair. |
| **Password Spraying** | An attacker tests a small number of common passwords across many distinct accounts from one source IP to evade per-account lockouts. | High count of distinct `username` values with `FAILURE` events from a single `ipAddress`. |
| **Authentication Failure Spike** | A broad surge in failed logins across the platform caused by credential stuffing, botnets, misconfigured clients, or an outage. | Elevated total `FAILURE` count in a time window compared against historical baseline windows. |

---

## 2. Detection Rules

All rules implement `com.authops.backend.detection.DetectionRule`, are registered via `DetectionRuleRegistry`, and evaluate a `DetectionContext` snapshot produced by `SlidingWindowTracker`.

### `BRUTE_FORCE_001` — Account Brute-Force Detection
- **Severity:** `HIGH`
- **Condition:** `accountFailureCount >= threshold` for the same `(realm, username)` within the configured window.
- **Default Threshold:** `10` failed attempts within `5 minutes` (`PT5M`).
- **Evidence:** `targetUsername`, `realm`, `sourceIp`, `failedAttemptCount`, `threshold`, `windowMinutes`.

### `PASSWORD_SPRAY_001` — Password Spraying Detection
- **Severity:** `HIGH`
- **Condition:** `ipDistinctAccountCount >= distinctAccountsThreshold` for the same `ipAddress` within the configured window. Counts **distinct** usernames, so repeated failures against one account do not trigger this rule.
- **Default Threshold:** `20` distinct accounts within `5 minutes` (`PT5M`).
- **Evidence:** `sourceIp`, `distinctAccountCount`, `totalFailureCount`, `threshold`, `windowMinutes`.

### `FAILURE_SPIKE_001` — Authentication Failure Spike Detection
- **Severity:** `MEDIUM`
- **Condition:** `totalFailuresInWindow >= threshold`, and when sufficient baseline history exists (`baselineWindowCount >= minBaselineWindows` and `baselineAverage > 0`), `totalFailuresInWindow >= baselineAverage * baselineMultiplier`.
- **Default Thresholds:** `50` failures within `5 minutes` (`PT5M`), `baselineMultiplier = 2.0`, `minBaselineWindows = 3`, `maxBaselineWindows = 12`.
- **Evidence:** `totalFailures`, `threshold`, `windowMinutes`, `baselineStatus` (`AVAILABLE` or `INSUFFICIENT_HISTORY`), `baselineWindowCount`, and when available `baselineAverage`, `baselineMultiplier`, and `spikeRatio`.

---

## 3. Threshold Configuration

All thresholds and risk weights are externalized in `authops-backend/src/main/resources/application.yml` under `authops.detection`:

```yaml
authops:
  detection:
    max-tracked-event-ids: 10000
    max-tracked-keys: 5000
    max-events-per-key: 500
    repeated-ip-threshold: 5
    brute-force:
      threshold: 10
      window: 5m
    password-spray:
      distinct-accounts-threshold: 20
      window: 5m
    failure-spike:
      threshold: 50
      window: 5m
      baseline-multiplier: 2.0
      min-baseline-windows: 3
      max-baseline-windows: 12
    risk-weights:
      repeated-failed-attempts: 25
      multiple-accounts-targeted: 30
      repeated-source-ip-activity: 20
      failure-spike: 15
      correlated-signals: 10
```

---

## 4. Risk-Scoring Methodology

`RiskScoringService` evaluates each failed authentication event and produces a `RiskAssessment` (`score`, `level`, `contributingSignals`):

| Signal | Default Weight | Condition |
| --- | --- | --- |
| `REPEATED_FAILED_ATTEMPTS` | `+25` | `BRUTE_FORCE_001` triggered |
| `MULTIPLE_ACCOUNTS_TARGETED` | `+30` | `PASSWORD_SPRAY_001` triggered |
| `REPEATED_SOURCE_IP_ACTIVITY` | `+20` | `ipFailureCount >= repeated-ip-threshold` (default `5`) |
| `FAILURE_SPIKE` | `+15` | `FAILURE_SPIKE_001` triggered |
| `CORRELATED_SUSPICIOUS_SIGNALS` | `+10` | 2 or more distinct rules triggered |

- **Clamping:** Final score is clamped to `[0, 100]`.
- **Deduplication:** Triggered rule IDs are collected in a `Set` so the same signal is never counted twice.
- **Classification:**
  - `LOW`: `0–24`
  - `MEDIUM`: `25–49`
  - `HIGH`: `50–74`
  - `CRITICAL`: `75–100`

---

## 5. False-Positive Considerations

- **Shared NAT / Corporate Proxy IPs:** Multiple legitimate users behind one NAT gateway failing logins concurrently can resemble password spraying or repeated source IP activity. Tune `distinct-accounts-threshold` and `repeated-ip-threshold` per environment, or add trusted-IP allowlists in a future milestone.
- **Misconfigured OAuth Clients / Expired Passwords:** A broken automated script or mobile app retrying invalid credentials can trigger `BRUTE_FORCE_001` or `FAILURE_SPIKE_001`.
- **Normal Login Activity:** `SUCCESS` events do not increment failure counters and always evaluate to `LOW` (`0`).

---

## 6. Known Limitations

1. **Single-Node In-Memory State:** `SlidingWindowTracker` stores sliding-window state in bounded in-memory collections (`LinkedHashMap` with LRU eviction and per-key caps). State is not shared across horizontally scaled backend instances and is lost on JVM restart.
2. **Container/Proxy IP Attribution:** Without `X-Forwarded-For` trust configuration, `ipAddress` reflects the immediate proxy or Docker bridge IP (`172.19.0.1` in local Compose).
3. **Alert Persistence:** Detection results are currently logged and returned in the ingestion response (`POST /api/v1/events`); persistent alert storage and notification webhooks are planned for later milestones.

---

## 7. Future Improvements

- **Distributed State & Streaming:** Move sliding-window aggregation to Redis or Kafka Streams so detection scales horizontally and survives restarts.
- **Alert Entities & Lifecycle:** Persist triggered alerts in PostgreSQL (`alerts` table) with `OPEN`, `ACKNOWLEDGED`, and `RESOLVED` statuses.
- **Additional Rules:** Impossible travel / geo-velocity, anomalous login hours, and credential-stuffing ASN correlation.
- **Trusted Allowlists & Suppression:** Per-realm allowlists for known CI/CD runners and corporate VPN egress IPs.
