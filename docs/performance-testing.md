# AuthOps Performance & Load Testing

## Load Test Script
A reproducible `k6` script is provided at [infrastructure/load-tests/events-load-test.js](../infrastructure/load-tests/events-load-test.js).

### Run Locally (via `k6` CLI or Docker)
```powershell
# Using k6 CLI
k6 run infrastructure/load-tests/events-load-test.js

# Or via Docker against the Compose stack
docker run --rm --network infrastructure_default `
  -v "E:\AuthOps\infrastructure\load-tests:/scripts:ro" `
  -e AUTHOPS_BASE_URL=http://authops-backend:8081 `
  grafana/k6 run /scripts/events-load-test.js
```

## Measured Benchmark Results (Docker Compose + Kafka + PostgreSQL 18)

Executed for 60s (`10 → 25` virtual users) against `authops-backend` (`POST /api/v1/events` publishing to `authops.authentication.events` on Kafka 3.8.1 and consuming into PostgreSQL 18):

| Metric | Measured Result |
| --- | --- |
| Total Requests (`202 Accepted`) | `7,337` |
| Throughput | `122.12 req/s` |
| Error Rate (`http_req_failed`) | `0.00%` (`0 / 7,337`) |
| Average Latency | `5.47 ms` |
| Median Latency (`p50`) | `4.73 ms` |
| `p90` Latency | `7.69 ms` |
| `p95` Latency | `9.31 ms` (threshold: `< 500 ms`) |
| Max Latency | `566.64 ms` |
