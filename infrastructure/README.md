# AuthOps Infrastructure

Docker Compose, Prometheus, Grafana, and k6 load-testing configuration for running the full AuthOps stack.

## Services

- `postgres` (`postgres:18-alpine`)
- `kafka` (`apache/kafka:3.8.1`, KRaft mode)
- `keycloak` (`quay.io/keycloak/keycloak:26.2` with `authops-listener` SPI)
- `authops-backend` (Spring Boot on port `8081`)
- `authops-frontend` (Nginx + React SOC Dashboard on port `3000`)
- `prometheus` (port `9090`)
- `grafana` (port `3001`)

## Usage

```powershell
cp .env.example .env
# Set AUTHOPS_DB_PASSWORD and KC_BOOTSTRAP_ADMIN_PASSWORD in .env
docker compose up -d --build
```

See [../docs/deployment.md](../docs/deployment.md) and [../docs/performance-testing.md](../docs/performance-testing.md) for details.
