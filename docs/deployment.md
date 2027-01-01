# AuthOps Deployment Guide

## 1. Local Full-Stack Docker Compose Deployment

1. Build the Keycloak listener JAR:
   ```powershell
   cd keycloak-extension/authops-keycloak-listener
   mvn package
   ```
2. Configure environment variables:
   ```powershell
   cd ../../infrastructure
   cp .env.example .env
   # Edit .env and set AUTHOPS_DB_PASSWORD and KC_BOOTSTRAP_ADMIN_PASSWORD
   ```
3. Start all services (PostgreSQL 18, Kafka KRaft, Keycloak 26.2, Backend, Frontend, Prometheus, Grafana):
   ```powershell
   docker compose up -d --build
   ```
4. Access endpoints:
   - React SOC Dashboard: `http://localhost:3000`
   - Backend API & Health: `http://localhost:8081/actuator/health`
   - Keycloak Admin: `http://localhost:8080`
   - Prometheus: `http://localhost:9090`
   - Grafana: `http://localhost:3001`

5. Shutdown:
   ```powershell
   docker compose down
   ```

## 2. Production Considerations
- Place an HTTPS reverse proxy (Nginx/Caddy/Traefik) in front of Keycloak and the frontend.
- Replace `start-dev` on Keycloak with `start` + production TLS/hostname configuration.
- Schedule regular `pg_dump` backups for `authops_pgdata`.
- Set container CPU/memory limits and isolate internal services (`postgres`, `kafka`) on a private Docker network without host port exposure.
