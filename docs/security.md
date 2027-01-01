# AuthOps Security & Access Control

## Authentication & RBAC
- **Backend:** Spring Security OAuth2 Resource Server validating Keycloak RS256 JWTs (`AUTHOPS_KEYCLOAK_JWK_SET_URI`).
- **Frontend:** OpenID Connect Authorization Code Flow with PKCE (`VITE_AUTH_ENABLED=true`). Access tokens are kept in memory only—never in `localStorage`.
- **Roles:**
  - `VIEWER`: Read-only access to `/api/v1/events/**`, `/api/v1/alerts`, `/api/v1/alerts/*`, `/api/v1/analytics/**`, `/api/v1/detection/rules`.
  - `SECURITY_ANALYST`: `VIEWER` permissions + `PATCH /api/v1/alerts/{id}/status`.
  - `ADMIN`: `SECURITY_ANALYST` permissions + `/api/v1/audit-logs/**`.

## Hardening
- **No Credential Storage:** `AuthEventRequest` rejects unknown JSON fields via `@JsonAnySetter` so passwords or tokens are never accepted or logged.
- **Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Audit Logging:** All alert status changes (`ALERT_ACKNOWLEDGED`, `ALERT_RESOLVED`) and `ACCESS_DENIED` events are persisted to `audit_logs`.
- **Production Note:** Terminate TLS/HTTPS at a reverse proxy (Nginx/Traefik/ALB) in front of Keycloak, the backend, and the frontend, and manage secrets via a vault or orchestrator secret store.
