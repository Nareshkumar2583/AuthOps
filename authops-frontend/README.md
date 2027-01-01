# AuthOps SOC Dashboard (`authops-frontend`)

React + TypeScript + Vite + Tailwind CSS + Recharts frontend for the AuthOps Identity Security Intelligence Platform.

## Features

- **Overview:** Real-time authentication KPIs, failure rate, active/critical alerts, and activity trends.
- **Authentication Events:** Searchable, paginated Keycloak event log (`LOGIN`, `LOGIN_ERROR`).
- **Security Alerts & Details:** Filtering, sorting, evidence inspection, and `OPEN → ACKNOWLEDGED → RESOLVED` triage.
- **Threat Detection:** Live view of registered detection rules, thresholds, and risk scoring weights.
- **Investigation Timeline:** Chronological correlation of events, alerts, and analyst transitions.
- **Analytics & Settings:** Time-windowed trends (`1h`, `24h`, `7d`, `30d`) and backend health status.
- **Keycloak OIDC PKCE:** Optional Authorization Code Flow with PKCE (`VITE_AUTH_ENABLED=true`) with in-memory token storage.

## Commands

```powershell
npm install
npm run dev      # Start dev server on http://localhost:5173
npm test         # Run Vitest + React Testing Library tests
npm run build    # TypeScript check + production Vite bundle
```
