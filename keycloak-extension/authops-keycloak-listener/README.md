# AuthOps Keycloak Event Listener (`authops-keycloak-listener`)

Java 21 Keycloak 26.2.5 `EventListenerProvider` SPI (`providerId = authops-listener`) that captures `LOGIN` and `LOGIN_ERROR` events and forwards them asynchronously via `java.net.http.HttpClient` to the AuthOps backend (`POST /api/v1/events`).

## Security & Resilience

- Never forwards passwords, access tokens, refresh tokens, or client secrets.
- Uses configurable connect/request timeouts (`500ms`/`1000ms` default) and non-blocking `sendAsync` so backend outages never block Keycloak logins.

## Build

```powershell
mvn package
```

The shaded JAR is mounted into Keycloak at `/opt/keycloak/providers/authops-keycloak-listener.jar`.
