
package com.authops.keycloak;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.logging.Logger;

public class AuthOpsEventListener implements EventListenerProvider {

    private static final Logger LOGGER =
            Logger.getLogger(AuthOpsEventListener.class.getName());

    private final HttpClient httpClient;
    private final URI backendUri;
    private final Duration requestTimeout;

    public AuthOpsEventListener(HttpClient httpClient, URI backendUri, Duration requestTimeout) {
        this.httpClient = httpClient;
        this.backendUri = backendUri;
        this.requestTimeout = requestTimeout;
    }

    @Override
    public void onEvent(Event event) {

        EventType type = event.getType();

        if (type != EventType.LOGIN && type != EventType.LOGIN_ERROR) {
            return;
        }

        String status = type == EventType.LOGIN
                ? "SUCCESS"
                : "FAILURE";

        String username = event.getDetails() == null
                ? null
                : event.getDetails().get("username");

        LOGGER.info(() -> String.format(
                "AUTHOPS_EVENT status=%s realm=%s username=%s userId=%s ipAddress=%s error=%s",
                status,
                safe(event.getRealmName()),
                safe(username),
                safe(event.getUserId()),
                safe(event.getIpAddress()),
                safe(event.getError())
        ));

        if (backendUri != null) {
            deliver(event, status, username);
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // Admin events will be implemented in a later milestone.
    }

    private String safe(String value) {
        if (value == null) {
            return "unknown";
        }

        // Prevent log injection through control characters.
        return value.replaceAll("[\\p{Cntrl}]", "_");
    }

    private void deliver(Event event, String status, String username) {
        String payload = toJson(event, status, username);
        HttpRequest request = HttpRequest.newBuilder(backendUri)
                .timeout(requestTimeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(payload))
                .build();

        try {
            httpClient.sendAsync(request, HttpResponse.BodyHandlers.discarding())
                    .whenComplete((response, failure) -> {
                        if (failure != null) {
                            LOGGER.warning(() -> "AuthOps event delivery failed: "
                                    + failure.getClass().getSimpleName());
                        } else if (response.statusCode() < 200 || response.statusCode() >= 300) {
                            LOGGER.warning(() -> "AuthOps event delivery rejected with HTTP "
                                    + response.statusCode());
                        }
                    });
        } catch (RuntimeException exception) {
            LOGGER.warning(() -> "AuthOps event delivery failed: "
                    + exception.getClass().getSimpleName());
        }
    }

    private String toJson(Event event, String status, String username) {
        return "{"
                + "\"eventType\":" + jsonString(event.getType().name()) + ","
                + "\"status\":" + jsonString(status) + ","
                + "\"realm\":" + jsonString(event.getRealmName()) + ","
                + "\"username\":" + jsonString(username) + ","
                + "\"userId\":" + jsonString(event.getUserId()) + ","
                + "\"ipAddress\":" + jsonString(event.getIpAddress()) + ","
                + "\"error\":" + jsonString(event.getError()) + ","
                + "\"timestamp\":" + jsonString(Instant.ofEpochMilli(event.getTime()).toString())
                + "}";
    }

    private String jsonString(String value) {
        if (value == null) {
            return "null";
        }

        StringBuilder escaped = new StringBuilder(value.length() + 2).append('"');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (character < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) character));
                    } else {
                        escaped.append(character);
                    }
                }
            }
        }
        return escaped.append('"').toString();
    }

    @Override
    public void close() {
        // No resources to release yet.
    }
}
