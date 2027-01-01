
package com.authops.keycloak;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Locale;
import java.util.logging.Logger;

public class AuthOpsEventListenerFactory
        implements EventListenerProviderFactory {

    public static final String ID = "authops-listener";
    private static final Logger LOGGER =
            Logger.getLogger(AuthOpsEventListenerFactory.class.getName());

    private HttpClient httpClient;
    private URI backendUri;
    private Duration requestTimeout;

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new AuthOpsEventListener(httpClient, backendUri, requestTimeout);
    }

    @Override
    public void init(Config.Scope config) {
        String configuredBackendUrl = config.get("backend-url");
        int connectTimeoutMillis = config.getInt("connect-timeout-millis", 500);
        int configuredRequestTimeoutMillis = config.getInt("request-timeout-millis", 1000);
        validateTimeout("connect-timeout-millis", connectTimeoutMillis);
        validateTimeout("request-timeout-millis", configuredRequestTimeoutMillis);

        if (configuredBackendUrl == null || configuredBackendUrl.isBlank()) {
            LOGGER.warning("AuthOps event delivery is disabled: backend-url is not configured");
            backendUri = null;
        } else {
            backendUri = parseBackendUri(configuredBackendUrl);
        }

        httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(connectTimeoutMillis))
                .build();
        requestTimeout = Duration.ofMillis(configuredRequestTimeoutMillis);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    private URI parseBackendUri(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("AuthOps backend-url must be a valid HTTP(S) URL", exception);
        }

        String scheme = uri.getScheme();
        if (scheme == null
                || (!scheme.toLowerCase(Locale.ROOT).equals("http")
                && !scheme.toLowerCase(Locale.ROOT).equals("https"))
                || uri.getHost() == null
                || uri.getUserInfo() != null
                || uri.getQuery() != null
                || uri.getFragment() != null) {
            throw new IllegalArgumentException("AuthOps backend-url must be an absolute HTTP(S) URL without credentials");
        }
        return uri;
    }

    private void validateTimeout(String name, int timeoutMillis) {
        if (timeoutMillis < 1 || timeoutMillis > 10000) {
            throw new IllegalArgumentException(name + " must be between 1 and 10000 milliseconds");
        }
    }

    @Override
    public String getId() {
        return ID;
    }
}
