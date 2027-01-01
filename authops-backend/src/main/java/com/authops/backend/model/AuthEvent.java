package com.authops.backend.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "auth_events",
        indexes = {
                @Index(name = "idx_auth_events_event_timestamp", columnList = "event_timestamp"),
                @Index(name = "idx_auth_events_username", columnList = "username"),
                @Index(name = "idx_auth_events_realm", columnList = "realm"),
                @Index(name = "idx_auth_events_status", columnList = "status"),
                @Index(name = "idx_auth_events_ip_address", columnList = "ip_address")
        }
)
public class AuthEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "external_event_id", unique = true)
    private UUID externalEventId;

    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(name = "status", nullable = false, length = 32)
    private String status;

    @Column(name = "realm", nullable = false, length = 255)
    private String realm;

    @Column(name = "username", nullable = false, length = 255)
    private String username;

    @Column(name = "user_id", length = 255)
    private String userId;

    @Column(name = "ip_address", nullable = false, length = 45)
    private String ipAddress;

    @Column(name = "error", length = 1000)
    private String error;

    @Column(name = "event_timestamp", nullable = false)
    private Instant eventTimestamp;

    @Column(name = "received_at", nullable = false, updatable = false)
    private Instant receivedAt;

    protected AuthEvent() {
    }

    public AuthEvent(
            String eventType,
            String status,
            String realm,
            String username,
            String userId,
            String ipAddress,
            String error,
            Instant eventTimestamp,
            Instant receivedAt) {
        this.eventType = eventType;
        this.status = status;
        this.realm = realm;
        this.username = username;
        this.userId = userId;
        this.ipAddress = ipAddress;
        this.error = error;
        this.eventTimestamp = eventTimestamp;
        this.receivedAt = receivedAt;
    }

    public UUID getId() {
        return id;
    }

    public UUID getExternalEventId() {
        return externalEventId;
    }

    public void setExternalEventId(UUID externalEventId) {
        this.externalEventId = externalEventId;
    }

    public String getEventType() {
        return eventType;
    }

    public String getStatus() {
        return status;
    }

    public String getRealm() {
        return realm;
    }

    public String getUsername() {
        return username;
    }

    public String getUserId() {
        return userId;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getError() {
        return error;
    }

    public Instant getEventTimestamp() {
        return eventTimestamp;
    }

    public Instant getReceivedAt() {
        return receivedAt;
    }
}
