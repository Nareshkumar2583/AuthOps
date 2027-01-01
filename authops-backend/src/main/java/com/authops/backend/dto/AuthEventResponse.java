package com.authops.backend.dto;

import com.authops.backend.model.AuthEvent;

import java.time.Instant;
import java.util.UUID;

public record AuthEventResponse(
        UUID id,
        String eventType,
        String status,
        String realm,
        String username,
        String userId,
        String ipAddress,
        String error,
        Instant eventTimestamp,
        Instant receivedAt) {

    public static AuthEventResponse from(AuthEvent event) {
        return new AuthEventResponse(
                event.getId(),
                event.getEventType(),
                event.getStatus(),
                event.getRealm(),
                event.getUsername(),
                event.getUserId(),
                event.getIpAddress(),
                event.getError(),
                event.getEventTimestamp(),
                event.getReceivedAt());
    }
}
