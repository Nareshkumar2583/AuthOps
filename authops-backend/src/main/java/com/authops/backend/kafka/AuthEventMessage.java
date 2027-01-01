package com.authops.backend.kafka;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.UUID;

public record AuthEventMessage(
        @NotNull UUID eventId,
        @NotBlank String schemaVersion,
        @NotBlank @Pattern(regexp = "LOGIN|LOGIN_ERROR") String eventType,
        @NotBlank @Pattern(regexp = "SUCCESS|FAILURE") String status,
        @NotBlank @Size(max = 255) String realm,
        @NotBlank @Size(max = 255) String username,
        @Size(max = 255) String userId,
        @NotBlank @Size(max = 45) String ipAddress,
        @Size(max = 1000) String error,
        @NotNull Instant eventTimestamp,
        @NotNull Instant receivedAt) {

    public static final String CURRENT_SCHEMA_VERSION = "1.0";
}
