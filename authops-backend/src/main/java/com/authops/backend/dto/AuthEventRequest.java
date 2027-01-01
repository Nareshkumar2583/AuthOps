package com.authops.backend.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record AuthEventRequest(
        @NotBlank
        @Pattern(regexp = "LOGIN|LOGIN_ERROR", message = "must be LOGIN or LOGIN_ERROR")
        String eventType,

        @NotBlank
        @Pattern(regexp = "SUCCESS|FAILURE", message = "must be SUCCESS or FAILURE")
        String status,

        @NotBlank
        @Size(max = 255)
        String realm,

        @NotBlank
        @Size(max = 255)
        String username,

        @Size(max = 255)
        String userId,

        @NotBlank
        @Size(max = 45)
        String ipAddress,

        @Size(max = 1000)
        String error,

        @NotNull
        Instant timestamp) {

    @JsonAnySetter
    public void rejectUnknownProperty(String propertyName, JsonNode ignoredValue) {
        throw new IllegalArgumentException("Unsupported property: " + propertyName);
    }
}
