package com.authops.backend.alert;

import jakarta.validation.constraints.NotNull;

public record AlertStatusUpdateRequest(@NotNull AlertStatus status) {
}
