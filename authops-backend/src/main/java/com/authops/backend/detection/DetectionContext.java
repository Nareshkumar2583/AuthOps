package com.authops.backend.detection;

import com.authops.backend.model.AuthEvent;

import java.time.Instant;
import java.util.OptionalDouble;

public record DetectionContext(
        AuthEvent event,
        boolean duplicateEvent,
        Instant windowEnd,
        int accountFailureCount,
        int ipDistinctAccountCount,
        int ipFailureCount,
        int totalFailuresInWindow,
        OptionalDouble baselineAverageFailures,
        int baselineWindowCount) {

    public boolean isFailure() {
        return event != null && "FAILURE".equalsIgnoreCase(event.getStatus());
    }
}
