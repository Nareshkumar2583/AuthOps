package com.authops.backend.alert;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AlertResponse(
        UUID id,
        String ruleId,
        String ruleName,
        String severity,
        String title,
        String description,
        String realm,
        String username,
        String sourceIp,
        Integer riskScore,
        String status,
        Long occurrenceCount,
        Instant firstSeenAt,
        Instant lastSeenAt,
        Instant acknowledgedAt,
        Instant resolvedAt,
        Map<String, Object> evidence) {
}
