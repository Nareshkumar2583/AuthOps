package com.authops.backend.detection;

import java.time.Instant;
import java.util.Map;

public record DetectionResult(
        String ruleId,
        String ruleName,
        boolean triggered,
        Severity severity,
        String summary,
        Map<String, Object> evidence,
        Instant evaluatedAt) {

    public static DetectionResult notTriggered(String ruleId, String ruleName, Severity severity) {
        return new DetectionResult(
                ruleId,
                ruleName,
                false,
                severity,
                "Threshold not exceeded",
                Map.of(),
                Instant.now());
    }

    public static DetectionResult triggered(
            String ruleId,
            String ruleName,
            Severity severity,
            String summary,
            Map<String, Object> evidence) {
        return new DetectionResult(
                ruleId,
                ruleName,
                true,
                severity,
                summary,
                Map.copyOf(evidence),
                Instant.now());
    }
}
