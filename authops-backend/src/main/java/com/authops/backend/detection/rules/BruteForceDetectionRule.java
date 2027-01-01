package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.DetectionRule;
import com.authops.backend.detection.Severity;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class BruteForceDetectionRule implements DetectionRule {

    public static final String RULE_ID = "BRUTE_FORCE_001";
    private static final String RULE_NAME = "Account Brute-Force Detection";

    private final DetectionProperties properties;

    public BruteForceDetectionRule(DetectionProperties properties) {
        this.properties = properties;
    }

    @Override
    public String getRuleId() {
        return RULE_ID;
    }

    @Override
    public String getRuleName() {
        return RULE_NAME;
    }

    @Override
    public Severity getSeverity() {
        return Severity.HIGH;
    }

    @Override
    public DetectionResult evaluate(DetectionContext context) {
        if (context.duplicateEvent() || !context.isFailure()) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        int threshold = properties.getBruteForce().getThreshold();
        int count = context.accountFailureCount();
        if (count < threshold) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("targetUsername", context.event().getUsername());
        evidence.put("realm", context.event().getRealm());
        evidence.put("sourceIp", context.event().getIpAddress());
        evidence.put("failedAttemptCount", count);
        evidence.put("threshold", threshold);
        evidence.put("windowMinutes", properties.getBruteForce().getWindow().toMinutes());

        return DetectionResult.triggered(
                RULE_ID,
                RULE_NAME,
                getSeverity(),
                "Repeated failed login attempts detected for account " + context.event().getUsername(),
                evidence);
    }
}
