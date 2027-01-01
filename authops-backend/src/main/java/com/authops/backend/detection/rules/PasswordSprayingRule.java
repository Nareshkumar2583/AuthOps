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
public class PasswordSprayingRule implements DetectionRule {

    public static final String RULE_ID = "PASSWORD_SPRAY_001";
    private static final String RULE_NAME = "Password Spraying Detection";

    private final DetectionProperties properties;

    public PasswordSprayingRule(DetectionProperties properties) {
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

        int threshold = properties.getPasswordSpray().getDistinctAccountsThreshold();
        int distinctAccounts = context.ipDistinctAccountCount();
        if (distinctAccounts < threshold) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("sourceIp", context.event().getIpAddress());
        evidence.put("distinctAccountCount", distinctAccounts);
        evidence.put("totalFailureCount", context.ipFailureCount());
        evidence.put("threshold", threshold);
        evidence.put("windowMinutes", properties.getPasswordSpray().getWindow().toMinutes());

        return DetectionResult.triggered(
                RULE_ID,
                RULE_NAME,
                getSeverity(),
                "Multiple distinct accounts targeted from source IP " + context.event().getIpAddress(),
                evidence);
    }
}
