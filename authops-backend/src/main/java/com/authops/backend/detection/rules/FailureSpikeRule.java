package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.DetectionRule;
import com.authops.backend.detection.Severity;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalDouble;

@Component
public class FailureSpikeRule implements DetectionRule {

    public static final String RULE_ID = "FAILURE_SPIKE_001";
    private static final String RULE_NAME = "Authentication Failure Spike Detection";

    private final DetectionProperties properties;

    public FailureSpikeRule(DetectionProperties properties) {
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
        return Severity.MEDIUM;
    }

    @Override
    public DetectionResult evaluate(DetectionContext context) {
        if (context.duplicateEvent() || !context.isFailure()) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        DetectionProperties.FailureSpike config = properties.getFailureSpike();
        int totalFailures = context.totalFailuresInWindow();
        if (totalFailures < config.getThreshold()) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        OptionalDouble baselineOpt = context.baselineAverageFailures();
        boolean baselineAvailable = baselineOpt.isPresent();
        if (baselineAvailable) {
            double baselineAvg = baselineOpt.getAsDouble();
            double requiredForSpike = baselineAvg * config.getBaselineMultiplier();
            if (baselineAvg > 0 && totalFailures < requiredForSpike) {
                return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
            }
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("totalFailures", totalFailures);
        evidence.put("threshold", config.getThreshold());
        evidence.put("windowMinutes", config.getWindow().toMinutes());
        evidence.put("baselineStatus", baselineAvailable ? "AVAILABLE" : "INSUFFICIENT_HISTORY");
        evidence.put("baselineWindowCount", context.baselineWindowCount());
        if (baselineAvailable) {
            double baselineAvg = baselineOpt.getAsDouble();
            evidence.put("baselineAverage", baselineAvg);
            evidence.put("baselineMultiplier", config.getBaselineMultiplier());
            if (baselineAvg > 0) {
                evidence.put("spikeRatio", Math.round((totalFailures / baselineAvg) * 100.0) / 100.0);
            }
        }

        return DetectionResult.triggered(
                RULE_ID,
                RULE_NAME,
                getSeverity(),
                "Authentication failure spike detected (" + totalFailures + " failures in window)",
                evidence);
    }
}
