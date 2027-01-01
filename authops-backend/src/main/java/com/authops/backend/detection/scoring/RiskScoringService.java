package com.authops.backend.detection.scoring;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.rules.BruteForceDetectionRule;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Computes an illustrative, rule-based risk score (0-100) from triggered detection signals.
 * Weights are initial engineering defaults rather than validated security-risk probabilities.
 */
@Service
public class RiskScoringService {

    private final DetectionProperties properties;

    public RiskScoringService(DetectionProperties properties) {
        this.properties = properties;
    }

    public RiskAssessment score(DetectionContext context, List<DetectionResult> results) {
        if (context.duplicateEvent() || !context.isFailure()) {
            return new RiskAssessment(0, RiskLevel.LOW, List.of());
        }

        Set<String> triggeredRuleIds = new LinkedHashSet<>();
        for (DetectionResult result : results) {
            if (result.triggered()) {
                triggeredRuleIds.add(result.ruleId());
            }
        }

        DetectionProperties.RiskWeights weights = properties.getRiskWeights();
        int rawScore = 0;
        List<String> signals = new ArrayList<>();

        if (triggeredRuleIds.contains(BruteForceDetectionRule.RULE_ID)) {
            rawScore += weights.getRepeatedFailedAttempts();
            signals.add("REPEATED_FAILED_ATTEMPTS (+" + weights.getRepeatedFailedAttempts() + ")");
        }

        if (triggeredRuleIds.contains(PasswordSprayingRule.RULE_ID)) {
            rawScore += weights.getMultipleAccountsTargeted();
            signals.add("MULTIPLE_ACCOUNTS_TARGETED (+" + weights.getMultipleAccountsTargeted() + ")");
        }

        if (context.ipFailureCount() >= properties.getRepeatedIpThreshold()) {
            rawScore += weights.getRepeatedSourceIpActivity();
            signals.add("REPEATED_SOURCE_IP_ACTIVITY (+" + weights.getRepeatedSourceIpActivity() + ")");
        }

        if (triggeredRuleIds.contains(FailureSpikeRule.RULE_ID)) {
            rawScore += weights.getFailureSpike();
            signals.add("FAILURE_SPIKE (+" + weights.getFailureSpike() + ")");
        }

        if (triggeredRuleIds.size() >= 2) {
            rawScore += weights.getCorrelatedSignals();
            signals.add("CORRELATED_SUSPICIOUS_SIGNALS (+" + weights.getCorrelatedSignals() + ")");
        }

        int clampedScore = Math.max(0, Math.min(100, rawScore));
        RiskLevel level = classify(clampedScore);
        return new RiskAssessment(clampedScore, level, List.copyOf(signals));
    }

    public RiskLevel classify(int score) {
        if (score >= 75) {
            return RiskLevel.CRITICAL;
        }
        if (score >= 50) {
            return RiskLevel.HIGH;
        }
        if (score >= 25) {
            return RiskLevel.MEDIUM;
        }
        return RiskLevel.LOW;
    }

    public enum RiskLevel {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    public record RiskAssessment(int score, RiskLevel level, List<String> contributingSignals) {
    }
}
