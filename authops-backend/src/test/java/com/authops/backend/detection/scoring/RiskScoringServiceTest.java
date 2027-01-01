package com.authops.backend.detection.scoring;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.Severity;
import com.authops.backend.detection.rules.BruteForceDetectionRule;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import com.authops.backend.model.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RiskScoringServiceTest {

    private final DetectionProperties properties = new DetectionProperties();
    private final RiskScoringService scoringService = new RiskScoringService(properties);

    @Test
    void scoresIndividualSignalsAndClassifiesCorrectly() {
        DetectionContext lowIpCtx = contextWithIpFailures(1);
        DetectionResult bruteForce = DetectionResult.triggered(
                BruteForceDetectionRule.RULE_ID, "Brute Force", Severity.HIGH, "bf", Map.of());

        RiskScoringService.RiskAssessment medium = scoringService.score(lowIpCtx, List.of(bruteForce));
        assertEquals(25, medium.score());
        assertEquals(RiskScoringService.RiskLevel.MEDIUM, medium.level());
        assertEquals(1, medium.contributingSignals().size());
    }

    @Test
    void combinesSignalsAndClampsAtHundred() {
        DetectionContext highIpCtx = contextWithIpFailures(10);
        DetectionResult bruteForce = DetectionResult.triggered(
                BruteForceDetectionRule.RULE_ID, "Brute Force", Severity.HIGH, "bf", Map.of());
        DetectionResult spray = DetectionResult.triggered(
                PasswordSprayingRule.RULE_ID, "Password Spray", Severity.HIGH, "ps", Map.of());
        DetectionResult spike = DetectionResult.triggered(
                FailureSpikeRule.RULE_ID, "Failure Spike", Severity.MEDIUM, "fs", Map.of());

        // 25 + 30 + 20 + 15 + 10 = 100
        RiskScoringService.RiskAssessment critical = scoringService.score(
                highIpCtx, List.of(bruteForce, spray, spike));
        assertEquals(100, critical.score());
        assertEquals(RiskScoringService.RiskLevel.CRITICAL, critical.level());
        assertEquals(5, critical.contributingSignals().size());

        // Exceeding 100 via custom weights still clamps to 100
        properties.getRiskWeights().setRepeatedFailedAttempts(80);
        RiskScoringService.RiskAssessment clamped = scoringService.score(
                highIpCtx, List.of(bruteForce, spray, spike));
        assertEquals(100, clamped.score());
    }

    @Test
    void avoidsCountingSameSignalRepeatedly() {
        DetectionContext lowIpCtx = contextWithIpFailures(1);
        DetectionResult bf1 = DetectionResult.triggered(
                BruteForceDetectionRule.RULE_ID, "Brute Force", Severity.HIGH, "bf1", Map.of());
        DetectionResult bf2 = DetectionResult.triggered(
                BruteForceDetectionRule.RULE_ID, "Brute Force", Severity.HIGH, "bf2", Map.of());

        RiskScoringService.RiskAssessment assessment = scoringService.score(lowIpCtx, List.of(bf1, bf2));
        assertEquals(25, assessment.score());
        assertTrue(assessment.contributingSignals().get(0).startsWith("REPEATED_FAILED_ATTEMPTS"));
    }

    @Test
    void classifiesAllRanges() {
        assertEquals(RiskScoringService.RiskLevel.LOW, scoringService.classify(0));
        assertEquals(RiskScoringService.RiskLevel.LOW, scoringService.classify(24));
        assertEquals(RiskScoringService.RiskLevel.MEDIUM, scoringService.classify(25));
        assertEquals(RiskScoringService.RiskLevel.MEDIUM, scoringService.classify(49));
        assertEquals(RiskScoringService.RiskLevel.HIGH, scoringService.classify(50));
        assertEquals(RiskScoringService.RiskLevel.HIGH, scoringService.classify(74));
        assertEquals(RiskScoringService.RiskLevel.CRITICAL, scoringService.classify(75));
        assertEquals(RiskScoringService.RiskLevel.CRITICAL, scoringService.classify(100));
    }

    private DetectionContext contextWithIpFailures(int ipFailures) {
        AuthEvent event = new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", "alice", "u-1",
                "10.0.0.1", "bad_pw", Instant.now(), Instant.now());
        return new DetectionContext(event, false, Instant.now(), 1, 1, ipFailures, 1, OptionalDouble.empty(), 0);
    }
}
