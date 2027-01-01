package com.authops.backend.detection;

import com.authops.backend.detection.rules.BruteForceDetectionRule;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.model.AuthEvent;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    private DetectionEngine createEngine(int bruteForceThreshold) {
        DetectionProperties properties = new DetectionProperties();
        properties.getBruteForce().setThreshold(bruteForceThreshold);
        return new DetectionEngine(
                new SlidingWindowTracker(properties),
                new DetectionRuleRegistry(List.of(
                        new BruteForceDetectionRule(properties),
                        new PasswordSprayingRule(properties),
                        new FailureSpikeRule(properties))),
                new RiskScoringService(properties));
    }

    @Test
    void doesNotTriggerOnOrdinaryLoginActivity() {
        DetectionEngine engine = createEngine(10);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        for (int i = 0; i < 25; i++) {
            AuthEvent success = new AuthEvent(
                    "LOGIN", "SUCCESS", "authops", "alice", "u-1",
                    "10.0.0.1", null, base.plusSeconds(i * 5L), Instant.now());
            DetectionEngine.DetectionReport report = engine.evaluate(success);
            assertTrue(report.triggeredRules().isEmpty());
            assertEquals(0, report.riskAssessment().score());
        }
    }

    @Test
    void ignoresDuplicateEventsById() {
        DetectionEngine engine = createEngine(3);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");
        UUID sharedId = UUID.randomUUID();

        AuthEvent event = new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", "alice", "u-1",
                "10.0.0.1", "bad_pw", base, Instant.now());
        ReflectionTestUtils.setField(event, "id", sharedId);

        engine.evaluate(event);
        DetectionEngine.DetectionReport duplicate1 = engine.evaluate(event);
        DetectionEngine.DetectionReport duplicate2 = engine.evaluate(event);

        assertTrue(duplicate1.triggeredRules().isEmpty());
        assertTrue(duplicate2.triggeredRules().isEmpty());
        assertEquals(0, duplicate2.riskAssessment().score());
    }

    @Test
    void handlesOutOfOrderTimestampsWithinWindow() {
        DetectionEngine engine = createEngine(3);
        Instant t3 = Instant.parse("2027-01-01T10:02:00Z");
        Instant t1 = Instant.parse("2027-01-01T10:00:30Z");
        Instant t2 = Instant.parse("2027-01-01T10:01:15Z");

        engine.evaluate(failure("alice", "10.0.0.1", t3));
        engine.evaluate(failure("alice", "10.0.0.1", t1));
        DetectionEngine.DetectionReport third = engine.evaluate(failure("alice", "10.0.0.1", t2));

        assertEquals(1, third.triggeredRules().size());
        assertEquals("BRUTE_FORCE_001", third.triggeredRules().get(0).ruleId());
    }

    private AuthEvent failure(String username, String ip, Instant timestamp) {
        AuthEvent event = new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", username, "u-1",
                ip, "bad_pw", timestamp, Instant.now());
        ReflectionTestUtils.setField(event, "id", UUID.randomUUID());
        return event;
    }
}
