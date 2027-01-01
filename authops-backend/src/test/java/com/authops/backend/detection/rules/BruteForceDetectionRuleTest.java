package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.SlidingWindowTracker;
import com.authops.backend.model.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BruteForceDetectionRuleTest {

    @Test
    void doesNotTriggerBelowThreshold() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        BruteForceDetectionRule rule = new BruteForceDetectionRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult last = null;
        for (int i = 0; i < 9; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("alice", "10.0.0.5", base.plusSeconds(i * 10L)));
            last = rule.evaluate(ctx);
        }

        assertFalse(last.triggered());
    }

    @Test
    void triggersAtAndAboveThresholdWithEvidence() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        BruteForceDetectionRule rule = new BruteForceDetectionRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult atThreshold = null;
        for (int i = 0; i < 10; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("alice", "10.0.0.5", base.plusSeconds(i * 10L)));
            atThreshold = rule.evaluate(ctx);
        }

        assertTrue(atThreshold.triggered());
        assertEquals("BRUTE_FORCE_001", atThreshold.ruleId());
        assertEquals("alice", atThreshold.evidence().get("targetUsername"));
        assertEquals("10.0.0.5", atThreshold.evidence().get("sourceIp"));
        assertEquals(10, atThreshold.evidence().get("failedAttemptCount"));

        DetectionContext aboveCtx = tracker.recordAndSnapshot(failure("alice", "10.0.0.5", base.plusSeconds(110)));
        DetectionResult aboveThreshold = rule.evaluate(aboveCtx);
        assertTrue(aboveThreshold.triggered());
        assertEquals(11, aboveThreshold.evidence().get("failedAttemptCount"));
    }

    @Test
    void ignoresEventsOutsideTimeWindow() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        BruteForceDetectionRule rule = new BruteForceDetectionRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        for (int i = 0; i < 9; i++) {
            tracker.recordAndSnapshot(failure("alice", "10.0.0.5", base.plusSeconds(i * 10L)));
        }

        // More than 5 minutes after the last earlier failure (80s), all 9 earlier failures have expired.
        DetectionContext ctx = tracker.recordAndSnapshot(failure("alice", "10.0.0.5", base.plusSeconds(400)));
        DetectionResult result = rule.evaluate(ctx);

        assertFalse(result.triggered());
        assertEquals(1, ctx.accountFailureCount());
    }

    private AuthEvent failure(String username, String ip, Instant timestamp) {
        return new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", username, "u-1",
                ip, "invalid_user_credentials", timestamp, Instant.now());
    }
}
