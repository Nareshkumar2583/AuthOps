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

class FailureSpikeRuleTest {

    @Test
    void doesNotTriggerOnNormalTraffic() {
        DetectionProperties properties = new DetectionProperties();
        properties.getFailureSpike().setThreshold(10);
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        FailureSpikeRule rule = new FailureSpikeRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 0; i < 5; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("u-" + i, base.plusSeconds(i * 5L)));
            result = rule.evaluate(ctx);
        }

        assertFalse(result.triggered());
    }

    @Test
    void triggersWithConfigurableThresholdAndInsufficientBaselineHistory() {
        DetectionProperties properties = new DetectionProperties();
        properties.getFailureSpike().setThreshold(5);
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        FailureSpikeRule rule = new FailureSpikeRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 0; i < 5; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("u-" + i, base.plusSeconds(i * 5L)));
            result = rule.evaluate(ctx);
        }

        assertTrue(result.triggered());
        assertEquals("FAILURE_SPIKE_001", result.ruleId());
        assertEquals(5, result.evidence().get("totalFailures"));
        assertEquals("INSUFFICIENT_HISTORY", result.evidence().get("baselineStatus"));
    }

    @Test
    void comparesAgainstBaselineWhenSufficientHistoryExists() {
        DetectionProperties properties = new DetectionProperties();
        properties.getFailureSpike().setThreshold(5);
        properties.getFailureSpike().setMinBaselineWindows(3);
        properties.getFailureSpike().setBaselineMultiplier(2.0);
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        FailureSpikeRule rule = new FailureSpikeRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        // Build 3 historical 5-minute windows with 4 failures each (baseline avg = 4.0)
        for (int w = 0; w < 3; w++) {
            Instant windowStart = base.plusSeconds(w * 300L);
            for (int i = 0; i < 4; i++) {
                tracker.recordAndSnapshot(failure("u-" + i, windowStart.plusSeconds(i * 10L)));
            }
        }

        // Current window: 6 failures (< 4.0 * 2.0 = 8.0) -> should NOT trigger
        Instant currentWindow = base.plusSeconds(900);
        DetectionResult belowBaselineSpike = null;
        for (int i = 0; i < 6; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("u-" + i, currentWindow.plusSeconds(i * 5L)));
            belowBaselineSpike = rule.evaluate(ctx);
        }
        assertFalse(belowBaselineSpike.triggered());

        // Add 2 more failures -> 8 failures (>= 8.0 and >= 5) -> SHOULD trigger
        tracker.recordAndSnapshot(failure("u-6", currentWindow.plusSeconds(35)));
        DetectionContext spikeCtx = tracker.recordAndSnapshot(failure("u-7", currentWindow.plusSeconds(40)));
        DetectionResult spikeResult = rule.evaluate(spikeCtx);

        assertTrue(spikeResult.triggered());
        assertEquals("AVAILABLE", spikeResult.evidence().get("baselineStatus"));
        assertEquals(4.0, spikeResult.evidence().get("baselineAverage"));
        assertEquals(8, spikeResult.evidence().get("totalFailures"));
    }

    private AuthEvent failure(String username, Instant timestamp) {
        return new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", username, "u-1",
                "10.0.0.10", "invalid_user_credentials", timestamp, Instant.now());
    }
}
