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

class PasswordSprayingRuleTest {

    @Test
    void triggersWhenSingleIpTargetsTwentyDistinctAccounts() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        PasswordSprayingRule rule = new PasswordSprayingRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 1; i <= 20; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("user-" + i, "192.168.1.50", base.plusSeconds(i * 5L)));
            result = rule.evaluate(ctx);
        }

        assertTrue(result.triggered());
        assertEquals("PASSWORD_SPRAY_001", result.ruleId());
        assertEquals("192.168.1.50", result.evidence().get("sourceIp"));
        assertEquals(20, result.evidence().get("distinctAccountCount"));
    }

    @Test
    void doesNotTriggerForRepeatedAttemptsAgainstOneAccount() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        PasswordSprayingRule rule = new PasswordSprayingRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 0; i < 25; i++) {
            DetectionContext ctx = tracker.recordAndSnapshot(failure("same-user", "192.168.1.50", base.plusSeconds(i * 2L)));
            result = rule.evaluate(ctx);
        }

        assertFalse(result.triggered());
    }

    @Test
    void groupsBySourceIpSeparately() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        PasswordSprayingRule rule = new PasswordSprayingRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 1; i <= 15; i++) {
            tracker.recordAndSnapshot(failure("user-a-" + i, "10.0.0.1", base.plusSeconds(i)));
            DetectionContext ctx = tracker.recordAndSnapshot(failure("user-b-" + i, "10.0.0.2", base.plusSeconds(i)));
            result = rule.evaluate(ctx);
        }

        assertFalse(result.triggered());
    }

    @Test
    void ignoresDistinctAccountsOutsideTimeWindow() {
        DetectionProperties properties = new DetectionProperties();
        SlidingWindowTracker tracker = new SlidingWindowTracker(properties);
        PasswordSprayingRule rule = new PasswordSprayingRule(properties);
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        for (int i = 1; i <= 19; i++) {
            tracker.recordAndSnapshot(failure("user-" + i, "192.168.1.50", base.plusSeconds(i)));
        }

        DetectionContext ctx = tracker.recordAndSnapshot(failure("user-20", "192.168.1.50", base.plusSeconds(400)));
        DetectionResult result = rule.evaluate(ctx);

        assertFalse(result.triggered());
        assertEquals(1, ctx.ipDistinctAccountCount());
    }

    private AuthEvent failure(String username, String ip, Instant timestamp) {
        return new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", username, "u-1",
                ip, "invalid_user_credentials", timestamp, Instant.now());
    }
}
