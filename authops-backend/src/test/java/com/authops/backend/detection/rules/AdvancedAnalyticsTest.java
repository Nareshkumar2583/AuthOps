package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.enrichment.IpEnrichmentService;
import com.authops.backend.model.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.OptionalDouble;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdvancedAnalyticsTest {

    @Test
    void handlesPrivateAndLoopbackIpsSafelyAndMasksIp() {
        IpEnrichmentService service = new IpEnrichmentService();
        IpEnrichmentService.GeoLocation local = service.lookup("127.0.0.1");
        assertTrue(local.internalNetwork());
        assertEquals("INTERNAL", local.countryCode());
        assertEquals("192.168.1.xxx", service.maskIp("192.168.1.42"));
    }

    @Test
    void detectsImpossibleTravelAcrossDistantLocations() {
        IpEnrichmentService service = new IpEnrichmentService();
        service.seedForTesting("198.51.100.1", new IpEnrichmentService.GeoLocation("US", "New York", 40.7128, -74.0060, false));
        service.seedForTesting("203.0.113.2", new IpEnrichmentService.GeoLocation("JP", "Tokyo", 35.6762, 139.6503, false));

        ImpossibleTravelRule rule = new ImpossibleTravelRule(service);
        Instant t1 = Instant.parse("2027-01-01T10:00:00Z");
        Instant t2 = Instant.parse("2027-01-01T10:30:00Z");

        DetectionResult first = rule.evaluate(loginContext("alice", "198.51.100.1", t1));
        assertFalse(first.triggered());

        DetectionResult second = rule.evaluate(loginContext("alice", "203.0.113.2", t2));
        assertTrue(second.triggered());
        assertEquals("IMPOSSIBLE_TRAVEL_001", second.ruleId());
    }

    @Test
    void detectsSessionAnomalyOnHighLoginFrequency() {
        SessionAnomalyRule rule = new SessionAnomalyRule();
        Instant base = Instant.parse("2027-01-01T10:00:00Z");

        DetectionResult result = null;
        for (int i = 0; i < 15; i++) {
            result = rule.evaluate(loginContext("bob", "10.0.0.2", base.plusSeconds(i * 5L)));
        }

        assertTrue(result.triggered());
        assertEquals("SESSION_ANOMALY_001", result.ruleId());
    }

    private DetectionContext loginContext(String username, String ip, Instant ts) {
        AuthEvent event = new AuthEvent("LOGIN", "SUCCESS", "authops", username, "u-1", ip, null, ts, Instant.now());
        return new DetectionContext(event, false, ts, 0, 0, 0, 0, OptionalDouble.empty(), 0);
    }
}
