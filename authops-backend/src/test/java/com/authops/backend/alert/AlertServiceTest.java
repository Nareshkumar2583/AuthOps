package com.authops.backend.alert;

import com.authops.backend.detection.DetectionEngine;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.Severity;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.exception.AlertNotFoundException;
import com.authops.backend.exception.InvalidAlertTransitionException;
import com.authops.backend.model.AuthEvent;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
class AlertServiceTest {

    @Autowired
    private AlertService alertService;

    @Autowired
    private AlertRepository alertRepository;

    @Autowired
    private AlertMapper alertMapper;

    @BeforeEach
    void setUp() {
        alertRepository.deleteAll();
    }

    @Test
    void mapsSeverityConsistentlyFromRiskScore() {
        assertEquals("LOW", alertMapper.deriveSeverity(0));
        assertEquals("LOW", alertMapper.deriveSeverity(24));
        assertEquals("MEDIUM", alertMapper.deriveSeverity(25));
        assertEquals("MEDIUM", alertMapper.deriveSeverity(49));
        assertEquals("HIGH", alertMapper.deriveSeverity(50));
        assertEquals("HIGH", alertMapper.deriveSeverity(74));
        assertEquals("CRITICAL", alertMapper.deriveSeverity(75));
        assertEquals("CRITICAL", alertMapper.deriveSeverity(100));
    }

    @Test
    void createsAndDeduplicatesActiveAlertAndReopensAfterResolve() {
        Instant t1 = Instant.parse("2027-01-01T10:00:00Z");
        Instant t2 = Instant.parse("2027-01-01T10:01:00Z");
        Instant t3 = Instant.parse("2027-01-01T10:05:00Z");

        DetectionResult ruleResult = DetectionResult.triggered(
                "BRUTE_FORCE_001",
                "Account Brute-Force Detection",
                Severity.HIGH,
                "Repeated failed login attempts detected for account alice",
                Map.of("targetUsername", "alice", "failedAttemptCount", 10));

        DetectionEngine.DetectionReport report1 = new DetectionEngine.DetectionReport(
                List.of(ruleResult),
                new RiskScoringService.RiskAssessment(45, RiskScoringService.RiskLevel.MEDIUM, List.of("REPEATED_FAILED_ATTEMPTS (+25)")));

        List<Alert> first = alertService.processDetectionReport(failureEvent("alice", "10.0.0.1", t1), report1);
        assertEquals(1, first.size());
        Alert created = first.get(0);
        assertEquals("MEDIUM", created.getSeverity());
        assertEquals(1L, created.getOccurrenceCount());
        assertEquals(t1, created.getFirstSeenAt());
        assertEquals(t1, created.getLastSeenAt());

        // Second detection updates existing active alert
        DetectionEngine.DetectionReport report2 = new DetectionEngine.DetectionReport(
                List.of(ruleResult),
                new RiskScoringService.RiskAssessment(65, RiskScoringService.RiskLevel.HIGH, List.of("REPEATED_FAILED_ATTEMPTS (+25)")));

        List<Alert> second = alertService.processDetectionReport(failureEvent("alice", "10.0.0.1", t2), report2);
        assertEquals(created.getId(), second.get(0).getId());
        assertEquals(1L, alertRepository.count());

        Alert updated = alertRepository.findById(created.getId()).orElseThrow();
        assertEquals(2L, updated.getOccurrenceCount());
        assertEquals(t1, updated.getFirstSeenAt());
        assertEquals(t2, updated.getLastSeenAt());
        assertEquals(65, updated.getRiskScore());
        assertEquals("HIGH", updated.getSeverity());

        // Acknowledge then Resolve
        Alert acked = alertService.updateStatus(created.getId(), AlertStatus.ACKNOWLEDGED);
        assertEquals(AlertStatus.ACKNOWLEDGED, acked.getStatus());
        assertNotNull(acked.getAcknowledgedAt());

        Alert resolved = alertService.updateStatus(created.getId(), AlertStatus.RESOLVED);
        assertEquals(AlertStatus.RESOLVED, resolved.getStatus());
        assertNotNull(resolved.getResolvedAt());
        assertNull(resolved.getActiveFingerprint());

        // New detection after RESOLVED creates a new OPEN alert
        List<Alert> third = alertService.processDetectionReport(failureEvent("alice", "10.0.0.1", t3), report1);
        assertNotEquals(created.getId(), third.get(0).getId());
        assertEquals(2L, alertRepository.count());
    }

    @Test
    void rejectsInvalidStatusTransitionsAndMissingAlert() {
        Alert alert = alertRepository.save(new Alert(
                "fp-1", "BRUTE_FORCE_001", "Brute Force", "HIGH",
                "Title", "Desc", "authops", "alice", "10.0.0.1",
                55, "{}", Instant.now()));

        // Same-state transition rejected
        assertThrows(InvalidAlertTransitionException.class,
                () -> alertService.updateStatus(alert.getId(), AlertStatus.OPEN));

        // Resolve then attempt to acknowledge -> rejected
        alertService.updateStatus(alert.getId(), AlertStatus.RESOLVED);
        assertThrows(InvalidAlertTransitionException.class,
                () -> alertService.updateStatus(alert.getId(), AlertStatus.ACKNOWLEDGED));

        // Missing alert -> AlertNotFoundException
        assertThrows(AlertNotFoundException.class,
                () -> alertService.getAlertById(UUID.randomUUID()));
    }

    private AuthEvent failureEvent(String username, String ip, Instant timestamp) {
        return new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", username, "u-1",
                ip, "invalid_user_credentials", timestamp, Instant.now());
    }
}
