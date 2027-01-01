package com.authops.backend.service;

import com.authops.backend.detection.DetectionEngine;
import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionRuleRegistry;
import com.authops.backend.detection.SlidingWindowTracker;
import com.authops.backend.detection.rules.BruteForceDetectionRule;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.dto.AuthEventRequest;
import com.authops.backend.exception.EventNotFoundException;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.repository.AuthEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.domain.PageRequest;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthEventServiceTest {

    @Mock
    private AuthEventRepository authEventRepository;

    private AuthEventService service;

    @BeforeEach
    void setUp() {
        DetectionProperties properties = new DetectionProperties();
        DetectionEngine engine = new DetectionEngine(
                new SlidingWindowTracker(properties),
                new DetectionRuleRegistry(List.of(
                        new BruteForceDetectionRule(properties),
                        new PasswordSprayingRule(properties),
                        new FailureSpikeRule(properties))),
                new RiskScoringService(properties));
        service = new AuthEventService(authEventRepository, engine, null, java.util.Optional.empty());
    }

    @Test
    void persistsFailedLoginEventWithReceivedAt() {
        Instant timestamp = Instant.parse("2027-01-01T10:30:00Z");
        AuthEventRequest request = new AuthEventRequest(
                "LOGIN_ERROR", "FAILURE", "authops", "testuser", null,
                "127.0.0.1", "invalid_user", timestamp);

        when(authEventRepository.save(any(AuthEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        AuthEventService.RecordedEventResult result = service.recordEvent(request);
        AuthEvent saved = result.event();

        assertEquals("LOGIN_ERROR", saved.getEventType());
        assertEquals("FAILURE", saved.getStatus());
        assertEquals("authops", saved.getRealm());
        assertEquals("testuser", saved.getUsername());
        assertEquals("invalid_user", saved.getError());
        assertEquals(timestamp, saved.getEventTimestamp());
        assertNotNull(saved.getReceivedAt());
        verify(authEventRepository).save(any(AuthEvent.class));
    }

    @Test
    void persistsEventEvenWhenDetectionThrows() {
        DetectionEngine failingEngine = new DetectionEngine(null, null, null) {
            @Override
            public DetectionReport evaluate(AuthEvent event) {
                throw new IllegalStateException("Detection engine error");
            }
        };
        AuthEventService resilientService = new AuthEventService(authEventRepository, failingEngine, null, java.util.Optional.empty());
        AuthEventRequest request = new AuthEventRequest(
                "LOGIN", "SUCCESS", "authops", "testuser", "u-1",
                "127.0.0.1", null, Instant.parse("2027-01-01T10:30:00Z"));

        when(authEventRepository.save(any(AuthEvent.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        AuthEventService.RecordedEventResult result = resilientService.recordEvent(request);

        assertEquals("LOGIN", result.event().getEventType());
        assertEquals(0, result.detectionReport().riskAssessment().score());
        verify(authEventRepository).save(any(AuthEvent.class));
    }

    @Test
    void propagatesDataAccessExceptionWhenDatabaseFails() {
        AuthEventRequest request = new AuthEventRequest(
                "LOGIN", "SUCCESS", "authops", "testuser", "u-1",
                "127.0.0.1", null, Instant.parse("2027-01-01T10:30:00Z"));

        when(authEventRepository.save(any(AuthEvent.class)))
                .thenThrow(new DataAccessResourceFailureException("Connection refused"));

        assertThrows(DataAccessResourceFailureException.class, () -> service.recordEvent(request));
    }

    @Test
    void throwsEventNotFoundWhenIdDoesNotExist() {
        UUID missingId = UUID.randomUUID();
        when(authEventRepository.findById(missingId)).thenReturn(Optional.empty());

        assertThrows(EventNotFoundException.class, () -> service.getEventById(missingId));
    }

    @Test
    void rejectsInvalidTimeRange() {
        Instant start = Instant.parse("2027-01-02T00:00:00Z");
        Instant end = Instant.parse("2027-01-01T00:00:00Z");

        assertThrows(IllegalArgumentException.class, () ->
                service.findEvents(null, null, null, null, start, end, PageRequest.of(0, 10)));
    }
}
