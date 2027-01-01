package com.authops.backend.service;

import com.authops.backend.alert.AlertService;
import com.authops.backend.detection.DetectionEngine;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.dto.AuthEventRequest;
import com.authops.backend.exception.EventNotFoundException;
import com.authops.backend.kafka.AuthEventMessage;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.observability.AuthOpsMetrics;
import com.authops.backend.repository.AuthEventRepository;
import jakarta.persistence.criteria.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class AuthEventService {

    private static final Logger LOGGER = LoggerFactory.getLogger(AuthEventService.class);

    private final AuthEventRepository authEventRepository;
    private final DetectionEngine detectionEngine;
    private final AlertService alertService;
    private final Optional<AuthOpsMetrics> metrics;

    public AuthEventService(
            AuthEventRepository authEventRepository,
            DetectionEngine detectionEngine,
            AlertService alertService,
            Optional<AuthOpsMetrics> metrics) {
        this.authEventRepository = authEventRepository;
        this.detectionEngine = detectionEngine;
        this.alertService = alertService;
        this.metrics = metrics == null ? Optional.empty() : metrics;
    }

    /**
     * Persists a validated authentication event and runs threat detection without allowing
     * detection failures to discard or roll back the persisted event.
     */
    @Transactional
    public RecordedEventResult recordEvent(AuthEventRequest request) {
        Instant started = Instant.now();
        AuthEvent event = new AuthEvent(
                request.eventType(),
                request.status(),
                request.realm(),
                request.username(),
                request.userId(),
                request.ipAddress(),
                request.error(),
                request.timestamp(),
                Instant.now());

        AuthEvent saved = authEventRepository.save(event);

        LOGGER.info(
                "Authentication event persisted: id={} type={} status={} realm={} username={} userId={} ipAddress={} error={} eventTimestamp={} receivedAt={}",
                saved.getId(),
                safe(saved.getEventType()),
                safe(saved.getStatus()),
                safe(saved.getRealm()),
                safe(saved.getUsername()),
                safe(saved.getUserId()),
                safe(saved.getIpAddress()),
                safe(saved.getError()),
                saved.getEventTimestamp(),
                saved.getReceivedAt());

        DetectionEngine.DetectionReport report = runDetectionSafely(saved);
        persistAlertsSafely(saved, report);
        recordMetrics(saved.getStatus(), report, started);
        return new RecordedEventResult(saved, report, false);
    }

    @Transactional
    public RecordedEventResult recordKafkaEvent(AuthEventMessage message) {
        if (authEventRepository.existsByExternalEventId(message.eventId())) {
            return new RecordedEventResult(null, emptyReport(), true);
        }

        AuthEvent event = new AuthEvent(
                message.eventType(),
                message.status(),
                message.realm(),
                message.username(),
                message.userId(),
                message.ipAddress(),
                message.error(),
                message.eventTimestamp(),
                message.receivedAt());
        event.setExternalEventId(message.eventId());

        AuthEvent saved;
        try {
            saved = authEventRepository.saveAndFlush(event);
        } catch (DataIntegrityViolationException duplicateKey) {
            return new RecordedEventResult(null, emptyReport(), true);
        }

        DetectionEngine.DetectionReport report = runDetectionSafely(saved);
        persistAlertsSafely(saved, report);
        return new RecordedEventResult(saved, report, false);
    }

    private void persistAlertsSafely(AuthEvent saved, DetectionEngine.DetectionReport report) {
        if (alertService == null || report == null || report.triggeredRules().isEmpty()) {
            return;
        }
        try {
            alertService.processDetectionReport(saved, report);
        } catch (RuntimeException exception) {
            LOGGER.error("Alert persistence failed for event id={}; event remains persisted",
                    saved.getId(), exception);
        }
    }

    private DetectionEngine.DetectionReport runDetectionSafely(AuthEvent saved) {
        if (detectionEngine == null) {
            return emptyReport();
        }
        try {
            return detectionEngine.evaluate(saved);
        } catch (RuntimeException exception) {
            metrics.ifPresent(AuthOpsMetrics::recordProcessingError);
            LOGGER.error("Threat detection failed for persisted event id={}; event remains persisted",
                    saved.getId(), exception);
            return emptyReport();
        }
    }

    private void recordMetrics(String status, DetectionEngine.DetectionReport report, Instant started) {
        metrics.ifPresent(m -> {
            m.recordEvent(status, Duration.between(started, Instant.now()));
            if (report != null) {
                report.triggeredRules().forEach(rule -> m.recordDetection(rule.ruleId()));
            }
        });
    }

    private DetectionEngine.DetectionReport emptyReport() {
        return new DetectionEngine.DetectionReport(
                List.of(),
                new RiskScoringService.RiskAssessment(0, RiskScoringService.RiskLevel.LOW, List.of()));
    }

    /**
     * Queries persisted authentication events using optional filters and database pagination.
     */
    @Transactional(readOnly = true)
    public Page<AuthEvent> findEvents(
            String realm,
            String status,
            String username,
            String ipAddress,
            Instant startTime,
            Instant endTime,
            Pageable pageable) {
        if (startTime != null && endTime != null && startTime.isAfter(endTime)) {
            throw new IllegalArgumentException("startTime must be before or equal to endTime");
        }

        Specification<AuthEvent> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (hasText(realm)) {
                predicates.add(cb.equal(root.get("realm"), realm));
            }
            if (hasText(status)) {
                predicates.add(cb.equal(root.get("status"), status));
            }
            if (hasText(username)) {
                predicates.add(cb.equal(root.get("username"), username));
            }
            if (hasText(ipAddress)) {
                predicates.add(cb.equal(root.get("ipAddress"), ipAddress));
            }
            if (startTime != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("eventTimestamp"), startTime));
            }
            if (endTime != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("eventTimestamp"), endTime));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };

        return authEventRepository.findAll(spec, pageable);
    }

    /**
     * Retrieves a single persisted authentication event by its UUID.
     */
    @Transactional(readOnly = true)
    public AuthEvent getEventById(UUID id) {
        return authEventRepository.findById(id)
                .orElseThrow(() -> new EventNotFoundException(id));
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private String safe(String value) {
        return value == null ? "unknown" : value.replaceAll("[\\p{Cntrl}]", "_");
    }

    public record RecordedEventResult(
            AuthEvent event,
            DetectionEngine.DetectionReport detectionReport,
            boolean duplicate) {
    }
}
