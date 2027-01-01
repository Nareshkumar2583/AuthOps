package com.authops.backend.alert;

import com.authops.backend.audit.AuditService;
import com.authops.backend.detection.DetectionEngine;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.exception.AlertNotFoundException;
import com.authops.backend.exception.InvalidAlertTransitionException;
import com.authops.backend.model.AuthEvent;
import jakarta.persistence.criteria.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Service
public class AlertService {

    private static final Logger LOGGER = LoggerFactory.getLogger(AlertService.class);

    private final AlertRepository alertRepository;
    private final AlertDeduplicationService deduplicationService;
    private final AuditService auditService;

    public AlertService(
            AlertRepository alertRepository,
            AlertDeduplicationService deduplicationService,
            AuditService auditService) {
        this.alertRepository = alertRepository;
        this.deduplicationService = deduplicationService;
        this.auditService = auditService;
    }

    public List<Alert> processDetectionReport(AuthEvent event, DetectionEngine.DetectionReport report) {
        if (report == null || report.triggeredRules().isEmpty()) {
            return List.of();
        }
        RiskScoringService.RiskAssessment risk = report.riskAssessment();
        List<Alert> alerts = new ArrayList<>();
        for (DetectionResult result : report.triggeredRules()) {
            if (!result.triggered()) {
                continue;
            }
            Alert alert = recordWithConcurrencyRetry(result, event, risk);
            alerts.add(alert);
            LOGGER.info(
                    "Security alert persisted: id={} ruleId={} severity={} status={} occurrenceCount={} realm={}",
                    alert.getId(),
                    alert.getRuleId(),
                    alert.getSeverity(),
                    alert.getStatus(),
                    alert.getOccurrenceCount(),
                    alert.getRealm());
        }
        return alerts;
    }

    private Alert recordWithConcurrencyRetry(
            DetectionResult result,
            AuthEvent event,
            RiskScoringService.RiskAssessment risk) {
        try {
            return deduplicationService.recordOrUpdate(result, event, risk);
        } catch (DataIntegrityViolationException concurrentInsert) {
            return deduplicationService.recordOrUpdate(result, event, risk);
        }
    }

    @Transactional(readOnly = true)
    public Page<Alert> findAlerts(
            AlertStatus status,
            String severity,
            String realm,
            String ruleId,
            String username,
            String sourceIp,
            Instant startTime,
            Instant endTime,
            Pageable pageable) {
        if (startTime != null && endTime != null && startTime.isAfter(endTime)) {
            throw new IllegalArgumentException("startTime must be before or equal to endTime");
        }

        Specification<Alert> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (status != null) {
                predicates.add(cb.equal(root.get("status"), status));
            }
            if (hasText(severity)) {
                predicates.add(cb.equal(root.get("severity"), severity.toUpperCase()));
            }
            if (hasText(realm)) {
                predicates.add(cb.equal(root.get("realm"), realm));
            }
            if (hasText(ruleId)) {
                predicates.add(cb.equal(root.get("ruleId"), ruleId));
            }
            if (hasText(username)) {
                predicates.add(cb.equal(root.get("username"), username));
            }
            if (hasText(sourceIp)) {
                predicates.add(cb.equal(root.get("sourceIp"), sourceIp));
            }
            if (startTime != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("lastSeenAt"), startTime));
            }
            if (endTime != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("lastSeenAt"), endTime));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };

        return alertRepository.findAll(spec, pageable);
    }

    @Transactional(readOnly = true)
    public Alert getAlertById(UUID id) {
        return alertRepository.findById(id)
                .orElseThrow(() -> new AlertNotFoundException(id));
    }

    @Transactional
    public Alert updateStatus(UUID id, AlertStatus targetStatus) {
        Alert alert = getAlertById(id);
        AlertStatus previous = alert.getStatus();
        if (!previous.canTransitionTo(targetStatus)) {
            throw new InvalidAlertTransitionException(previous, targetStatus);
        }
        alert.transitionTo(targetStatus);
        Alert saved = alertRepository.save(alert);
        LOGGER.info("ALERT_STATUS_CHANGE alertId={} from={} to={}", saved.getId(), previous, targetStatus);
        if (auditService != null) {
            auditService.record(
                    "ALERT_" + targetStatus.name(),
                    "alert:" + saved.getId(),
                    "SUCCESS",
                    "Transitioned from " + previous + " to " + targetStatus);
        }
        return saved;
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
