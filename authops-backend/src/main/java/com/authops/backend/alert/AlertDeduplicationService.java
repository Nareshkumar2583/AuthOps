package com.authops.backend.alert;

import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.model.AuthEvent;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Optional;

@Service
public class AlertDeduplicationService {

    private final AlertRepository alertRepository;
    private final AlertMapper alertMapper;

    public AlertDeduplicationService(AlertRepository alertRepository, AlertMapper alertMapper) {
        this.alertRepository = alertRepository;
        this.alertMapper = alertMapper;
    }

    public String computeFingerprint(DetectionResult result, AuthEvent event) {
        String ruleId = result.ruleId();
        String realm = safePart(event.getRealm());
        String username = PasswordSprayingRule.RULE_ID.equals(ruleId) || FailureSpikeRule.RULE_ID.equals(ruleId)
                ? "*"
                : safePart(event.getUsername());
        String sourceIp = FailureSpikeRule.RULE_ID.equals(ruleId)
                ? "*"
                : safePart(event.getIpAddress());

        String raw = ruleId + "|" + realm + "|" + username + "|" + sourceIp;
        if (raw.length() <= 255) {
            return raw;
        }
        return sha256Hex(raw);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Alert recordOrUpdate(
            DetectionResult result,
            AuthEvent event,
            RiskScoringService.RiskAssessment risk) {
        String fingerprint = computeFingerprint(result, event);

        Optional<Alert> existing = alertRepository.findByActiveFingerprintForUpdate(fingerprint);
        if (existing.isPresent()) {
            return updateExisting(existing.get(), result, event, risk);
        }

        Alert created = alertMapper.toNewAlert(fingerprint, result, event, risk);
        return alertRepository.saveAndFlush(created);
    }

    private Alert updateExisting(
            Alert alert,
            DetectionResult result,
            AuthEvent event,
            RiskScoringService.RiskAssessment risk) {
        int score = risk.score();
        String severity = alertMapper.deriveSeverity(score);
        String evidenceJson = alertMapper.serializeEvidence(result.evidence());
        alert.recordOccurrence(event.getEventTimestamp(), score, severity, evidenceJson);
        return alertRepository.saveAndFlush(alert);
    }

    private String safePart(String value) {
        return value == null || value.isBlank() ? "unknown" : value;
    }

    private String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 not available", exception);
        }
    }
}
