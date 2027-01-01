package com.authops.backend.alert;

import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.rules.FailureSpikeRule;
import com.authops.backend.detection.rules.PasswordSprayingRule;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.model.AuthEvent;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;

import java.util.Map;

@Component
public class AlertMapper {

    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private final RiskScoringService riskScoringService;
    private final ObjectMapper objectMapper;

    public AlertMapper(RiskScoringService riskScoringService, ObjectMapper objectMapper) {
        this.riskScoringService = riskScoringService;
        this.objectMapper = objectMapper;
    }

    public String deriveSeverity(int riskScore) {
        return riskScoringService.classify(riskScore).name();
    }

    public Alert toNewAlert(
            String fingerprint,
            DetectionResult result,
            AuthEvent event,
            RiskScoringService.RiskAssessment risk) {
        int score = risk.score();
        String severity = deriveSeverity(score);
        String username = resolveTargetUsername(result.ruleId(), event);
        String sourceIp = resolveSourceIp(result.ruleId(), event);
        String title = resolveTitle(result);
        String description = result.summary();
        String evidenceJson = serializeEvidence(result.evidence());

        return new Alert(
                fingerprint,
                result.ruleId(),
                result.ruleName(),
                severity,
                title,
                description,
                event.getRealm(),
                username,
                sourceIp,
                score,
                evidenceJson,
                event.getEventTimestamp());
    }

    public AlertResponse toResponse(Alert alert) {
        return new AlertResponse(
                alert.getId(),
                alert.getRuleId(),
                alert.getRuleName(),
                alert.getSeverity(),
                alert.getTitle(),
                alert.getDescription(),
                alert.getRealm(),
                alert.getUsername(),
                alert.getSourceIp(),
                alert.getRiskScore(),
                alert.getStatus().name(),
                alert.getOccurrenceCount(),
                alert.getFirstSeenAt(),
                alert.getLastSeenAt(),
                alert.getAcknowledgedAt(),
                alert.getResolvedAt(),
                deserializeEvidence(alert.getEvidence()));
    }

    public String serializeEvidence(Map<String, Object> evidence) {
        if (evidence == null || evidence.isEmpty()) {
            return "{}";
        }
        try {
            return objectMapper.writeValueAsString(evidence);
        } catch (JsonProcessingException exception) {
            return "{}";
        }
    }

    private Map<String, Object> deserializeEvidence(String evidenceJson) {
        if (evidenceJson == null || evidenceJson.isBlank()) {
            return Map.of();
        }
        try {
            return objectMapper.readValue(evidenceJson, MAP_TYPE);
        } catch (JsonProcessingException exception) {
            return Map.of();
        }
    }

    private String resolveTargetUsername(String ruleId, AuthEvent event) {
        if (PasswordSprayingRule.RULE_ID.equals(ruleId) || FailureSpikeRule.RULE_ID.equals(ruleId)) {
            return null;
        }
        return event.getUsername();
    }

    private String resolveSourceIp(String ruleId, AuthEvent event) {
        if (FailureSpikeRule.RULE_ID.equals(ruleId)) {
            return null;
        }
        return event.getIpAddress();
    }

    private String resolveTitle(DetectionResult result) {
        return switch (result.ruleId()) {
            case "BRUTE_FORCE_001" -> "Repeated failed login attempts";
            case "PASSWORD_SPRAY_001" -> "Password spraying across multiple accounts";
            case "FAILURE_SPIKE_001" -> "Unusual authentication failure spike";
            default -> result.ruleName();
        };
    }
}
