package com.authops.backend.analytics;

import com.authops.backend.detection.DetectionProperties;
import com.authops.backend.detection.DetectionRule;
import com.authops.backend.detection.DetectionRuleRegistry;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class AnalyticsController {

    private final AnalyticsService analyticsService;
    private final DetectionRuleRegistry ruleRegistry;
    private final DetectionProperties detectionProperties;

    public AnalyticsController(
            AnalyticsService analyticsService,
            DetectionRuleRegistry ruleRegistry,
            DetectionProperties detectionProperties) {
        this.analyticsService = analyticsService;
        this.ruleRegistry = ruleRegistry;
        this.detectionProperties = detectionProperties;
    }

    @GetMapping("/analytics/summary")
    public ResponseEntity<AnalyticsSummaryResponse> summary(
            @RequestParam(defaultValue = "24h") String range) {
        return ResponseEntity.ok(analyticsService.getSummary(range));
    }

    @GetMapping("/detection/rules")
    public ResponseEntity<DetectionConfigResponse> detectionRules() {
        List<RuleMetadata> rules = ruleRegistry.getRules().stream()
                .map(this::toMetadata)
                .toList();
        return ResponseEntity.ok(new DetectionConfigResponse(rules, detectionProperties));
    }

    private RuleMetadata toMetadata(DetectionRule rule) {
        return new RuleMetadata(rule.getRuleId(), rule.getRuleName(), rule.getSeverity().name());
    }

    public record RuleMetadata(String ruleId, String ruleName, String severity) {
    }

    public record DetectionConfigResponse(List<RuleMetadata> rules, DetectionProperties configuration) {
    }
}
