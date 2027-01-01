package com.authops.backend.detection;

import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.model.AuthEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class DetectionEngine {

    private static final Logger LOGGER = LoggerFactory.getLogger(DetectionEngine.class);

    private final SlidingWindowTracker windowTracker;
    private final DetectionRuleRegistry ruleRegistry;
    private final RiskScoringService riskScoringService;

    public DetectionEngine(
            SlidingWindowTracker windowTracker,
            DetectionRuleRegistry ruleRegistry,
            RiskScoringService riskScoringService) {
        this.windowTracker = windowTracker;
        this.ruleRegistry = ruleRegistry;
        this.riskScoringService = riskScoringService;
    }

    public DetectionReport evaluate(AuthEvent event) {
        DetectionContext context = windowTracker.recordAndSnapshot(event);
        if (context.duplicateEvent()) {
            return new DetectionReport(
                    List.of(),
                    new RiskScoringService.RiskAssessment(0, RiskScoringService.RiskLevel.LOW, List.of()));
        }

        List<DetectionResult> results = ruleRegistry.getRules().stream()
                .map(rule -> rule.evaluate(context))
                .toList();

        List<DetectionResult> triggered = results.stream()
                .filter(DetectionResult::triggered)
                .toList();

        RiskScoringService.RiskAssessment risk = riskScoringService.score(context, triggered);

        if (!triggered.isEmpty() || risk.score() > 0) {
            LOGGER.warn(
                    "Threat detection evaluated: eventId={} triggeredRules={} riskScore={} riskLevel={} signals={}",
                    event.getId(),
                    triggered.stream().map(DetectionResult::ruleId).toList(),
                    risk.score(),
                    risk.level(),
                    risk.contributingSignals());
        }

        return new DetectionReport(triggered, risk);
    }

    public record DetectionReport(
            List<DetectionResult> triggeredRules,
            RiskScoringService.RiskAssessment riskAssessment) {
    }
}
