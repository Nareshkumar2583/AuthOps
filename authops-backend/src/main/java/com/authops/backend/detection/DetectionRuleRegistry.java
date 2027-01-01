package com.authops.backend.detection;

import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.List;

@Component
public class DetectionRuleRegistry {

    private final List<DetectionRule> rules;

    public DetectionRuleRegistry(List<DetectionRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public List<DetectionRule> getRules() {
        return Collections.unmodifiableList(rules);
    }
}
