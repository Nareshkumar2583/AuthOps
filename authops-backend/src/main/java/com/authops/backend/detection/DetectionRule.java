package com.authops.backend.detection;

public interface DetectionRule {

    String getRuleId();

    String getRuleName();

    Severity getSeverity();

    DetectionResult evaluate(DetectionContext context);
}
