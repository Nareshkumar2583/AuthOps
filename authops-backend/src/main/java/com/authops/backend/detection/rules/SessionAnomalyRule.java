package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.DetectionRule;
import com.authops.backend.detection.Severity;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Defensive session-frequency anomaly rule for repeated successful logins in a short window.
 */
@Component
public class SessionAnomalyRule implements DetectionRule {

    public static final String RULE_ID = "SESSION_ANOMALY_001";
    private static final String RULE_NAME = "Unusual Login Frequency Detection";
    private static final int THRESHOLD = 15;
    private static final Duration WINDOW = Duration.ofMinutes(5);
    private static final int MAX_TRACKED_USERS = 5_000;

    private final Map<String, List<Instant>> loginTimestamps = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, List<Instant>> eldest) {
            return size() > MAX_TRACKED_USERS;
        }
    };

    @Override
    public String getRuleId() {
        return RULE_ID;
    }

    @Override
    public String getRuleName() {
        return RULE_NAME;
    }

    @Override
    public Severity getSeverity() {
        return Severity.LOW;
    }

    @Override
    public synchronized DetectionResult evaluate(DetectionContext context) {
        if (context.duplicateEvent() || context.isFailure() || context.event() == null) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        String key = context.event().getRealm() + "|" + context.event().getUsername();
        Instant now = context.event().getEventTimestamp();
        Instant cutoff = now.minus(WINDOW);

        List<Instant> timestamps = loginTimestamps.computeIfAbsent(key, k -> new ArrayList<>());
        timestamps.add(now);
        Iterator<Instant> it = timestamps.iterator();
        while (it.hasNext()) {
            if (it.next().isBefore(cutoff)) {
                it.remove();
            }
        }

        if (timestamps.size() < THRESHOLD) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("username", context.event().getUsername());
        evidence.put("loginCount", timestamps.size());
        evidence.put("threshold", THRESHOLD);
        evidence.put("windowMinutes", WINDOW.toMinutes());

        return DetectionResult.triggered(
                RULE_ID,
                RULE_NAME,
                getSeverity(),
                "Unusually high login frequency for " + context.event().getUsername(),
                evidence);
    }
}
