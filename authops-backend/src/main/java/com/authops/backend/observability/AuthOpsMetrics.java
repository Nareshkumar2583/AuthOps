package com.authops.backend.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Low-cardinality Prometheus/Micrometer metrics for AuthOps.
 * Never attaches usernames or IP addresses as metric tags.
 */
@Component
public class AuthOpsMetrics {

    private final MeterRegistry meterRegistry;
    private final Counter successEvents;
    private final Counter failureEvents;
    private final Counter processingErrors;
    private final Timer processingTimer;

    public AuthOpsMetrics(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
        this.successEvents = Counter.builder("authops.events.ingested")
                .tag("status", "success")
                .description("Total successful authentication events ingested")
                .register(meterRegistry);
        this.failureEvents = Counter.builder("authops.events.ingested")
                .tag("status", "failure")
                .description("Total failed authentication events ingested")
                .register(meterRegistry);
        this.processingErrors = Counter.builder("authops.processing.errors")
                .description("Total event processing errors")
                .register(meterRegistry);
        this.processingTimer = Timer.builder("authops.event.processing.duration")
                .description("Latency of event persistence and detection evaluation")
                .register(meterRegistry);
    }

    public void recordEvent(String status, Duration duration) {
        if ("SUCCESS".equalsIgnoreCase(status)) {
            successEvents.increment();
        } else {
            failureEvents.increment();
        }
        processingTimer.record(duration);
    }

    public void recordDetection(String ruleId) {
        Counter.builder("authops.detections.triggered")
                .tag("rule_id", ruleId)
                .register(meterRegistry)
                .increment();
    }

    public void recordAlert(String severity) {
        Counter.builder("authops.alerts.created")
                .tag("severity", severity)
                .register(meterRegistry)
                .increment();
    }

    public void recordProcessingError() {
        processingErrors.increment();
    }
}
