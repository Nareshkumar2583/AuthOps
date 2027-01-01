package com.authops.backend.analytics;

import com.authops.backend.alert.AlertRepository;
import com.authops.backend.alert.AlertStatus;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.repository.AuthEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

@Service
public class AnalyticsService {

    private static final int MAX_ANALYTICS_EVENTS = 10_000;
    private static final DateTimeFormatter HOUR_FORMAT = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY_FORMAT = DateTimeFormatter.ofPattern("MM-dd").withZone(ZoneOffset.UTC);

    private final AuthEventRepository authEventRepository;
    private final AlertRepository alertRepository;

    public AnalyticsService(AuthEventRepository authEventRepository, AlertRepository alertRepository) {
        this.authEventRepository = authEventRepository;
        this.alertRepository = alertRepository;
    }

    @Transactional(readOnly = true)
    public AnalyticsSummaryResponse getSummary(String rangeKey) {
        String normalizedRange = normalizeRange(rangeKey);
        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(resolveDuration(normalizedRange));

        List<AuthEvent> events = authEventRepository
                .findByEventTimestampBetween(
                        startTime,
                        endTime,
                        PageRequest.of(0, MAX_ANALYTICS_EVENTS, Sort.by(Sort.Direction.ASC, "eventTimestamp")))
                .getContent();

        long total = events.size();
        long success = events.stream().filter(e -> "SUCCESS".equalsIgnoreCase(e.getStatus())).count();
        long failure = total - success;
        double failurePct = total == 0 ? 0.0 : Math.round((failure * 1000.0) / total) / 10.0;
        long uniqueUsers = events.stream().map(AuthEvent::getUsername).filter(Objects::nonNull).distinct().count();
        long uniqueIps = events.stream().map(AuthEvent::getIpAddress).filter(Objects::nonNull).distinct().count();

        long activeAlerts = alertRepository.count((root, q, cb) ->
                root.get("status").in(AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED));
        long criticalAlerts = alertRepository.count((root, q, cb) ->
                cb.and(
                        root.get("status").in(AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED),
                        cb.equal(root.get("severity"), "CRITICAL")));

        AnalyticsSummaryResponse.OverviewMetrics overview = new AnalyticsSummaryResponse.OverviewMetrics(
                total, success, failure, failurePct, activeAlerts, criticalAlerts, uniqueUsers, uniqueIps);

        return new AnalyticsSummaryResponse(
                normalizedRange,
                startTime,
                endTime,
                overview,
                buildTrend(events, normalizedRange),
                topCounts(events.stream().map(AuthEvent::getRealm).toList(), 10),
                topCounts(events.stream()
                        .filter(e -> "FAILURE".equalsIgnoreCase(e.getStatus()))
                        .map(e -> e.getError() != null && !e.getError().isBlank() ? e.getError() : "unknown")
                        .toList(), 10),
                topCounts(events.stream().map(AuthEvent::getIpAddress).toList(), 10),
                topCounts(events.stream()
                        .filter(e -> "FAILURE".equalsIgnoreCase(e.getStatus()))
                        .map(AuthEvent::getUsername)
                        .toList(), 10));
    }

    private List<AnalyticsSummaryResponse.TimeSeriesPoint> buildTrend(List<AuthEvent> events, String range) {
        boolean daily = "7d".equals(range) || "30d".equals(range);
        Map<Instant, long[]> buckets = new LinkedHashMap<>();

        for (AuthEvent event : events) {
            Instant bucketKey = daily
                    ? event.getEventTimestamp().truncatedTo(ChronoUnit.DAYS)
                    : event.getEventTimestamp().truncatedTo(ChronoUnit.HOURS);
            long[] counts = buckets.computeIfAbsent(bucketKey, k -> new long[2]);
            if ("SUCCESS".equalsIgnoreCase(event.getStatus())) {
                counts[0]++;
            } else {
                counts[1]++;
            }
        }

        DateTimeFormatter fmt = daily ? DAY_FORMAT : HOUR_FORMAT;
        return buckets.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> new AnalyticsSummaryResponse.TimeSeriesPoint(
                        fmt.format(entry.getKey()),
                        entry.getValue()[0],
                        entry.getValue()[1],
                        entry.getValue()[0] + entry.getValue()[1]))
                .toList();
    }

    private List<AnalyticsSummaryResponse.NamedCount> topCounts(List<String> values, int limit) {
        return values.stream()
                .filter(v -> v != null && !v.isBlank())
                .collect(Collectors.groupingBy(v -> v, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder())
                        .thenComparing(Map.Entry.comparingByKey()))
                .limit(limit)
                .map(e -> new AnalyticsSummaryResponse.NamedCount(e.getKey(), e.getValue()))
                .toList();
    }

    private String normalizeRange(String rangeKey) {
        if (rangeKey == null || rangeKey.isBlank()) {
            return "24h";
        }
        return switch (rangeKey.toLowerCase()) {
            case "1h", "24h", "7d", "30d" -> rangeKey.toLowerCase();
            default -> throw new IllegalArgumentException("Unsupported analytics range: " + rangeKey);
        };
    }

    private Duration resolveDuration(String range) {
        return switch (range) {
            case "1h" -> Duration.ofHours(1);
            case "7d" -> Duration.ofDays(7);
            case "30d" -> Duration.ofDays(30);
            default -> Duration.ofHours(24);
        };
    }
}
