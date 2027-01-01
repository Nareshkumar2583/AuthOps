package com.authops.backend.analytics;

import java.time.Instant;
import java.util.List;

public record AnalyticsSummaryResponse(
        String range,
        Instant startTime,
        Instant endTime,
        OverviewMetrics overview,
        List<TimeSeriesPoint> activityTrend,
        List<NamedCount> realmBreakdown,
        List<NamedCount> failureReasons,
        List<NamedCount> topSourceIps,
        List<NamedCount> topTargetedAccounts) {

    public record OverviewMetrics(
            long totalAttempts,
            long successfulLogins,
            long failedLogins,
            double failurePercentage,
            long activeAlerts,
            long criticalAlerts,
            long uniqueUsers,
            long uniqueSourceIps) {
    }

    public record TimeSeriesPoint(
            String bucket,
            long successCount,
            long failureCount,
            long totalCount) {
    }

    public record NamedCount(
            String name,
            long count) {
    }
}
