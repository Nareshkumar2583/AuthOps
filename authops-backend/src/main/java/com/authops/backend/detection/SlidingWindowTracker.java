package com.authops.backend.detection;

import com.authops.backend.model.AuthEvent;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.UUID;

/**
 * Thread-safe, bounded in-memory sliding-window tracker for authentication failure analytics.
 *
 * <p>Limitations: state is local to a single JVM instance and is not shared across horizontally
 * scaled instances or persisted across restarts. Designed to be replaced by a distributed store
 * (e.g., Redis or Kafka Streams state stores) in a future milestone.
 */
@Component
public class SlidingWindowTracker {

    private final DetectionProperties properties;

    private final Map<UUID, Boolean> seenEventIds;
    private final Map<String, List<Instant>> accountFailures;
    private final Map<String, List<IpFailureEntry>> ipFailures;
    private final List<Instant> globalFailures = new ArrayList<>();
    private final Deque<Integer> baselineWindowCounts = new ArrayDeque<>();

    private Instant latestEventTimestamp;
    private Instant currentBaselineBucketStart;
    private int currentBaselineBucketCount;

    public SlidingWindowTracker(DetectionProperties properties) {
        this.properties = properties;
        int maxIds = Math.max(1, properties.getMaxTrackedEventIds());
        this.seenEventIds = new LinkedHashMap<>(16, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<UUID, Boolean> eldest) {
                return size() > maxIds;
            }
        };
        int maxKeys = Math.max(1, properties.getMaxTrackedKeys());
        this.accountFailures = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, List<Instant>> eldest) {
                return size() > maxKeys;
            }
        };
        this.ipFailures = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, List<IpFailureEntry>> eldest) {
                return size() > maxKeys;
            }
        };
    }

    public synchronized DetectionContext recordAndSnapshot(AuthEvent event) {
        UUID eventId = event.getId();
        if (eventId != null && seenEventIds.containsKey(eventId)) {
            Instant ref = latestEventTimestamp != null ? latestEventTimestamp : event.getEventTimestamp();
            return new DetectionContext(event, true, ref, 0, 0, 0, 0, OptionalDouble.empty(), 0);
        }
        if (eventId != null) {
            seenEventIds.put(eventId, Boolean.TRUE);
        }

        Instant eventTime = event.getEventTimestamp();
        if (latestEventTimestamp == null || eventTime.isAfter(latestEventTimestamp)) {
            latestEventTimestamp = eventTime;
        }
        Instant windowEnd = latestEventTimestamp;

        Duration bruteForceWindow = properties.getBruteForce().getWindow();
        Duration sprayWindow = properties.getPasswordSpray().getWindow();
        Duration spikeWindow = properties.getFailureSpike().getWindow();
        Duration maxWindow = maxDuration(bruteForceWindow, maxDuration(sprayWindow, spikeWindow));

        boolean isFailure = "FAILURE".equalsIgnoreCase(event.getStatus());
        if (isFailure && !eventTime.isBefore(windowEnd.minus(maxWindow))) {
            recordFailure(event, eventTime, windowEnd, bruteForceWindow, sprayWindow, spikeWindow);
        }

        String accountKey = accountKey(event);
        String ipKey = safeKey(event.getIpAddress());

        int accountCount = countAccountFailures(accountKey, windowEnd.minus(bruteForceWindow));
        IpWindowStats ipStats = countIpFailures(ipKey, windowEnd.minus(sprayWindow));
        int globalCount = countGlobalFailures(windowEnd.minus(spikeWindow));
        OptionalDouble baselineAvg = computeBaselineAverage();

        return new DetectionContext(
                event,
                false,
                windowEnd,
                accountCount,
                ipStats.distinctAccounts(),
                ipStats.totalFailures(),
                globalCount,
                baselineAvg,
                baselineWindowCounts.size());
    }

    private void recordFailure(
            AuthEvent event,
            Instant eventTime,
            Instant windowEnd,
            Duration bruteForceWindow,
            Duration sprayWindow,
            Duration spikeWindow) {

        int maxPerKey = Math.max(1, properties.getMaxEventsPerKey());

        String accountKey = accountKey(event);
        List<Instant> accountList = accountFailures.computeIfAbsent(accountKey, k -> new ArrayList<>());
        accountList.add(eventTime);
        pruneInstants(accountList, windowEnd.minus(bruteForceWindow), maxPerKey);

        String ipKey = safeKey(event.getIpAddress());
        List<IpFailureEntry> ipList = ipFailures.computeIfAbsent(ipKey, k -> new ArrayList<>());
        ipList.add(new IpFailureEntry(eventTime, safeKey(event.getUsername())));
        pruneIpEntries(ipList, windowEnd.minus(sprayWindow), maxPerKey);

        globalFailures.add(eventTime);
        pruneInstants(globalFailures, windowEnd.minus(spikeWindow), maxPerKey * 10);

        updateBaselineBuckets(eventTime, spikeWindow);
    }

    private void updateBaselineBuckets(Instant eventTime, Duration spikeWindow) {
        if (currentBaselineBucketStart == null) {
            currentBaselineBucketStart = eventTime;
            currentBaselineBucketCount = 1;
            return;
        }
        if (eventTime.isBefore(currentBaselineBucketStart)) {
            return;
        }
        Instant bucketEnd = currentBaselineBucketStart.plus(spikeWindow);
        if (!eventTime.isBefore(bucketEnd)) {
            addBaselineWindowCount(currentBaselineBucketCount);
            currentBaselineBucketStart = eventTime;
            currentBaselineBucketCount = 1;
        } else {
            currentBaselineBucketCount++;
        }
    }

    private void addBaselineWindowCount(int count) {
        int maxWindows = Math.max(1, properties.getFailureSpike().getMaxBaselineWindows());
        if (baselineWindowCounts.size() >= maxWindows) {
            baselineWindowCounts.removeFirst();
        }
        baselineWindowCounts.addLast(count);
    }

    private OptionalDouble computeBaselineAverage() {
        int minWindows = properties.getFailureSpike().getMinBaselineWindows();
        if (baselineWindowCounts.size() < minWindows) {
            return OptionalDouble.empty();
        }
        return baselineWindowCounts.stream().mapToInt(Integer::intValue).average();
    }

    private int countAccountFailures(String accountKey, Instant cutoff) {
        List<Instant> list = accountFailures.get(accountKey);
        if (list == null) {
            return 0;
        }
        pruneInstants(list, cutoff, Integer.MAX_VALUE);
        return list.size();
    }

    private IpWindowStats countIpFailures(String ipKey, Instant cutoff) {
        List<IpFailureEntry> list = ipFailures.get(ipKey);
        if (list == null) {
            return new IpWindowStats(0, 0);
        }
        pruneIpEntries(list, cutoff, Integer.MAX_VALUE);
        Set<String> distinctUsers = new HashSet<>();
        for (IpFailureEntry entry : list) {
            distinctUsers.add(entry.username());
        }
        return new IpWindowStats(distinctUsers.size(), list.size());
    }

    private int countGlobalFailures(Instant cutoff) {
        pruneInstants(globalFailures, cutoff, Integer.MAX_VALUE);
        return globalFailures.size();
    }

    private void pruneInstants(List<Instant> list, Instant cutoff, int maxSize) {
        Iterator<Instant> it = list.iterator();
        while (it.hasNext()) {
            if (it.next().isBefore(cutoff)) {
                it.remove();
            }
        }
        while (list.size() > maxSize) {
            list.remove(0);
        }
    }

    private void pruneIpEntries(List<IpFailureEntry> list, Instant cutoff, int maxSize) {
        Iterator<IpFailureEntry> it = list.iterator();
        while (it.hasNext()) {
            if (it.next().timestamp().isBefore(cutoff)) {
                it.remove();
            }
        }
        while (list.size() > maxSize) {
            list.remove(0);
        }
    }

    private String accountKey(AuthEvent event) {
        return safeKey(event.getRealm()) + "|" + safeKey(event.getUsername());
    }

    private String safeKey(String value) {
        return value == null ? "unknown" : value;
    }

    private Duration maxDuration(Duration a, Duration b) {
        return a.compareTo(b) >= 0 ? a : b;
    }

    private record IpFailureEntry(Instant timestamp, String username) {
    }

    private record IpWindowStats(int distinctAccounts, int totalFailures) {
    }
}
