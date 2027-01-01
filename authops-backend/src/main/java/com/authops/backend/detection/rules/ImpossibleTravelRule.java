package com.authops.backend.detection.rules;

import com.authops.backend.detection.DetectionContext;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.DetectionRule;
import com.authops.backend.detection.Severity;
import com.authops.backend.enrichment.IpEnrichmentService;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Optional impossible-travel detection rule for successful logins.
 * Accounts for VPNs, proxies, and coarse IP geolocation; never treated as definitive proof of compromise.
 */
@Component
public class ImpossibleTravelRule implements DetectionRule {

    public static final String RULE_ID = "IMPOSSIBLE_TRAVEL_001";
    private static final String RULE_NAME = "Impossible Travel Detection";
    private static final double MAX_SPEED_KMH = 900.0;
    private static final double MIN_DISTANCE_KM = 500.0;
    private static final int MAX_TRACKED_USERS = 5_000;

    private final IpEnrichmentService ipEnrichmentService;
    private final Map<String, LastLoginLocation> lastLocations = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, LastLoginLocation> eldest) {
            return size() > MAX_TRACKED_USERS;
        }
    };

    public ImpossibleTravelRule(IpEnrichmentService ipEnrichmentService) {
        this.ipEnrichmentService = ipEnrichmentService;
    }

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
        return Severity.MEDIUM;
    }

    @Override
    public synchronized DetectionResult evaluate(DetectionContext context) {
        if (context.duplicateEvent() || context.isFailure() || context.event() == null) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        IpEnrichmentService.GeoLocation currentGeo = ipEnrichmentService.lookup(context.event().getIpAddress());
        if (currentGeo.internalNetwork() || !currentGeo.hasCoordinates()) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        String key = context.event().getRealm() + "|" + context.event().getUsername();
        Instant currentTime = context.event().getEventTimestamp();
        LastLoginLocation previous = lastLocations.get(key);
        lastLocations.put(key, new LastLoginLocation(currentGeo, currentTime));

        if (previous == null || !currentTime.isAfter(previous.timestamp())) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        double distanceKm = haversineKm(
                previous.geo().latitude(),
                previous.geo().longitude(),
                currentGeo.latitude(),
                currentGeo.longitude());
        double hours = Math.max(1.0 / 3600.0, Duration.between(previous.timestamp(), currentTime).toSeconds() / 3600.0);
        double speedKmh = distanceKm / hours;

        if (distanceKm < MIN_DISTANCE_KM || speedKmh <= MAX_SPEED_KMH) {
            return DetectionResult.notTriggered(RULE_ID, RULE_NAME, getSeverity());
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("username", context.event().getUsername());
        evidence.put("distanceKm", Math.round(distanceKm));
        evidence.put("impliedSpeedKmh", Math.round(speedKmh));
        evidence.put("previousCountry", previous.geo().countryCode());
        evidence.put("currentCountry", currentGeo.countryCode());
        evidence.put("caveat", "May reflect VPN, proxy, or mobile network handoff");

        return DetectionResult.triggered(
                RULE_ID,
                RULE_NAME,
                getSeverity(),
                "Rapid geographic login shift detected for " + context.event().getUsername(),
                evidence);
    }

    private double haversineKm(double lat1, double lon1, double lat2, double lon2) {
        double r = 6371.0;
        double dLat = Math.toRadians(lat2 - lat1);
        double dLon = Math.toRadians(lon2 - lon1);
        double a = Math.sin(dLat / 2) * Math.sin(dLat / 2)
                + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2))
                * Math.sin(dLon / 2) * Math.sin(dLon / 2);
        return 2 * r * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    }

    private record LastLoginLocation(IpEnrichmentService.GeoLocation geo, Instant timestamp) {
    }
}
