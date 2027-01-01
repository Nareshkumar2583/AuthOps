package com.authops.backend.enrichment;

import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Optional IP intelligence enrichment with private/loopback detection and bounded caching.
 * Never sends usernames or user IDs to external providers and never blocks event ingestion.
 */
@Service
public class IpEnrichmentService {

    private static final int MAX_CACHE_SIZE = 2_000;

    private final Map<String, GeoLocation> cache = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, GeoLocation> eldest) {
            return size() > MAX_CACHE_SIZE;
        }
    };

    public synchronized GeoLocation lookup(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return GeoLocation.unavailable();
        }
        GeoLocation cached = cache.get(ipAddress);
        if (cached != null) {
            return cached;
        }

        GeoLocation resolved = resolveSafely(ipAddress);
        cache.put(ipAddress, resolved);
        return resolved;
    }

    public synchronized void seedForTesting(String ipAddress, GeoLocation location) {
        cache.put(ipAddress, location);
    }

    private GeoLocation resolveSafely(String ipAddress) {
        try {
            InetAddress addr = InetAddress.getByName(ipAddress);
            if (addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isLinkLocalAddress()) {
                return new GeoLocation("INTERNAL", "Private/Loopback", null, null, true);
            }
            return GeoLocation.unavailable();
        } catch (UnknownHostException | SecurityException exception) {
            return GeoLocation.unavailable();
        }
    }

    public String maskIp(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return "unknown";
        }
        int lastDot = ipAddress.lastIndexOf('.');
        if (lastDot > 0) {
            return ipAddress.substring(0, lastDot) + ".xxx";
        }
        int lastColon = ipAddress.lastIndexOf(':');
        if (lastColon > 0) {
            return ipAddress.substring(0, lastColon) + ":xxxx";
        }
        return "masked";
    }

    public record GeoLocation(
            String countryCode,
            String city,
            Double latitude,
            Double longitude,
            boolean internalNetwork) {

        public static GeoLocation unavailable() {
            return new GeoLocation("UNKNOWN", "Unavailable", null, null, false);
        }

        public boolean hasCoordinates() {
            return latitude != null && longitude != null;
        }
    }
}
