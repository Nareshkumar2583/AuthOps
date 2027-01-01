package com.authops.backend.detection;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "authops.detection")
public class DetectionProperties {

    private int maxTrackedEventIds = 10_000;
    private int maxTrackedKeys = 5_000;
    private int maxEventsPerKey = 500;
    private int repeatedIpThreshold = 5;

    private BruteForce bruteForce = new BruteForce();
    private PasswordSpray passwordSpray = new PasswordSpray();
    private FailureSpike failureSpike = new FailureSpike();
    private RiskWeights riskWeights = new RiskWeights();

    public int getMaxTrackedEventIds() {
        return maxTrackedEventIds;
    }

    public void setMaxTrackedEventIds(int maxTrackedEventIds) {
        this.maxTrackedEventIds = maxTrackedEventIds;
    }

    public int getMaxTrackedKeys() {
        return maxTrackedKeys;
    }

    public void setMaxTrackedKeys(int maxTrackedKeys) {
        this.maxTrackedKeys = maxTrackedKeys;
    }

    public int getMaxEventsPerKey() {
        return maxEventsPerKey;
    }

    public void setMaxEventsPerKey(int maxEventsPerKey) {
        this.maxEventsPerKey = maxEventsPerKey;
    }

    public int getRepeatedIpThreshold() {
        return repeatedIpThreshold;
    }

    public void setRepeatedIpThreshold(int repeatedIpThreshold) {
        this.repeatedIpThreshold = repeatedIpThreshold;
    }

    public BruteForce getBruteForce() {
        return bruteForce;
    }

    public void setBruteForce(BruteForce bruteForce) {
        this.bruteForce = bruteForce;
    }

    public PasswordSpray getPasswordSpray() {
        return passwordSpray;
    }

    public void setPasswordSpray(PasswordSpray passwordSpray) {
        this.passwordSpray = passwordSpray;
    }

    public FailureSpike getFailureSpike() {
        return failureSpike;
    }

    public void setFailureSpike(FailureSpike failureSpike) {
        this.failureSpike = failureSpike;
    }

    public RiskWeights getRiskWeights() {
        return riskWeights;
    }

    public void setRiskWeights(RiskWeights riskWeights) {
        this.riskWeights = riskWeights;
    }

    public static class BruteForce {
        private int threshold = 10;
        private Duration window = Duration.ofMinutes(5);

        public int getThreshold() {
            return threshold;
        }

        public void setThreshold(int threshold) {
            this.threshold = threshold;
        }

        public Duration getWindow() {
            return window;
        }

        public void setWindow(Duration window) {
            this.window = window;
        }
    }

    public static class PasswordSpray {
        private int distinctAccountsThreshold = 20;
        private Duration window = Duration.ofMinutes(5);

        public int getDistinctAccountsThreshold() {
            return distinctAccountsThreshold;
        }

        public void setDistinctAccountsThreshold(int distinctAccountsThreshold) {
            this.distinctAccountsThreshold = distinctAccountsThreshold;
        }

        public Duration getWindow() {
            return window;
        }

        public void setWindow(Duration window) {
            this.window = window;
        }
    }

    public static class FailureSpike {
        private int threshold = 50;
        private Duration window = Duration.ofMinutes(5);
        private double baselineMultiplier = 2.0;
        private int minBaselineWindows = 3;
        private int maxBaselineWindows = 12;

        public int getThreshold() {
            return threshold;
        }

        public void setThreshold(int threshold) {
            this.threshold = threshold;
        }

        public Duration getWindow() {
            return window;
        }

        public void setWindow(Duration window) {
            this.window = window;
        }

        public double getBaselineMultiplier() {
            return baselineMultiplier;
        }

        public void setBaselineMultiplier(double baselineMultiplier) {
            this.baselineMultiplier = baselineMultiplier;
        }

        public int getMinBaselineWindows() {
            return minBaselineWindows;
        }

        public void setMinBaselineWindows(int minBaselineWindows) {
            this.minBaselineWindows = minBaselineWindows;
        }

        public int getMaxBaselineWindows() {
            return maxBaselineWindows;
        }

        public void setMaxBaselineWindows(int maxBaselineWindows) {
            this.maxBaselineWindows = maxBaselineWindows;
        }
    }

    public static class RiskWeights {
        private int repeatedFailedAttempts = 25;
        private int multipleAccountsTargeted = 30;
        private int repeatedSourceIpActivity = 20;
        private int failureSpike = 15;
        private int correlatedSignals = 10;

        public int getRepeatedFailedAttempts() {
            return repeatedFailedAttempts;
        }

        public void setRepeatedFailedAttempts(int repeatedFailedAttempts) {
            this.repeatedFailedAttempts = repeatedFailedAttempts;
        }

        public int getMultipleAccountsTargeted() {
            return multipleAccountsTargeted;
        }

        public void setMultipleAccountsTargeted(int multipleAccountsTargeted) {
            this.multipleAccountsTargeted = multipleAccountsTargeted;
        }

        public int getRepeatedSourceIpActivity() {
            return repeatedSourceIpActivity;
        }

        public void setRepeatedSourceIpActivity(int repeatedSourceIpActivity) {
            this.repeatedSourceIpActivity = repeatedSourceIpActivity;
        }

        public int getFailureSpike() {
            return failureSpike;
        }

        public void setFailureSpike(int failureSpike) {
            this.failureSpike = failureSpike;
        }

        public int getCorrelatedSignals() {
            return correlatedSignals;
        }

        public void setCorrelatedSignals(int correlatedSignals) {
            this.correlatedSignals = correlatedSignals;
        }
    }
}
