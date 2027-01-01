package com.authops.backend.alert;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "security_alerts",
        indexes = {
                @Index(name = "idx_security_alerts_status", columnList = "status"),
                @Index(name = "idx_security_alerts_severity", columnList = "severity"),
                @Index(name = "idx_security_alerts_realm", columnList = "realm"),
                @Index(name = "idx_security_alerts_rule_id", columnList = "rule_id"),
                @Index(name = "idx_security_alerts_username", columnList = "username"),
                @Index(name = "idx_security_alerts_source_ip", columnList = "source_ip"),
                @Index(name = "idx_security_alerts_last_seen_at", columnList = "last_seen_at")
        }
)
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "fingerprint", nullable = false, length = 255)
    private String fingerprint;

    @Column(name = "active_fingerprint", length = 255, unique = true)
    private String activeFingerprint;

    @Column(name = "rule_id", nullable = false, length = 64)
    private String ruleId;

    @Column(name = "rule_name", nullable = false, length = 255)
    private String ruleName;

    @Column(name = "severity", nullable = false, length = 32)
    private String severity;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "description", nullable = false, length = 1000)
    private String description;

    @Column(name = "realm", nullable = false, length = 255)
    private String realm;

    @Column(name = "username", length = 255)
    private String username;

    @Column(name = "source_ip", length = 45)
    private String sourceIp;

    @Column(name = "risk_score", nullable = false)
    private Integer riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private AlertStatus status;

    @Column(name = "evidence", columnDefinition = "TEXT")
    private String evidence;

    @Column(name = "first_seen_at", nullable = false, updatable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Column(name = "occurrence_count", nullable = false)
    private Long occurrenceCount;

    @Column(name = "acknowledged_at")
    private Instant acknowledgedAt;

    @Column(name = "resolved_at")
    private Instant resolvedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected Alert() {
    }

    public Alert(
            String fingerprint,
            String ruleId,
            String ruleName,
            String severity,
            String title,
            String description,
            String realm,
            String username,
            String sourceIp,
            Integer riskScore,
            String evidence,
            Instant seenAt) {
        Instant now = Instant.now();
        this.fingerprint = fingerprint;
        this.activeFingerprint = fingerprint;
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.severity = severity;
        this.title = title;
        this.description = description;
        this.realm = realm;
        this.username = username;
        this.sourceIp = sourceIp;
        this.riskScore = riskScore;
        this.status = AlertStatus.OPEN;
        this.evidence = evidence;
        this.firstSeenAt = seenAt;
        this.lastSeenAt = seenAt;
        this.occurrenceCount = 1L;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public void recordOccurrence(Instant seenAt, Integer updatedRiskScore, String updatedSeverity, String updatedEvidence) {
        if (seenAt != null && seenAt.isAfter(this.lastSeenAt)) {
            this.lastSeenAt = seenAt;
        }
        if (updatedRiskScore != null && updatedRiskScore > this.riskScore) {
            this.riskScore = updatedRiskScore;
            if (updatedSeverity != null) {
                this.severity = updatedSeverity;
            }
        }
        if (updatedEvidence != null) {
            this.evidence = updatedEvidence;
        }
        this.occurrenceCount = this.occurrenceCount + 1L;
        this.updatedAt = Instant.now();
    }

    public void transitionTo(AlertStatus targetStatus) {
        if (!this.status.canTransitionTo(targetStatus)) {
            throw new IllegalStateException(
                    "Invalid alert status transition from " + this.status + " to " + targetStatus);
        }
        Instant now = Instant.now();
        this.status = targetStatus;
        this.updatedAt = now;
        if (targetStatus == AlertStatus.ACKNOWLEDGED) {
            this.acknowledgedAt = now;
        } else if (targetStatus == AlertStatus.RESOLVED) {
            this.resolvedAt = now;
            this.activeFingerprint = null;
        }
    }

    public UUID getId() {
        return id;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public String getActiveFingerprint() {
        return activeFingerprint;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getRuleName() {
        return ruleName;
    }

    public String getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public String getRealm() {
        return realm;
    }

    public String getUsername() {
        return username;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public Integer getRiskScore() {
        return riskScore;
    }

    public AlertStatus getStatus() {
        return status;
    }

    public String getEvidence() {
        return evidence;
    }

    public Instant getFirstSeenAt() {
        return firstSeenAt;
    }

    public Instant getLastSeenAt() {
        return lastSeenAt;
    }

    public Long getOccurrenceCount() {
        return occurrenceCount;
    }

    public Instant getAcknowledgedAt() {
        return acknowledgedAt;
    }

    public Instant getResolvedAt() {
        return resolvedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
