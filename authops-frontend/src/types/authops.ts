export type AlertStatus = 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type AnalyticsRange = '1h' | '24h' | '7d' | '30d';

export interface PagedResponse<T> {
  content: T[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface AuthEvent {
  id: string;
  eventType: string;
  status: 'SUCCESS' | 'FAILURE';
  realm: string;
  username: string;
  userId: string | null;
  ipAddress: string;
  error: string | null;
  eventTimestamp: string;
  receivedAt: string;
}

export interface SecurityAlert {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  title: string;
  description: string;
  realm: string;
  username: string | null;
  sourceIp: string | null;
  riskScore: number;
  status: AlertStatus;
  occurrenceCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  acknowledgedAt: string | null;
  resolvedAt: string | null;
  evidence: Record<string, unknown>;
}

export interface AnalyticsSummary {
  range: AnalyticsRange;
  startTime: string;
  endTime: string;
  overview: {
    totalAttempts: number;
    successfulLogins: number;
    failedLogins: number;
    failurePercentage: number;
    activeAlerts: number;
    criticalAlerts: number;
    uniqueUsers: number;
    uniqueSourceIps: number;
  };
  activityTrend: Array<{
    bucket: string;
    successCount: number;
    failureCount: number;
    totalCount: number;
  }>;
  realmBreakdown: Array<{ name: string; count: number }>;
  failureReasons: Array<{ name: string; count: number }>;
  topSourceIps: Array<{ name: string; count: number }>;
  topTargetedAccounts: Array<{ name: string; count: number }>;
}

export interface DetectionRulesConfig {
  rules: Array<{
    ruleId: string;
    ruleName: string;
    severity: Severity;
  }>;
  configuration: {
    maxTrackedEventIds: number;
    maxTrackedKeys: number;
    maxEventsPerKey: number;
    repeatedIpThreshold: number;
    bruteForce: { threshold: number; window: string };
    passwordSpray: { distinctAccountsThreshold: number; window: string };
    failureSpike: {
      threshold: number;
      window: string;
      baselineMultiplier: number;
      minBaselineWindows: number;
      maxBaselineWindows: number;
    };
    riskWeights: {
      repeatedFailedAttempts: number;
      multipleAccountsTargeted: number;
      repeatedSourceIpActivity: number;
      failureSpike: number;
      correlatedSignals: number;
    };
  };
}
