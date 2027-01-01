import { useEffect, useState } from 'react';
import { authOpsApi } from '../services/api';
import type { DetectionRulesConfig } from '../types/authops';
import { ErrorState, LoadingState, SeverityBadge } from '../components/StateViews';

export function ThreatDetectionPage() {
  const [config, setConfig] = useState<DetectionRulesConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setConfig(await authOpsApi.getDetectionRules());
    } catch {
      setError('Failed to load detection rules from backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Threat Detection Engine</h1>
        <p className="text-sm text-slate-400">
          Active rule-based detection modules, sliding-window thresholds, and risk scoring weights.
        </p>
      </div>

      {loading && <LoadingState />}
      {error && <ErrorState message={error} onRetry={() => void load()} />}

      {!loading && config && (
        <>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {config.rules.map((rule) => (
              <div key={rule.ruleId} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-sky-400">{rule.ruleId}</span>
                  <SeverityBadge severity={rule.severity} />
                </div>
                <h2 className="mt-2 text-base font-semibold text-slate-100">{rule.ruleName}</h2>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h2 className="mb-3 text-base font-semibold">Configured Detection Thresholds</h2>
              <dl className="space-y-2 text-sm">
                <ConfigRow
                  label="Brute Force (BRUTE_FORCE_001)"
                  value={`${config.configuration.bruteForce.threshold} failures / ${config.configuration.bruteForce.window}`}
                />
                <ConfigRow
                  label="Password Spraying (PASSWORD_SPRAY_001)"
                  value={`${config.configuration.passwordSpray.distinctAccountsThreshold} distinct accounts / ${config.configuration.passwordSpray.window}`}
                />
                <ConfigRow
                  label="Failure Spike (FAILURE_SPIKE_001)"
                  value={`${config.configuration.failureSpike.threshold} failures (${config.configuration.failureSpike.baselineMultiplier}x baseline)`}
                />
                <ConfigRow
                  label="Repeated Source IP Threshold"
                  value={`${config.configuration.repeatedIpThreshold} failures`}
                />
              </dl>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h2 className="mb-3 text-base font-semibold">Risk Scoring Weights (0–100)</h2>
              <dl className="space-y-2 text-sm">
                <ConfigRow
                  label="Repeated Failed Attempts"
                  value={`+${config.configuration.riskWeights.repeatedFailedAttempts}`}
                />
                <ConfigRow
                  label="Multiple Accounts Targeted"
                  value={`+${config.configuration.riskWeights.multipleAccountsTargeted}`}
                />
                <ConfigRow
                  label="Repeated Source IP Activity"
                  value={`+${config.configuration.riskWeights.repeatedSourceIpActivity}`}
                />
                <ConfigRow
                  label="Failure Spike"
                  value={`+${config.configuration.riskWeights.failureSpike}`}
                />
                <ConfigRow
                  label="Correlated Suspicious Signals"
                  value={`+${config.configuration.riskWeights.correlatedSignals}`}
                />
              </dl>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

function ConfigRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between border-b border-slate-800 py-2">
      <dt className="text-slate-400">{label}</dt>
      <dd className="font-mono text-xs text-slate-100">{value}</dd>
    </div>
  );
}
