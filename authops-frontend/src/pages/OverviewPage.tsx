import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { authOpsApi } from '../services/api';
import type { AnalyticsRange, AnalyticsSummary, SecurityAlert } from '../types/authops';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SeverityBadge,
  StatusBadge,
} from '../components/StateViews';

const RANGES: Array<{ value: AnalyticsRange; label: string }> = [
  { value: '1h', label: 'Last Hour' },
  { value: '24h', label: 'Last 24 Hours' },
  { value: '7d', label: 'Last 7 Days' },
  { value: '30d', label: 'Last 30 Days' },
];

export function OverviewPage() {
  const [range, setRange] = useState<AnalyticsRange>('24h');
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async (selectedRange: AnalyticsRange) => {
    setLoading(true);
    setError(null);
    try {
      const [summaryData, alertsData] = await Promise.all([
        authOpsApi.getAnalyticsSummary(selectedRange),
        authOpsApi.getAlerts({ page: 0, size: 5, sort: 'lastSeenAt,desc' }),
      ]);
      setSummary(summaryData);
      setAlerts(alertsData.content);
    } catch {
      setError('Failed to load overview metrics from AuthOps backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData(range);
  }, [range]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">Security Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time identity telemetry, threat detections, and active security alerts.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="overview-range" className="text-xs font-medium text-slate-400">
            Window
          </label>
          <select
            id="overview-range"
            value={range}
            onChange={(e) => setRange(e.target.value as AnalyticsRange)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            {RANGES.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {loading && <LoadingState />}
      {error && <ErrorState message={error} onRetry={() => void loadData(range)} />}

      {!loading && !error && summary && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard label="Total Auth Attempts" value={summary.overview.totalAttempts} />
            <KpiCard label="Successful Logins" value={summary.overview.successfulLogins} accent="text-emerald-400" />
            <KpiCard label="Failed Logins" value={summary.overview.failedLogins} accent="text-rose-400" />
            <KpiCard label="Failure Rate" value={`${summary.overview.failurePercentage}%`} accent="text-amber-300" />
            <KpiCard label="Active Security Alerts" value={summary.overview.activeAlerts} accent="text-sky-400" />
            <KpiCard label="Critical Alerts" value={summary.overview.criticalAlerts} accent="text-rose-400" />
            <KpiCard label="Unique Users" value={summary.overview.uniqueUsers} />
            <KpiCard label="Unique Source IPs" value={summary.overview.uniqueSourceIps} />
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 xl:col-span-2">
              <h2 className="text-base font-semibold text-slate-100">Authentication Activity Trend</h2>
              <p className="mb-4 text-xs text-slate-400">Success vs. failure events across the selected window</p>
              {summary.activityTrend.length === 0 ? (
                <EmptyState
                  title="No authentication events in range"
                  description="Trigger logins in Keycloak or ingest events via POST /api/v1/events to populate trends."
                />
              ) : (
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={summary.activityTrend}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={12} />
                      <YAxis stroke="#94a3b8" fontSize={12} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          borderColor: '#334155',
                          color: '#f1f5f9',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="successCount"
                        name="Success"
                        stroke="#10b981"
                        fill="#10b981"
                        fillOpacity={0.15}
                      />
                      <Area
                        type="monotone"
                        dataKey="failureCount"
                        name="Failure"
                        stroke="#f43f5e"
                        fill="#f43f5e"
                        fillOpacity={0.2}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-base font-semibold text-slate-100">Recent Alerts</h2>
                <Link to="/alerts" className="text-xs font-medium text-sky-400 hover:text-sky-300">
                  View all
                </Link>
              </div>
              {alerts.length === 0 ? (
                <EmptyState
                  title="No alerts recorded"
                  description="Security alerts appear here when detection rules trigger."
                />
              ) : (
                <ul className="space-y-3">
                  {alerts.map((alert) => (
                    <li
                      key={alert.id}
                      className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 transition-colors hover:border-slate-700"
                    >
                      <Link to={`/alerts/${alert.id}`} className="block space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs font-semibold text-slate-200">{alert.title}</span>
                          <SeverityBadge severity={alert.severity} />
                        </div>
                        <div className="flex items-center justify-between text-xs text-slate-400">
                          <span>{alert.username ?? alert.sourceIp ?? alert.realm}</span>
                          <StatusBadge status={alert.status} />
                        </div>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}

function KpiCard({ label, value, accent = 'text-slate-100' }: { label: string; value: number | string; accent?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className={`mt-2 text-2xl font-bold tracking-tight ${accent}`}>{value}</div>
    </div>
  );
}
