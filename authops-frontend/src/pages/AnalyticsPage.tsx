import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { authOpsApi } from '../services/api';
import type { AnalyticsRange, AnalyticsSummary } from '../types/authops';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

export function AnalyticsPage() {
  const [range, setRange] = useState<AnalyticsRange>('24h');
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async (selectedRange: AnalyticsRange) => {
    setLoading(true);
    setError(null);
    try {
      setSummary(await authOpsApi.getAnalyticsSummary(selectedRange));
    } catch {
      setError('Unable to load authentication analytics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load(range);
  }, [range]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Authentication Analytics</h1>
          <p className="text-sm text-slate-400">
            Login trends, failure distribution, realm activity, and top targeted accounts.
          </p>
        </div>
        <select
          aria-label="Analytics time range"
          value={range}
          onChange={(e) => setRange(e.target.value as AnalyticsRange)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100"
        >
          <option value="1h">Last Hour</option>
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
        </select>
      </div>

      {loading && <LoadingState />}
      {error && <ErrorState message={error} onRetry={() => void load(range)} />}

      {!loading && !error && summary && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <ChartCard title="Success vs Failed Login Trends">
            {summary.activityTrend.length === 0 ? (
              <EmptyState title="No trend data" description="No authentication events found in this window." />
            ) : (
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={summary.activityTrend}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                    <Line type="monotone" dataKey="successCount" name="Success" stroke="#10b981" strokeWidth={2} />
                    <Line type="monotone" dataKey="failureCount" name="Failure" stroke="#f43f5e" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </ChartCard>

          <ChartCard title="Failure Distribution by Reason">
            {summary.failureReasons.length === 0 ? (
              <EmptyState title="No failures recorded" description="No failed login reasons in this window." />
            ) : (
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={summary.failureReasons}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                    <Bar dataKey="count" name="Failures" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </ChartCard>

          <ChartCard title="Login Activity by Realm">
            <RankedTable items={summary.realmBreakdown} emptyText="No realm activity in this window." />
          </ChartCard>

          <ChartCard title="Top Source IPs">
            <RankedTable items={summary.topSourceIps} emptyText="No source IP activity in this window." />
          </ChartCard>

          <ChartCard title="Most Frequently Targeted Accounts (Failures)">
            <RankedTable items={summary.topTargetedAccounts} emptyText="No targeted accounts in this window." />
          </ChartCard>
        </div>
      )}
    </div>
  );
}

function ChartCard({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <h2 className="mb-4 text-base font-semibold text-slate-100">{title}</h2>
      {children}
    </section>
  );
}

function RankedTable({ items, emptyText }: { items: Array<{ name: string; count: number }>; emptyText: string }) {
  if (items.length === 0) {
    return <EmptyState title="No data" description={emptyText} />;
  }
  return (
    <ul className="divide-y divide-slate-800">
      {items.map((item) => (
        <li key={item.name} className="flex items-center justify-between py-2.5 text-sm">
          <span className="font-mono text-slate-200">{item.name}</span>
          <span className="rounded-md bg-slate-800 px-2.5 py-0.5 text-xs font-semibold text-sky-300">
            {item.count}
          </span>
        </li>
      ))}
    </ul>
  );
}
