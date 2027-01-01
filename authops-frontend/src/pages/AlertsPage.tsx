import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { authOpsApi } from '../services/api';
import type { AlertStatus, PagedResponse, SecurityAlert } from '../types/authops';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SeverityBadge,
  StatusBadge,
} from '../components/StateViews';

export function AlertsPage() {
  const { canManageAlerts } = useAuth();
  const [data, setData] = useState<PagedResponse<SecurityAlert> | null>(null);
  const [statusFilter, setStatusFilter] = useState<AlertStatus | ''>('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [usernameSearch, setUsernameSearch] = useState('');
  const [sort, setSort] = useState('lastSeenAt,desc');
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await authOpsApi.getAlerts({
        status: statusFilter,
        severity: severityFilter,
        username: usernameSearch.trim() || undefined,
        page,
        size: 10,
        sort,
      });
      setData(result);
    } catch {
      setError('Failed to fetch security alerts.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, usernameSearch, page, sort]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  const handleStatusChange = async (id: string, nextStatus: AlertStatus) => {
    setUpdatingId(id);
    setError(null);
    try {
      await authOpsApi.updateAlertStatus(id, nextStatus);
      await loadAlerts();
    } catch {
      setError('Failed to update alert status. Verify the transition is allowed.');
    } finally {
      setUpdatingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Security Alerts</h1>
        <p className="text-sm text-slate-400">
          Triage, acknowledge, and resolve deduplicated identity threat alerts.
        </p>
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <input
          type="text"
          aria-label="Search by username"
          placeholder="Search username..."
          value={usernameSearch}
          onChange={(e) => {
            setUsernameSearch(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <select
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as AlertStatus | '');
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        >
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
          <option value="RESOLVED">RESOLVED</option>
        </select>
        <select
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        >
          <option value="">All Severities</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <select
          aria-label="Sort alerts"
          value={sort}
          onChange={(e) => setSort(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        >
          <option value="lastSeenAt,desc">Newest First</option>
          <option value="riskScore,desc">Highest Risk Score</option>
          <option value="occurrenceCount,desc">Most Occurrences</option>
        </select>
      </div>

      {loading && <LoadingState />}
      {error && <ErrorState message={error} onRetry={() => void loadAlerts()} />}

      {!loading && data && data.content.length === 0 && (
        <EmptyState
          title="No matching security alerts"
          description="Adjust your filters or wait for detection rules to trigger."
        />
      )}

      {!loading && data && data.content.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
            <thead className="bg-slate-900 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Rule / Alert</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Count</th>
                <th className="px-4 py-3">Last Seen</th>
                <th className="px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {data.content.map((alert) => (
                <tr key={alert.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3">
                    <Link to={`/alerts/${alert.id}`} className="font-medium text-sky-400 hover:underline">
                      {alert.ruleName}
                    </Link>
                    <div className="font-mono text-xs text-slate-500">{alert.id.slice(0, 8)}</div>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{alert.riskScore}</td>
                  <td className="px-4 py-3 text-xs text-slate-300">
                    <div>{alert.username ?? '-'}</div>
                    <div className="font-mono text-slate-500">{alert.sourceIp ?? alert.realm}</div>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={alert.status} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{alert.occurrenceCount}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {new Date(alert.lastSeenAt).toLocaleString()}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex gap-2">
                      {canManageAlerts && alert.status === 'OPEN' && (
                        <button
                          type="button"
                          disabled={updatingId === alert.id}
                          onClick={() => void handleStatusChange(alert.id, 'ACKNOWLEDGED')}
                          className="rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                        >
                          Acknowledge
                        </button>
                      )}
                      {canManageAlerts && alert.status !== 'RESOLVED' && (
                        <button
                          type="button"
                          disabled={updatingId === alert.id}
                          onClick={() => void handleStatusChange(alert.id, 'RESOLVED')}
                          className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                        >
                          Resolve
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
            <span>
              Page {data.page + 1} of {Math.max(1, data.totalPages)} ({data.totalElements} alerts)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded border border-slate-700 px-3 py-1 text-slate-200 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page + 1 >= data.totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="rounded border border-slate-700 px-3 py-1 text-slate-200 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
