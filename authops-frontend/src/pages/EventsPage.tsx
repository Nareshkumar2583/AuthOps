import { useCallback, useEffect, useState } from 'react';
import { authOpsApi } from '../services/api';
import type { AuthEvent, PagedResponse } from '../types/authops';
import { EmptyState, ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

export function EventsPage() {
  const [data, setData] = useState<PagedResponse<AuthEvent> | null>(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [usernameFilter, setUsernameFilter] = useState('');
  const [realmFilter, setRealmFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authOpsApi.getEvents({
        status: statusFilter || undefined,
        username: usernameFilter.trim() || undefined,
        realm: realmFilter.trim() || undefined,
        ipAddress: ipFilter.trim() || undefined,
        page,
        size: 15,
        sort: 'eventTimestamp,desc',
      });
      setData(res);
    } catch {
      setError('Failed to fetch authentication events.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, usernameFilter, realmFilter, ipFilter, page]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Authentication Events</h1>
        <p className="text-sm text-slate-400">
          Persisted Keycloak authentication telemetry without credentials or tokens.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <input
          type="text"
          aria-label="Filter by username"
          placeholder="Username..."
          value={usernameFilter}
          onChange={(e) => {
            setUsernameFilter(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500"
        />
        <input
          type="text"
          aria-label="Filter by realm"
          placeholder="Realm..."
          value={realmFilter}
          onChange={(e) => {
            setRealmFilter(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500"
        />
        <input
          type="text"
          aria-label="Filter by source IP"
          placeholder="Source IP..."
          value={ipFilter}
          onChange={(e) => {
            setIpFilter(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500"
        />
        <select
          aria-label="Filter by event status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
        >
          <option value="">All Statuses</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="FAILURE">FAILURE</option>
        </select>
      </div>

      {loading && <LoadingState />}
      {error && <ErrorState message={error} onRetry={() => void loadEvents()} />}

      {!loading && data && data.content.length === 0 && (
        <EmptyState
          title="No authentication events found"
          description="Adjust your filters or trigger login events in Keycloak."
        />
      )}

      {!loading && data && data.content.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
            <thead className="bg-slate-900 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Username</th>
                <th className="px-4 py-3">Realm</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">Error</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {data.content.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {new Date(ev.eventTimestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-200">{ev.eventType}</td>
                  <td className="px-4 py-3">
                    <StatusBadge status={ev.status} />
                  </td>
                  <td className="px-4 py-3 text-slate-200">{ev.username}</td>
                  <td className="px-4 py-3 text-slate-300">{ev.realm}</td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">{ev.ipAddress}</td>
                  <td className="px-4 py-3 text-xs text-rose-300">{ev.error ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
            <span>
              Page {data.page + 1} of {Math.max(1, data.totalPages)} ({data.totalElements} events)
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
