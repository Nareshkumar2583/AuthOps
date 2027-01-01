import { useState } from 'react';
import { Link } from 'react-router-dom';
import { authOpsApi } from '../services/api';
import type { AuthEvent, SecurityAlert } from '../types/authops';
import { EmptyState, ErrorState, LoadingState, SeverityBadge, StatusBadge } from '../components/StateViews';

interface TimelineEntry {
  id: string;
  timestamp: string;
  kind: 'EVENT' | 'ALERT_CREATED' | 'ALERT_ACKNOWLEDGED' | 'ALERT_RESOLVED';
  title: string;
  detail: string;
  badge?: React.ReactNode;
  linkTo?: string;
}

export function InvestigationPage() {
  const [username, setUsername] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [entries, setEntries] = useState<TimelineEntry[]>([]);
  const [hasSearched, setHasSearched] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  const runInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() && !sourceIp.trim()) {
      setValidationError('Enter a username or source IP to investigate.');
      return;
    }
    setValidationError(null);
    setLoading(true);
    setError(null);
    setHasSearched(true);

    try {
      const [eventsRes, alertsRes] = await Promise.all([
        authOpsApi.getEvents({
          username: username.trim() || undefined,
          ipAddress: sourceIp.trim() || undefined,
          size: 50,
          sort: 'eventTimestamp,asc',
        }),
        authOpsApi.getAlerts({
          username: username.trim() || undefined,
          sourceIp: sourceIp.trim() || undefined,
          size: 50,
          sort: 'firstSeenAt,asc',
        }),
      ]);

      const timeline = buildTimeline(eventsRes.content, alertsRes.content);
      setEntries(timeline);
    } catch {
      setError('Failed to build investigation timeline from backend APIs.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Incident Investigation Timeline</h1>
        <p className="text-sm text-slate-400">
          Inspect chronological authentication events, detection triggers, and analyst status changes for an entity.
        </p>
      </div>

      <form
        onSubmit={(e) => void runInvestigation(e)}
        className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:flex-row sm:items-end"
      >
        <div className="flex-1">
          <label htmlFor="inv-username" className="block text-xs font-medium text-slate-400">
            Target Username
          </label>
          <input
            id="inv-username"
            type="text"
            placeholder="e.g. testuser"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
          />
        </div>
        <div className="flex-1">
          <label htmlFor="inv-ip" className="block text-xs font-medium text-slate-400">
            Source IP
          </label>
          <input
            id="inv-ip"
            type="text"
            placeholder="e.g. 127.0.0.1"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
          />
        </div>
        <button
          type="submit"
          className="rounded-lg bg-sky-600 px-5 py-2 text-sm font-semibold text-white hover:bg-sky-500"
        >
          Investigate
        </button>
      </form>

      {validationError && <ErrorState message={validationError} />}
      {loading && <LoadingState message="Correlating events and alerts..." />}
      {error && <ErrorState message={error} />}

      {!loading && hasSearched && entries.length === 0 && (
        <EmptyState
          title="No correlated activity found"
          description="No authentication events or alerts matched the specified username or source IP."
        />
      )}

      {!loading && entries.length > 0 && (
        <ol className="relative space-y-4 border-l border-slate-800 pl-6">
          {entries.map((entry) => (
            <li key={entry.id} className="relative rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <span className="absolute -left-[31px] top-5 h-3 w-3 rounded-full border-2 border-slate-950 bg-sky-400" />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-slate-100">{entry.title}</span>
                  {entry.badge}
                </div>
                <span className="text-xs text-slate-400">{new Date(entry.timestamp).toLocaleString()}</span>
              </div>
              <p className="mt-1 text-xs text-slate-300">{entry.detail}</p>
              {entry.linkTo && (
                <Link to={entry.linkTo} className="mt-2 inline-block text-xs font-medium text-sky-400 hover:underline">
                  Open Alert Details
                </Link>
              )}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function buildTimeline(events: AuthEvent[], alerts: SecurityAlert[]): TimelineEntry[] {
  const items: TimelineEntry[] = [];

  for (const ev of events) {
    items.push({
      id: `ev-${ev.id}`,
      timestamp: ev.eventTimestamp,
      kind: 'EVENT',
      title: `${ev.eventType} (${ev.username})`,
      detail: `Realm: ${ev.realm} · IP: ${ev.ipAddress}${ev.error ? ` · Error: ${ev.error}` : ''}`,
      badge: <StatusBadge status={ev.status} />,
    });
  }

  for (const alert of alerts) {
    items.push({
      id: `al-create-${alert.id}`,
      timestamp: alert.firstSeenAt,
      kind: 'ALERT_CREATED',
      title: `Alert Triggered: ${alert.ruleName}`,
      detail: `${alert.description} (Occurrences: ${alert.occurrenceCount}, Risk: ${alert.riskScore})`,
      badge: <SeverityBadge severity={alert.severity} />,
      linkTo: `/alerts/${alert.id}`,
    });

    if (alert.acknowledgedAt) {
      items.push({
        id: `al-ack-${alert.id}`,
        timestamp: alert.acknowledgedAt,
        kind: 'ALERT_ACKNOWLEDGED',
        title: `Alert Acknowledged (${alert.ruleId})`,
        detail: `Alert ${alert.id.slice(0, 8)} moved to ACKNOWLEDGED`,
        badge: <StatusBadge status="ACKNOWLEDGED" />,
      });
    }

    if (alert.resolvedAt) {
      items.push({
        id: `al-res-${alert.id}`,
        timestamp: alert.resolvedAt,
        kind: 'ALERT_RESOLVED',
        title: `Alert Resolved (${alert.ruleId})`,
        detail: `Alert ${alert.id.slice(0, 8)} moved to RESOLVED`,
        badge: <StatusBadge status="RESOLVED" />,
      });
    }
  }

  return items.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
}
