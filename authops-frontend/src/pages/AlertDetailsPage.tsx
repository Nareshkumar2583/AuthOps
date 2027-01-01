import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { authOpsApi } from '../services/api';
import type { AlertStatus, AuthEvent, SecurityAlert } from '../types/authops';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SeverityBadge,
  StatusBadge,
} from '../components/StateViews';

export function AlertDetailsPage() {
  const { id } = useParams<{ id: string }>();
  const [alert, setAlert] = useState<SecurityAlert | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<AuthEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);

  const loadDetails = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const alertData = await authOpsApi.getAlertById(id);
      setAlert(alertData);

      const eventsPage = await authOpsApi.getEvents({
        realm: alertData.realm,
        username: alertData.username ?? undefined,
        ipAddress: alertData.sourceIp ?? undefined,
        size: 15,
        sort: 'eventTimestamp,desc',
      });
      setRelatedEvents(eventsPage.content);
    } catch {
      setError('Failed to load alert details.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  const transition = async (nextStatus: AlertStatus) => {
    if (!alert) return;
    setUpdating(true);
    setError(null);
    try {
      const updated = await authOpsApi.updateAlertStatus(alert.id, nextStatus);
      setAlert(updated);
    } catch {
      setError('Unable to update alert status.');
    } finally {
      setUpdating(false);
    }
  };

  if (loading) return <LoadingState />;
  if (error && !alert) return <ErrorState message={error} onRetry={() => void loadDetails()} />;
  if (!alert) return <EmptyState title="Alert not found" description="No alert exists with this ID." />;

  return (
    <div className="space-y-6">
      <Link to="/alerts" className="inline-flex items-center gap-2 text-xs font-medium text-sky-400 hover:underline">
        <ArrowLeft className="h-3.5 w-3.5" />
        Back to Security Alerts
      </Link>

      {error && <ErrorState message={error} />}

      <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-6 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
              {alert.ruleId}
            </span>
          </div>
          <h1 className="text-xl font-bold text-slate-100">{alert.title}</h1>
          <p className="text-sm text-slate-300">{alert.description}</p>
        </div>

        <div className="flex shrink-0 gap-2">
          {alert.status === 'OPEN' && (
            <button
              type="button"
              disabled={updating}
              onClick={() => void transition('ACKNOWLEDGED')}
              className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
            >
              Acknowledge
            </button>
          )}
          {alert.status !== 'RESOLVED' && (
            <button
              type="button"
              disabled={updating}
              onClick={() => void transition('RESOLVED')}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
            >
              Resolve
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="mb-3 text-base font-semibold">Alert Metadata & Status History</h2>
          <dl className="grid grid-cols-2 gap-3 text-xs">
            <DetailItem label="Alert ID" value={alert.id} mono />
            <DetailItem label="Risk Score" value={`${alert.riskScore} / 100`} />
            <DetailItem label="Realm" value={alert.realm} />
            <DetailItem label="Username" value={alert.username ?? '-'} />
            <DetailItem label="Source IP" value={alert.sourceIp ?? '-'} mono />
            <DetailItem label="Occurrences" value={String(alert.occurrenceCount)} />
            <DetailItem label="First Seen" value={new Date(alert.firstSeenAt).toLocaleString()} />
            <DetailItem label="Last Seen" value={new Date(alert.lastSeenAt).toLocaleString()} />
            <DetailItem
              label="Acknowledged At"
              value={alert.acknowledgedAt ? new Date(alert.acknowledgedAt).toLocaleString() : 'Not yet'}
            />
            <DetailItem
              label="Resolved At"
              value={alert.resolvedAt ? new Date(alert.resolvedAt).toLocaleString() : 'Not yet'}
            />
          </dl>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="mb-3 text-base font-semibold">Supporting Evidence</h2>
          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs text-sky-300">
            {JSON.stringify(alert.evidence, null, 2)}
          </pre>
        </section>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="mb-3 text-base font-semibold">Related Authentication Events</h2>
        {relatedEvents.length === 0 ? (
          <EmptyState title="No related events found" description="No matching events were returned by the backend." />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
              <thead className="text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Username</th>
                  <th className="py-2 pr-4">Source IP</th>
                  <th className="py-2">Error</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {relatedEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-4 text-slate-400">{new Date(ev.eventTimestamp).toLocaleString()}</td>
                    <td className="py-2 pr-4 font-mono">{ev.eventType}</td>
                    <td className="py-2 pr-4">
                      <StatusBadge status={ev.status} />
                    </td>
                    <td className="py-2 pr-4">{ev.username}</td>
                    <td className="py-2 pr-4 font-mono">{ev.ipAddress}</td>
                    <td className="py-2 text-rose-300">{ev.error ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function DetailItem({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-slate-400">{label}</dt>
      <dd className={`mt-0.5 truncate text-slate-100 ${mono ? 'font-mono' : ''}`}>{value}</dd>
    </div>
  );
}
