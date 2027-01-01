import { AlertTriangle, Inbox, Loader2 } from 'lucide-react';
import type { AlertStatus, Severity } from '../types/authops';

export function LoadingState({ message = 'Loading security telemetry...' }: { message?: string }) {
  return (
    <div className="flex items-center justify-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-slate-300">
      <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
      <span className="text-sm">{message}</span>
    </div>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center">
      <Inbox className="h-8 w-8 text-slate-500" />
      <h3 className="mt-3 text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-5 text-rose-200 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-center gap-3">
        <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
        <span className="text-sm">{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-rose-400/40 bg-rose-900/40 px-3 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-900/70"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, string> = {
    LOW: 'bg-slate-800 text-slate-300 border-slate-700',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  };
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${styles[severity]}`}>
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: AlertStatus | 'SUCCESS' | 'FAILURE' }) {
  const styles: Record<string, string> = {
    OPEN: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    ACKNOWLEDGED: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    RESOLVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    SUCCESS: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    FAILURE: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${styles[status] ?? 'bg-slate-800 text-slate-300 border-slate-700'}`}>
      {status}
    </span>
  );
}
