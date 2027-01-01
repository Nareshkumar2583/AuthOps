import { useEffect, useState } from 'react';
import { authOpsApi } from '../services/api';
import { ErrorState, LoadingState } from '../components/StateViews';

export function SettingsPage() {
  const [health, setHealth] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const checkHealth = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authOpsApi.getHealth();
      setHealth(res.status);
    } catch {
      setError('Unable to reach AuthOps backend /actuator/health.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void checkHealth();
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Platform Settings & Status</h1>
        <p className="text-sm text-slate-400">
          Backend connectivity, security posture, and integration configuration.
        </p>
      </div>

      {loading && <LoadingState message="Checking backend health..." />}
      {error && <ErrorState message={error} onRetry={() => void checkHealth()} />}

      {!loading && health && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-base font-semibold">Backend Health</h2>
            <p className="mt-2 text-sm text-slate-300">
              Spring Boot Actuator status:{' '}
              <span className="rounded bg-emerald-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                {health}
              </span>
            </p>
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-base font-semibold">Security & Token Handling</h2>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              AuthOps never stores passwords or sensitive credentials in browser storage. Role-based access control
              (Keycloak OIDC + Spring Security) is scheduled in Day 8.
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
