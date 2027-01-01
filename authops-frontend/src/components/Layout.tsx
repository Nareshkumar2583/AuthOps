import { useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import {
  Activity,
  BarChart3,
  Bell,
  Clock,
  LayoutDashboard,
  Menu,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';

const navItems = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/events', label: 'Authentication Events', icon: Activity },
  { to: '/alerts', label: 'Security Alerts', icon: Bell },
  { to: '/detection', label: 'Threat Detection', icon: ShieldAlert },
  { to: '/investigation', label: 'Investigation', icon: Clock },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 lg:flex">
      {/* Mobile top bar */}
      <header className="flex items-center justify-between border-b border-slate-800 bg-slate-900/90 px-4 py-3 lg:hidden">
        <div className="flex items-center gap-2.5">
          <Shield className="h-6 w-6 text-sky-400" />
          <span className="text-base font-bold tracking-tight">AuthOps SOC</span>
        </div>
        <button
          type="button"
          aria-label="Toggle navigation"
          onClick={() => setMobileOpen((prev) => !prev)}
          className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800"
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </header>

      {/* Sidebar */}
      <aside
        className={`${
          mobileOpen ? 'block' : 'hidden'
        } w-full shrink-0 border-b border-slate-800 bg-slate-900/80 lg:block lg:w-64 lg:border-b-0 lg:border-r`}
      >
        <div className="hidden items-center gap-3 border-b border-slate-800 px-5 py-5 lg:flex">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 ring-1 ring-sky-500/30">
            <Shield className="h-5 w-5 text-sky-400" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-slate-100">AuthOps</div>
            <div className="text-xs text-slate-400">Identity Security SOC</div>
          </div>
        </div>

        <nav aria-label="Main navigation" className="space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30'
                      : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </aside>

      {/* Main content */}
      <main className="min-w-0 flex-1 p-4 sm:p-6 lg:p-8">
        <Outlet />
      </main>
    </div>
  );
}
