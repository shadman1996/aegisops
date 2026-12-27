import React from 'react';

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'INFO').toUpperCase();
  const map: Record<string, string> = {
    CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    HIGH: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    MEDIUM: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
    LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    INFO: 'bg-slate-500/20 text-slate-300 border-slate-500/35',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border ${map[s] || map.INFO}`}>
      {s}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const s = (status || '').toUpperCase();
  const map: Record<string, string> = {
    NEW: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
    IN_PROGRESS: 'bg-blue-500/20 text-blue-300 border-blue-500/40',
    ESCALATED: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    RESOLVED: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    COMPLETED: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    APPROVED: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    RUNNING: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    QUARANTINED: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    PENDING: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    PENDING_APPROVAL: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    FALSE_POSITIVE: 'bg-slate-500/20 text-slate-300 border-slate-500/35',
    REJECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    DENIED: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    SUCCESS: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    OK: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${map[s] || 'bg-slate-700/40 text-slate-300 border-slate-600/50'}`}>
      {s}
    </span>
  );
}

export function MetricCard({
  label,
  value,
  sub,
  icon,
  accent = 'cyan',
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ReactNode;
  accent?: 'cyan' | 'emerald' | 'amber' | 'rose' | 'indigo';
}) {
  const accents: Record<string, string> = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/25',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/25',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/25',
    indigo: 'text-indigo-400 bg-indigo-500/10 border-indigo-500/25',
  };
  return (
    <div className="panel p-4 flex items-start justify-between gap-3">
      <div>
        <div className="text-xs uppercase tracking-wider text-slate-400 font-medium">{label}</div>
        <div className="text-2xl font-bold text-slate-100 mt-1">{value}</div>
        {sub && <div className="text-xs text-slate-400 mt-1">{sub}</div>}
      </div>
      <div className={`p-2.5 rounded-lg border ${accents[accent]}`}>{icon}</div>
    </div>
  );
}

export function Toast({ message, type, onClose }: { message: string; type: 'success' | 'error' | 'info'; onClose: () => void }) {
  const cls =
    type === 'error'
      ? 'bg-rose-950/95 border-rose-500/50 text-rose-200'
      : type === 'success'
      ? 'bg-emerald-950/95 border-emerald-500/50 text-emerald-200'
      : 'bg-slate-900/95 border-cyan-500/50 text-cyan-100';
  return (
    <div className={`fixed bottom-5 right-5 z-50 max-w-md border rounded-lg px-4 py-3 shadow-2xl flex items-center gap-3 text-sm ${cls}`}>
      <span className="flex-1">{message}</span>
      <button onClick={onClose} className="text-xs opacity-75 hover:opacity-100 cursor-pointer">
        Dismiss
      </button>
    </div>
  );
}
