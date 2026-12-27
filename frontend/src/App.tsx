import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  LayoutDashboard,
  ShieldAlert,
  Network,
  Search,
  Radar,
  KeyRound,
  Cloud,
  Lock,
  LogOut,
  Radio,
} from 'lucide-react';
import { apiRequest, getStoredToken, setStoredToken } from './api/client';
import { Toast } from './components/Badges';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { IdsSguilPage } from './pages/IdsSguilPage';
import { PcapWiresharkPage } from './pages/PcapWiresharkPage';
import { SiemKibanaPage } from './pages/SiemKibanaPage';
import { ScannerMetasploitPage } from './pages/ScannerMetasploitPage';
import { CryptoIpsecPage } from './pages/CryptoIpsecPage';
import { AwsSoarPage } from './pages/AwsSoarPage';
import { AccessAuditPage } from './pages/AccessAuditPage';
import type { PageId, UserProfile } from './types';

const NAV_ITEMS: { id: PageId; label: string; icon: React.ReactNode }[] = [
  { id: 'overview', label: 'Command Center', icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: 'ids', label: 'IDS & Sguil Triage', icon: <ShieldAlert className="w-4 h-4" /> },
  { id: 'pcap', label: 'Wireshark / PCAP', icon: <Network className="w-4 h-4" /> },
  { id: 'siem', label: 'Kibana SIEM', icon: <Search className="w-4 h-4" /> },
  { id: 'scanner', label: 'Nmap & Metasploit', icon: <Radar className="w-4 h-4" /> },
  { id: 'crypto', label: 'OpenSSL & IPsec', icon: <KeyRound className="w-4 h-4" /> },
  { id: 'aws', label: 'AWS SOAR', icon: <Cloud className="w-4 h-4" /> },
  { id: 'access', label: 'Access & Audit', icon: <Lock className="w-4 h-4" /> },
];

export default function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [page, setPage] = useState<PageId>('overview');
  const [pivotPcapId, setPivotPcapId] = useState<string | undefined>(undefined);
  const [pivotPacketNos, setPivotPacketNos] = useState<number[] | undefined>(undefined);
  const [wsStatus, setWsStatus] = useState<'connected' | 'reconnecting'>('reconnecting');
  const [liveEvents, setLiveEvents] = useState<{ channel: string; summary: string; time: string }[]>([]);
  const [toast, setToast] = useState<{ message: string; type: 'success' | 'error' | 'info' } | null>(null);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setCheckingAuth(false);
      return;
    }
    apiRequest<UserProfile>('/api/auth/me')
      .then((u) => setUser(u))
      .catch(() => setStoredToken(null))
      .finally(() => setCheckingAuth(false));
  }, []);

  useEffect(() => {
    if (!user) return;
    const token = getStoredToken();
    if (!token) return;

    let ws: WebSocket | null = null;
    let cancelled = false;
    let retryTimer: number | null = null;
    let attempt = 0;

    function connect() {
      if (cancelled) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/api/ws/events?token=${encodeURIComponent(token || '')}`;
      ws = new WebSocket(url);

      ws.onopen = () => {
        attempt = 0;
        setWsStatus('connected');
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'event') {
            const d = msg.data || {};
            const summary =
              d.message ||
              (d.signature ? `[${d.severity}] ${d.signature}` : '') ||
              (d.playbook ? `Playbook ${d.playbook} (${d.status})` : msg.channel);
            const time = (msg.timestamp || new Date().toISOString()).slice(11, 19);
            setLiveEvents((prev) => [{ channel: msg.channel, summary, time }, ...prev].slice(0, 6));
          }
        } catch {
          // ignore malformed frame
        }
      };

      ws.onclose = () => {
        setWsStatus('reconnecting');
        if (!cancelled) {
          attempt += 1;
          const delay = Math.min(10000, 1000 * attempt);
          retryTimer = window.setTimeout(connect, delay);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    }

    connect();
    return () => {
      cancelled = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [user]);

  function notify(message: string, type: 'success' | 'error' | 'info' = 'info') {
    setToast({ message, type });
    window.setTimeout(() => {
      setToast((curr) => (curr?.message === message ? null : curr));
    }, 5000);
  }

  function navigate(target: PageId, opts?: { pcapId?: string; packetNos?: number[] }) {
    if (opts?.pcapId) setPivotPcapId(opts.pcapId);
    setPivotPacketNos(opts?.packetNos);
    setPage(target);
  }

  async function logout() {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore if token already expired
    }
    setStoredToken(null);
    setLiveEvents([]);
    setWsStatus('reconnecting');
    setUser(null);
    setPage('overview');
  }

  if (checkingAuth) {
    return (
      <div className="min-h-screen bg-[#0a0f1c] flex items-center justify-center text-slate-400 text-sm">
        Initializing AegisOps Control Plane...
      </div>
    );
  }

  if (!user) {
    return <LoginPage onLogin={(u) => { setUser(u); notify(`Signed in as ${u.full_name}`, 'success'); }} />;
  }

  return (
    <div className="min-h-screen bg-[#0a0f1c] flex">
      <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#070b15] flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5 text-cyan-400 font-bold tracking-wide text-sm">
            <ShieldCheck className="w-6 h-6" />
            <span>AEGISOPS</span>
          </div>
          <div className="text-[11px] text-slate-500 mt-1">Unified SecOps &amp; AWS SOAR</div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const active = page === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-3">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-2.5 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-slate-300">
                <Radio className={`w-3.5 h-3.5 ${wsStatus === 'connected' ? 'text-emerald-400 animate-pulse' : 'text-amber-400'}`} />
                {wsStatus === 'connected' ? 'LIVE STREAM' : 'RECONNECTING'}
              </span>
              <span className="text-[10px] font-mono text-slate-500">{liveEvents.length}</span>
            </div>
            {liveEvents.length > 0 && (
              <div className="mt-1.5 space-y-1 max-h-20 overflow-y-auto">
                {liveEvents.slice(0, 3).map((e, idx) => (
                  <div key={idx} className="text-[10px] text-slate-400 truncate" title={e.summary}>
                    <span className="text-cyan-400 font-mono">[{e.channel}]</span> {e.summary}
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div className="text-xs font-semibold text-white truncate">{user.full_name}</div>
            <div className="mt-1 inline-flex items-center px-2 py-0.5 rounded uppercase font-mono text-[10px] bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              {user.role}
            </div>
          </div>
          <button onClick={logout} className="btn-secondary w-full flex items-center justify-center gap-1.5 text-xs">
            <LogOut className="w-3.5 h-3.5" /> Sign Out / Switch Role
          </button>
        </div>
      </aside>

      <main className="flex-1 p-6 lg:p-8 overflow-y-auto max-h-screen">
        {page === 'overview' && <OverviewPage user={user} onNavigate={navigate} onNotify={notify} />}
        {page === 'ids' && <IdsSguilPage user={user} onNavigate={navigate} onNotify={notify} />}
        {page === 'pcap' && (
          <PcapWiresharkPage
            user={user}
            initialPcapId={pivotPcapId}
            highlightPacketNos={pivotPacketNos}
            onNotify={notify}
          />
        )}
        {page === 'siem' && <SiemKibanaPage onNotify={notify} />}
        {page === 'scanner' && <ScannerMetasploitPage user={user} onNotify={notify} />}
        {page === 'crypto' && <CryptoIpsecPage user={user} onNotify={notify} />}
        {page === 'aws' && <AwsSoarPage user={user} onNotify={notify} />}
        {page === 'access' && <AccessAuditPage user={user} onNotify={notify} />}
      </main>

      {toast && <Toast message={toast.message} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  );
}
