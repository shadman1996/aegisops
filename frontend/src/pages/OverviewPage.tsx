import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Shield,
  Server,
  Database,
  Play,
  RefreshCw,
  CheckCircle2,
  Cpu,
  FileArchive,
  Lock,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { MetricCard, SeverityBadge, StatusBadge } from '../components/Badges';
import type { PageId, UserProfile } from '../types';

export function OverviewPage({
  user,
  onNavigate,
  onNotify,
}: {
  user: UserProfile;
  onNavigate: (page: PageId, opts?: { pcapId?: string; packetNos?: number[] }) => void;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [runningPb, setRunningPb] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    try {
      const res = await apiRequest('/api/overview');
      setData(res);
    } catch (e: any) {
      onNotify(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function quickPlaybook(playbook: string) {
    setRunningPb(playbook);
    try {
      const res = await apiRequest('/api/aws/playbooks/run', {
        method: 'POST',
        body: JSON.stringify({ playbook, params: {} }),
      });
      onNotify(`Playbook '${playbook}' completed (${res.job.steps.length} steps).`, 'success');
      load();
    } catch (e: any) {
      onNotify(e.message, 'error');
    } finally {
      setRunningPb(null);
    }
  }

  if (loading && !data) {
    return <div className="text-sm text-slate-400 p-8">Loading Command Center telemetry...</div>;
  }
  if (!data) return null;

  const m = data.metrics;
  const tools = data.capabilities?.tools || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Command Center</h1>
          <p className="text-xs text-slate-400 mt-1">
            Unified NSM, Cryptography, Scanning &amp; AWS Event-Driven SOAR Telemetry ({data.capabilities.aws_mode.toUpperCase()} mode)
          </p>
        </div>
        <button onClick={load} className="btn-secondary flex items-center gap-1.5">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Open Sguil Alerts"
          value={m.open_alerts}
          sub={`${m.critical_alerts} critical uncontained`}
          icon={<AlertTriangle className="w-5 h-5" />}
          accent={m.critical_alerts > 0 ? 'rose' : 'cyan'}
        />
        <MetricCard
          label="Active IDS Rules"
          value={`${m.active_rules} / ${m.total_rules}`}
          sub="Suricata & Snort engines"
          icon={<Shield className="w-5 h-5" />}
          accent="cyan"
        />
        <MetricCard
          label="EC2 Lab Fleet"
          value={`${m.ec2_running} Up / ${m.ec2_quarantined} Iso`}
          sub={`${m.s3_evidence_objects} S3 WORM artifacts`}
          icon={<Server className="w-5 h-5" />}
          accent={m.ec2_quarantined > 0 ? 'amber' : 'emerald'}
        />
        <MetricCard
          label="SIEM & Audit"
          value={m.siem_events_indexed}
          sub={data.audit_integrity?.valid ? `Audit chain verified (${data.audit_integrity.checked_entries})` : 'Chain mismatch!'}
          icon={<Database className="w-5 h-5" />}
          accent={data.audit_integrity?.valid ? 'emerald' : 'rose'}
        />
      </div>

      <div className="grid lg:grid-cols-3 gap-6">
        <div className="panel p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Sguil / IDS Alerts</h2>
            <button onClick={() => onNavigate('ids')} className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer">
              Open Triage Queue →
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left py-2 pr-3">Engine</th>
                  <th className="text-left py-2 pr-3">Severity</th>
                  <th className="text-left py-2 pr-3">Signature</th>
                  <th className="text-left py-2 pr-3">Flow</th>
                  <th className="text-left py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.recent_alerts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">
                      No alerts yet. Evaluate a PCAP in IDS &amp; Sguil Triage.
                    </td>
                  </tr>
                ) : (
                  data.recent_alerts.map((a: any) => (
                    <tr key={a.alert_id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-3 uppercase font-mono text-slate-300">{a.engine}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={a.severity} /></td>
                      <td className="py-2.5 pr-3 text-slate-200 max-w-xs truncate">{a.signature}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">
                        {a.src_ip} → {a.dst_ip}
                      </td>
                      <td className="py-2.5"><StatusBadge status={a.status} /></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel p-5 flex flex-col gap-3">
          <h2 className="text-sm font-semibold text-white">One-Click SOAR Playbooks</h2>
          <p className="text-xs text-slate-400">
            Executes end-to-end across SQS → Lambda → DynamoDB → EC2 → S3 (Admin role required).
          </p>
          {[
            { id: 'contain_compromised_host', label: 'Contain Compromised EC2', desc: 'Nmap + S3 Archive + SG Quarantine', icon: <Lock className="w-4 h-4 text-rose-400" /> },
            { id: 'tls_crypto_audit', label: 'Fleet OpenSSL TLS Audit', desc: 'Check ciphers & cert expiry', icon: <Shield className="w-4 h-4 text-cyan-400" /> },
            { id: 'ids_pcap_hunt', label: 'IDS PCAP Hunt & Seal', desc: 'Suricata/Snort scan + S3 WORM', icon: <FileArchive className="w-4 h-4 text-emerald-400" /> },
          ].map((pb) => (
            <button
              key={pb.id}
              disabled={runningPb !== null || user.role !== 'admin'}
              onClick={() => quickPlaybook(pb.id)}
              className="text-left p-3 rounded-lg bg-slate-900/70 border border-slate-800 hover:border-cyan-500/50 transition flex items-center justify-between gap-2 disabled:opacity-50 cursor-pointer"
            >
              <div className="flex items-center gap-2.5">
                {pb.icon}
                <div>
                  <div className="text-xs font-semibold text-slate-100">{pb.label}</div>
                  <div className="text-[11px] text-slate-400">{pb.desc}</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            </button>
          ))}
          {user.role !== 'admin' && (
            <div className="text-[11px] text-amber-300/90 bg-amber-500/10 border border-amber-500/30 rounded p-2">
              Signed in as <b>{user.role}</b>. Switch to <b>admin</b> to execute automated containment playbooks.
            </div>
          )}
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        <div className="panel p-5">
          <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" /> Integrated Tool Engine Capabilities
          </h2>
          <div className="grid sm:grid-cols-2 gap-2.5 text-xs">
            {Object.entries(tools).map(([name, info]: [string, any]) => (
              <div key={name} className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800/80 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-200 uppercase">{name}</div>
                  <div className="text-[11px] text-slate-400 truncate">{info.version}</div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-semibold shrink-0 border ${
                    info.available
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                      : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
                  }`}
                >
                  {info.mode}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="panel p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" /> EC2 Lab Fleet Posture
            </h2>
            <button onClick={() => onNavigate('aws')} className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer">
              Manage AWS →
            </button>
          </div>
          <div className="space-y-2.5">
            {data.ec2_fleet.map((inst: any) => (
              <div key={inst.instance_id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-semibold text-slate-100">
                    {inst.name} <span className="font-mono text-slate-400 font-normal">({inst.private_ip})</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5 font-mono">
                    {inst.instance_id} · SG: {inst.security_groups.join(', ')}
                  </div>
                </div>
                <StatusBadge status={inst.state} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
