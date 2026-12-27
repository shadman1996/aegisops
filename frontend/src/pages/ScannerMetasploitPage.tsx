import React, { useEffect, useState } from 'react';
import { Radar, Crosshair, Play, ShieldCheck, AlertTriangle } from 'lucide-react';
import { apiRequest } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import type { UserProfile } from '../types';

export function ScannerMetasploitPage({
  user,
  onNotify,
}: {
  user: UserProfile;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [target, setTarget] = useState('');
  const [profile, setProfile] = useState('vuln_scripts');
  const [scans, setScans] = useState<any[]>([]);
  const [topology, setTopology] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [modules, setModules] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [msfModule, setMsfModule] = useState('');
  const [msfTarget, setMsfTarget] = useState('');
  const [justification, setJustification] = useState('Authorized security verification');

  async function loadAll() {
    try {
      const [scRes, topRes, modRes, jobRes, allowRes, ec2Res] = await Promise.all([
        apiRequest('/api/scanner/nmap'),
        apiRequest('/api/scanner/topology'),
        apiRequest('/api/scanner/metasploit/modules'),
        apiRequest('/api/scanner/metasploit/jobs'),
        apiRequest('/api/auth/allowlist'),
        apiRequest('/api/aws/ec2'),
      ]);
      setScans(scRes.scans);
      setTopology(topRes);
      setModules(modRes.modules);
      setJobs(jobRes.jobs);
      if (!msfModule && modRes.modules?.length > 0) {
        setMsfModule(modRes.modules[0].module);
      }
      if (!target) {
        const cidr = (allowRes.entries || []).find((e: string) => e.includes('/24')) || allowRes.entries?.[0] || '127.0.0.1/32';
        setTarget(cidr);
      }
      if (!msfTarget) {
        setMsfTarget(ec2Res.instances?.[0]?.private_ip || '127.0.0.1');
      }
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function runScan(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/scanner/nmap', {
        method: 'POST',
        body: JSON.stringify({ target, profile }),
      });
      onNotify(`Nmap scan completed: ${res.scan.host_count} host(s), ${res.scan.total_open_ports} open port(s).`, 'success');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function submitMsf(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/scanner/metasploit/jobs', {
        method: 'POST',
        body: JSON.stringify({ module: msfModule, target: msfTarget, justification }),
      });
      const st = res.job.status;
      onNotify(
        st === 'PENDING_APPROVAL'
          ? 'High-risk check submitted to Admin Approval Queue (Separation of Duties).'
          : `Metasploit validation completed: ${res.job.result?.verdict}`,
        st === 'PENDING_APPROVAL' ? 'info' : 'success'
      );
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  const latestScan = scans[0];
  const nodeMap = new Map(topology.nodes.map((n) => [n.id, n]));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Nmap Discovery &amp; Metasploit BAS Console</h1>
        <p className="text-xs text-slate-400 mt-1">
          Allowlist-protected attack surface scanning, live VPC topology mapping, and approval-gated safe exploit verification.
        </p>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        <div className="panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Radar className="w-4 h-4 text-cyan-400" /> Nmap Scanner (Allowlist Enforced)
          </h2>
          <form onSubmit={runScan} className="grid sm:grid-cols-3 gap-2.5">
            <input
              className="input-field font-mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="10.10.0.0/24 or 127.0.0.1"
            />
            <select className="input-field" value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="quick">Quick Discovery</option>
              <option value="service_version">Service Version (-sV)</option>
              <option value="vuln_scripts">Vuln Audit (NSE)</option>
              <option value="full_lab">Full VPC Lab Audit</option>
            </select>
            <button type="submit" disabled={user.role === 'auditor'} className="btn-primary flex items-center justify-center gap-1.5">
              <Play className="w-3.5 h-3.5" /> Launch Scan
            </button>
          </form>
          <div className="text-[11px] text-slate-400">
            Try scanning <code className="text-cyan-300">8.8.8.8/32</code> to verify the zero-trust scope guardrail blocks out-of-scope targets.
          </div>

          {latestScan && (
            <div className="space-y-3 border-t border-slate-800 pt-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">
                  Latest: <code className="text-cyan-300">{latestScan.target}</code> ({latestScan.profile})
                </span>
                <span className="text-slate-400 font-mono">{latestScan.engine}</span>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded p-2.5 text-[11px] font-mono text-emerald-300">
                {latestScan.diff.map((d: string, i: number) => (
                  <div key={i}>{d}</div>
                ))}
              </div>
              <div className="space-y-2 max-h-56 overflow-y-auto">
                {latestScan.hosts.map((h: any) => (
                  <div key={h.ip} className="p-2.5 rounded bg-slate-900/70 border border-slate-800 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">
                        {h.hostname} <span className="font-mono text-slate-400 font-normal">({h.ip})</span>
                      </span>
                      <StatusBadge status={h.state} />
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {h.open_ports.length === 0 ? (
                        <span className="text-[11px] text-slate-500">0 open ports (isolated or filtered)</span>
                      ) : (
                        h.open_ports.map((p: any) => (
                          <span key={p.port} className="px-2 py-0.5 rounded bg-slate-800 text-cyan-200 font-mono text-[10px]">
                            {p.port}/{p.proto} {p.service}
                          </span>
                        ))
                      )}
                    </div>
                    {h.cves?.length > 0 && (
                      <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-rose-300">
                        <AlertTriangle className="w-3.5 h-3.5" /> CVEs: {h.cves.join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> Live VPC Network Topology
          </h2>
          <svg viewBox="0 0 800 260" className="w-full h-64 bg-slate-950/90 border border-slate-800 rounded-lg">
            {topology.edges.map((e, idx) => {
              const s = nodeMap.get(e.source);
              const t = nodeMap.get(e.target);
              if (!s || !t) return null;
              return (
                <g key={idx}>
                  <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="#334155" strokeWidth="2" strokeDasharray={e.label === 'SPAN Mirror' ? '4 4' : undefined} />
                  <text x={(s.x + t.x) / 2} y={(s.y + t.y) / 2 - 6} fill="#64748b" fontSize="10" textAnchor="middle">
                    {e.label}
                  </text>
                </g>
              );
            })}
            {topology.nodes.map((n) => {
              const isolated = n.state === 'quarantined';
              const stroke = isolated ? '#f43f5e' : n.type === 'gateway' ? '#22d3ee' : '#10b981';
              return (
                <g key={n.id}>
                  <rect x={n.x - 66} y={n.y - 26} width="132" height="52" rx="10" fill="#0f172a" stroke={stroke} strokeWidth="2" />
                  <text x={n.x} y={n.y - 5} fill="#f1f5f9" fontSize="12" fontWeight="600" textAnchor="middle">
                    {n.label}
                  </text>
                  <text x={n.x} y={n.y + 13} fill="#94a3b8" fontSize="10" fontFamily="monospace" textAnchor="middle">
                    {n.ip} {isolated ? '[ISO]' : ''}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      <div className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Crosshair className="w-4 h-4 text-rose-400" /> Metasploit Safe Validation (Approval-Gated)
          </h2>
          <span className="text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">
            High-risk exploit checks require Admin approval for Analysts
          </span>
        </div>

        <form onSubmit={submitMsf} className="grid md:grid-cols-4 gap-2.5">
          <select className="input-field md:col-span-2 font-mono text-xs" value={msfModule} onChange={(e) => setMsfModule(e.target.value)}>
            {modules.map((m) => (
              <option key={m.module} value={m.module}>
                [{m.risk}] {m.title} ({m.module})
              </option>
            ))}
          </select>
          <input className="input-field font-mono" value={msfTarget} onChange={(e) => setMsfTarget(e.target.value)} placeholder="10.10.0.10" />
          <button type="submit" disabled={user.role === 'auditor'} className="btn-danger">
            Submit Validation
          </button>
          <input
            className="input-field md:col-span-4 text-xs"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Audit justification..."
          />
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left py-2 pr-3">Module</th>
                <th className="text-left py-2 pr-3">Target</th>
                <th className="text-left py-2 pr-3">Risk</th>
                <th className="text-left py-2 pr-3">Status</th>
                <th className="text-left py-2">Verdict / Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {jobs.map((j) => (
                <tr key={j.job_id}>
                  <td className="py-2.5 pr-3">
                    <div className="text-slate-100 font-medium">{j.title}</div>
                    <div className="text-[11px] font-mono text-slate-500">{j.module}</div>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{j.target}</td>
                  <td className="py-2.5 pr-3"><SeverityBadge severity={j.risk} /></td>
                  <td className="py-2.5 pr-3"><StatusBadge status={j.status} /></td>
                  <td className="py-2.5 text-slate-300">
                    {j.result ? (
                      <>
                        <span className="font-mono text-cyan-300 font-semibold">{j.result.verdict}: </span>
                        {j.result.detail}
                      </>
                    ) : (
                      <span className="text-amber-300">Awaiting admin approval in Access &amp; Audit tab</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
