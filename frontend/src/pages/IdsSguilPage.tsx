import React, { useEffect, useState } from 'react';
import { ShieldAlert, FileSearch, Play, Plus, Lock, CheckSquare, FileDown } from 'lucide-react';
import { apiRequest, downloadWithAuth } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import type { AlertItem, PageId, PcapRecord, UserProfile } from '../types';

export function IdsSguilPage({
  user,
  onNavigate,
  onNotify,
}: {
  user: UserProfile;
  onNavigate: (page: PageId, opts?: { pcapId?: string; packetNos?: number[] }) => void;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [tab, setTab] = useState<'triage' | 'rules'>('triage');
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [pcaps, setPcaps] = useState<PcapRecord[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);
  const [selectedPcapId, setSelectedPcapId] = useState('');
  const [triageNote, setTriageNote] = useState('');
  const [newRule, setNewRule] = useState(
    'alert tcp any any -> any 80 (msg:"CUSTOM Suspicious Admin Probe"; content:"/wp-admin"; classtype:web-application-attack; sid:1000099; rev:1;)'
  );
  const [newEngine, setNewEngine] = useState<'suricata' | 'snort'>('suricata');
  const [newSeverity, setNewSeverity] = useState('HIGH');

  async function loadAll() {
    try {
      const [alRes, rlRes, pcRes] = await Promise.all([
        apiRequest('/api/ids/alerts'),
        apiRequest('/api/ids/rules'),
        apiRequest('/api/pcap'),
      ]);
      setAlerts(alRes.alerts);
      setRules(rlRes.rules);
      setPcaps(pcRes.pcaps);
      if (!selectedPcapId && pcRes.pcaps.length > 0) {
        setSelectedPcapId(pcRes.pcaps[0].pcap_id);
      }
      if (selectedAlert) {
        const refreshed = alRes.alerts.find((x: AlertItem) => x.alert_id === selectedAlert.alert_id);
        setSelectedAlert(refreshed || alRes.alerts[0] || null);
      } else if (alRes.alerts.length > 0) {
        setSelectedAlert(alRes.alerts[0]);
      }
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function evaluatePcap() {
    if (!selectedPcapId) return;
    try {
      const res = await apiRequest(`/api/ids/evaluate/${selectedPcapId}`, { method: 'POST' });
      onNotify(
        `Evaluated ${res.packets_inspected} packets → ${res.alerts_generated} new alert(s), ${res.deduplicated || 0} deduplicated.`,
        'success'
      );
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function triage(status: string) {
    if (!selectedAlert) return;
    try {
      await apiRequest(`/api/ids/alerts/${selectedAlert.alert_id}/triage`, {
        method: 'PATCH',
        body: JSON.stringify({ status, note: triageNote }),
      });
      setTriageNote('');
      onNotify(`Alert ${selectedAlert.alert_id} updated to ${status}.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function containAlertHost() {
    if (!selectedAlert) return;
    try {
      await apiRequest('/api/aws/playbooks/run', {
        method: 'POST',
        body: JSON.stringify({
          playbook: 'contain_compromised_host',
          params: { alert_id: selectedAlert.alert_id, instance_id: selectedAlert.target_instance_id },
        }),
      });
      onNotify(`Containment playbook executed for alert ${selectedAlert.alert_id}.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function addRule(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/ids/rules', {
        method: 'POST',
        body: JSON.stringify({ raw: newRule, engine: newEngine, severity: newSeverity }),
      });
      onNotify(`Added ${newEngine.toUpperCase()} rule successfully.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function toggleRule(ruleId: string, enabled: boolean) {
    try {
      await apiRequest(`/api/ids/rules/${ruleId}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      });
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Suricata, Snort &amp; Sguil Triage</h1>
          <p className="text-xs text-slate-400 mt-1">
            Manage IDS signatures, inspect PCAP captures to emit EVE-JSON alerts, and pivot directly from alerts to packets.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            className="input-field"
            value={selectedPcapId}
            onChange={(e) => setSelectedPcapId(e.target.value)}
          >
            {pcaps.map((p) => (
              <option key={p.pcap_id} value={p.pcap_id}>
                {p.filename} ({p.packet_count} pkts)
              </option>
            ))}
          </select>
          <button
            onClick={evaluatePcap}
            disabled={user.role === 'auditor' || !selectedPcapId}
            className="btn-primary flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> Run IDS on PCAP
          </button>
        </div>
      </div>

      <div className="flex gap-2 border-b border-slate-800 pb-2">
        <button
          onClick={() => setTab('triage')}
          className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
            tab === 'triage' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-4 h-4" /> Sguil Alert Queue ({alerts.length})
        </button>
        <button
          onClick={() => setTab('rules')}
          className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
            tab === 'rules' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <CheckSquare className="w-4 h-4" /> Suricata &amp; Snort Rules ({rules.length})
        </button>
      </div>

      {tab === 'triage' ? (
        <div className="grid lg:grid-cols-3 gap-5">
          <div className="panel p-4 lg:col-span-2 overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left py-2 pr-2">Engine</th>
                  <th className="text-left py-2 pr-2">Severity</th>
                  <th className="text-left py-2 pr-2">SID / Signature</th>
                  <th className="text-left py-2 pr-2">Source → Dest</th>
                  <th className="text-left py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {alerts.map((a) => (
                  <tr
                    key={a.alert_id}
                    onClick={() => setSelectedAlert(a)}
                    className={`cursor-pointer transition ${
                      selectedAlert?.alert_id === a.alert_id ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-2.5 pr-2 font-mono uppercase text-slate-300">{a.engine}</td>
                    <td className="py-2.5 pr-2"><SeverityBadge severity={a.severity} /></td>
                    <td className="py-2.5 pr-2">
                      <div className="text-slate-100 font-medium">{a.signature}</div>
                      <div className="text-[11px] text-slate-500 font-mono">SID {a.sid} · {a.match_count} pkt(s)</div>
                    </td>
                    <td className="py-2.5 pr-2 font-mono text-slate-400">
                      {a.src_ip} → {a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}
                    </td>
                    <td className="py-2.5"><StatusBadge status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="panel p-4 space-y-4">
            {!selectedAlert ? (
              <div className="text-xs text-slate-500">Select an alert from the Sguil queue to inspect and triage.</div>
            ) : (
              <>
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={selectedAlert.severity} />
                    <StatusBadge status={selectedAlert.status} />
                  </div>
                  <h3 className="text-sm font-bold text-white mt-2">{selectedAlert.signature}</h3>
                  <div className="text-[11px] font-mono text-slate-400 mt-1">
                    {selectedAlert.alert_id} · {selectedAlert.engine.toUpperCase()} SID:{selectedAlert.sid}
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() =>
                      onNavigate('pcap', {
                        pcapId: selectedAlert.pcap_id,
                        packetNos: selectedAlert.matched_packet_nos,
                      })
                    }
                    className="btn-secondary flex items-center gap-1.5"
                  >
                    <FileSearch className="w-3.5 h-3.5 text-cyan-400" /> Pivot to PCAP ({selectedAlert.matched_packet_nos.join(',')})
                  </button>
                  <button
                    onClick={() =>
                      downloadWithAuth(
                        `/api/ids/alerts/${selectedAlert.alert_id}/report?format=markdown`,
                        `incident_${selectedAlert.alert_id}.md`
                      )
                    }
                    className="btn-secondary flex items-center gap-1.5"
                  >
                    <FileDown className="w-3.5 h-3.5 text-emerald-400" /> Export Report (.md)
                  </button>
                  <button
                    onClick={containAlertHost}
                    disabled={user.role !== 'admin'}
                    className="btn-danger flex items-center gap-1.5"
                  >
                    <Lock className="w-3.5 h-3.5" /> Contain Host (SOAR)
                  </button>
                </div>

                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <label className="block text-xs text-slate-400 font-medium">Analyst Triage Note</label>
                  <textarea
                    rows={2}
                    className="input-field w-full"
                    placeholder="Document investigation findings..."
                    value={triageNote}
                    onChange={(e) => setTriageNote(e.target.value)}
                  />
                  <div className="grid grid-cols-2 gap-1.5">
                    {['IN_PROGRESS', 'ESCALATED', 'FALSE_POSITIVE', 'RESOLVED'].map((st) => (
                      <button
                        key={st}
                        disabled={user.role === 'auditor'}
                        onClick={() => triage(st)}
                        className="btn-secondary text-[11px]"
                      >
                        Mark {st}
                      </button>
                    ))}
                  </div>
                </div>

                {selectedAlert.notes.length > 0 && (
                  <div className="space-y-1.5 border-t border-slate-800 pt-3">
                    <div className="text-[11px] uppercase text-slate-400 font-semibold">Case History</div>
                    {selectedAlert.notes.map((n, i) => (
                      <div key={i} className="text-xs bg-slate-900/70 border border-slate-800 rounded p-2">
                        <div className="text-slate-200">{n.text}</div>
                        <div className="text-[10px] text-slate-500 mt-0.5">{n.author} · {n.timestamp.slice(0, 19)}</div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="border-t border-slate-800 pt-3">
                  <div className="text-[11px] uppercase text-slate-400 font-semibold mb-1.5">Suricata EVE-JSON</div>
                  <pre className="text-[10px] bg-slate-950 border border-slate-800 rounded p-2.5 overflow-x-auto text-cyan-200 max-h-44">
                    {JSON.stringify(selectedAlert.eve_json, null, 2)}
                  </pre>
                </div>
              </>
            )}
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          <form onSubmit={addRule} className="panel p-4 space-y-3">
            <div className="text-sm font-semibold text-white flex items-center gap-1.5">
              <Plus className="w-4 h-4 text-cyan-400" /> Add Suricata / Snort Signature
            </div>
            <div className="grid md:grid-cols-4 gap-3">
              <select className="input-field" value={newEngine} onChange={(e) => setNewEngine(e.target.value as any)}>
                <option value="suricata">Suricata</option>
                <option value="snort">Snort</option>
              </select>
              <select className="input-field" value={newSeverity} onChange={(e) => setNewSeverity(e.target.value)}>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <div className="md:col-span-2 flex justify-end">
                <button type="submit" disabled={user.role === 'auditor'} className="btn-primary">
                  Validate &amp; Add Rule
                </button>
              </div>
            </div>
            <input
              className="input-field w-full font-mono text-xs"
              value={newRule}
              onChange={(e) => setNewRule(e.target.value)}
            />
          </form>

          <div className="panel p-4 space-y-2.5">
            {rules.map((r) => (
              <div key={r.rule_id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                      {r.engine}
                    </span>
                    <SeverityBadge severity={r.severity} />
                    <span className="text-xs font-semibold text-white">{r.msg}</span>
                  </div>
                  <button
                    disabled={user.role === 'auditor'}
                    onClick={() => toggleRule(r.rule_id, !r.enabled)}
                    className={`px-2.5 py-1 rounded text-[11px] font-semibold border cursor-pointer ${
                      r.enabled
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        : 'bg-slate-800 text-slate-400 border-slate-700'
                    }`}
                  >
                    {r.enabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                </div>
                <pre className="text-[11px] font-mono text-slate-400 overflow-x-auto">{r.raw}</pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
