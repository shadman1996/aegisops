import React, { useEffect, useState } from 'react';
import { Server, Play, Download, RefreshCw, Database, Layers, HardDrive, Zap, Plus, Trash2 } from 'lucide-react';
import { apiRequest, downloadWithAuth } from '../api/client';
import { StatusBadge } from '../components/Badges';
import type { Ec2Instance, UserProfile } from '../types';

export function AwsSoarPage({
  user,
  onNotify,
}: {
  user: UserProfile;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [tab, setTab] = useState<'ec2' | 'playbooks' | 'sqs' | 's3' | 'ddb'>('ec2');
  const [ec2, setEc2] = useState<Ec2Instance[]>([]);
  const [playbooks, setPlaybooks] = useState<any>({ available: [], history: [] });
  const [sqs, setSqs] = useState<any>({ queues: {}, recent_messages: [] });
  const [s3Objects, setS3Objects] = useState<any[]>([]);
  const [ddbTables, setDdbTables] = useState<any[]>([]);
  const [selectedTable, setSelectedTable] = useState('aegis_alerts');
  const [ddbItems, setDdbItems] = useState<any[]>([]);
  const [lambdas, setLambdas] = useState<any>({ functions: [], invocations: [] });
  const [targetEc2Id, setTargetEc2Id] = useState('');

  // Dynamic EC2 Registration form
  const [newHostName, setNewHostName] = useState('');
  const [newHostIp, setNewHostIp] = useState('');
  const [newHostOs, setNewHostOs] = useState('Ubuntu 24.04 LTS');
  const [newHostPorts, setNewHostPorts] = useState('22,80,443');

  // Custom Playbook Builder form
  const [pbName, setPbName] = useState('');
  const [pbDesc, setPbDesc] = useState('');
  const [pbSteps, setPbSteps] = useState<string[]>(['sqs_enqueue', 'nmap_scan', 'archive_report_s3']);

  async function loadAll() {
    try {
      const [eRes, pRes, qRes, sRes, dRes, lRes] = await Promise.all([
        apiRequest('/api/aws/ec2'),
        apiRequest('/api/aws/playbooks'),
        apiRequest('/api/aws/sqs'),
        apiRequest('/api/aws/s3'),
        apiRequest('/api/aws/dynamodb'),
        apiRequest('/api/aws/lambda'),
      ]);
      setEc2(eRes.instances);
      if (!targetEc2Id && eRes.instances.length > 0) {
        setTargetEc2Id(eRes.instances[0].instance_id);
      }
      setPlaybooks(pRes);
      setSqs(qRes);
      setS3Objects(sRes.objects);
      setDdbTables(dRes.tables);
      setLambdas(lRes);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function loadTable(name: string) {
    setSelectedTable(name);
    try {
      const res = await apiRequest(`/api/aws/dynamodb/${name}`);
      setDdbItems(res.items);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadAll();
    loadTable('aegis_alerts');
  }, []);

  async function quarantine(id: string) {
    try {
      await apiRequest(`/api/aws/ec2/${id}/quarantine`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Manual isolation from AWS SOAR console' }),
      });
      onNotify(`EC2 ${id} isolated to sg-quarantine-isolated.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function release(id: string) {
    try {
      await apiRequest(`/api/aws/ec2/${id}/release`, { method: 'POST' });
      onNotify(`EC2 ${id} restored from quarantine.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function runPlaybook(id: string) {
    try {
      const res = await apiRequest('/api/aws/playbooks/run', {
        method: 'POST',
        body: JSON.stringify({ playbook: id, params: targetEc2Id ? { instance_id: targetEc2Id } : {} }),
      });
      onNotify(`SOAR Playbook '${id}' completed (${res.job.steps.length} steps).`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function registerEc2(e: React.FormEvent) {
    e.preventDefault();
    try {
      const ports = newHostPorts
        .split(',')
        .map((p) => parseInt(p.trim(), 10))
        .filter((n) => !Number.isNaN(n) && n > 0 && n <= 65535)
        .map((port) => ({
          port,
          proto: 'tcp',
          service: port === 443 || port === 8443 ? 'https' : port === 22 ? 'ssh' : port === 80 ? 'http' : `tcp/${port}`,
          banner: port === 22 ? 'OpenSSH 9.6p1' : '',
        }));
      const res = await apiRequest('/api/aws/ec2', {
        method: 'POST',
        body: JSON.stringify({
          name: newHostName,
          private_ip: newHostIp,
          os: newHostOs,
          open_ports: ports,
          tls_profile: ports.some((p) => p.port === 443 || p.port === 8443)
            ? { tls_version: 'TLSv1.3', cipher_suite: 'TLS_AES_256_GCM_SHA384', cert_days_remaining: 180 }
            : null,
        }),
      });
      setNewHostName('');
      setNewHostIp('');
      onNotify(`Registered EC2 host ${res.instance.name} (${res.instance.private_ip}).`, 'success');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function deleteEc2(id: string) {
    try {
      await apiRequest(`/api/aws/ec2/${id}`, { method: 'DELETE' });
      onNotify(`Removed EC2 host ${id}.`, 'info');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function createCustomPlaybook(e: React.FormEvent) {
    e.preventDefault();
    try {
      const stepObjects = pbSteps.map((action) => ({ action }));
      await apiRequest('/api/aws/playbooks', {
        method: 'POST',
        body: JSON.stringify({ name: pbName, description: pbDesc, steps: stepObjects }),
      });
      setPbName('');
      setPbDesc('');
      onNotify(`Created custom playbook '${pbName}'.`, 'success');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function deletePlaybook(id: string) {
    try {
      await apiRequest(`/api/aws/playbooks/${id}`, { method: 'DELETE' });
      onNotify(`Deleted playbook ${id}.`, 'info');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  function togglePbStep(action: string) {
    setPbSteps((prev) => (prev.includes(action) ? prev.filter((a) => a !== action) : [...prev, action]));
  }

  async function redrive() {
    try {
      const res = await apiRequest('/api/aws/sqs/redrive', { method: 'POST' });
      onNotify(`Redriven ${res.redriven_messages} DLQ message(s).`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">AWS Event-Driven SOAR Console</h1>
          <p className="text-xs text-slate-400 mt-1">
            Unified control plane for EC2, Lambda, SQS (+ DLQ), S3 Encrypted WORM Evidence Locker, and DynamoDB.
          </p>
        </div>
        <button onClick={loadAll} className="btn-secondary flex items-center gap-1.5">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
        {[
          { id: 'ec2', label: `EC2 Fleet (${ec2.length})`, icon: <Server className="w-4 h-4" /> },
          { id: 'playbooks', label: 'Lambda & Playbooks', icon: <Zap className="w-4 h-4" /> },
          { id: 'sqs', label: 'SQS Queues & DLQ', icon: <Layers className="w-4 h-4" /> },
          { id: 's3', label: `S3 Evidence (${s3Objects.length})`, icon: <HardDrive className="w-4 h-4" /> },
          { id: 'ddb', label: `DynamoDB (${ddbTables.length})`, icon: <Database className="w-4 h-4" /> },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id as any)}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
              tab === t.id ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.icon} {t.label}
          </button>
        ))}
      </div>

      {tab === 'ec2' && (
        <div className="space-y-4">
          {user.role === 'admin' && (
            <form onSubmit={registerEc2} className="panel p-4 grid md:grid-cols-5 gap-2.5 items-end">
              <div>
                <label className="block text-[10px] uppercase text-slate-400 mb-1">Hostname</label>
                <input className="input-field w-full" placeholder="edge-gw-01" value={newHostName} onChange={(e) => setNewHostName(e.target.value)} required />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-slate-400 mb-1">Private IP (Allowlisted)</label>
                <input className="input-field w-full font-mono" placeholder="10.10.0.50" value={newHostIp} onChange={(e) => setNewHostIp(e.target.value)} required />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-slate-400 mb-1">OS</label>
                <input className="input-field w-full" value={newHostOs} onChange={(e) => setNewHostOs(e.target.value)} />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-slate-400 mb-1">Open Ports (CSV)</label>
                <input className="input-field w-full font-mono" value={newHostPorts} onChange={(e) => setNewHostPorts(e.target.value)} />
              </div>
              <button type="submit" className="btn-primary flex items-center justify-center gap-1.5">
                <Plus className="w-3.5 h-3.5" /> Register Host
              </button>
            </form>
          )}
          <div className="grid md:grid-cols-2 gap-4">
            {ec2.map((inst) => (
              <div key={inst.instance_id} className="panel p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-bold text-white">{inst.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {inst.instance_id} · {inst.private_ip} · {inst.instance_type}
                    </div>
                  </div>
                  <StatusBadge status={inst.state} />
                </div>
                <div className="text-xs text-slate-300 space-y-1">
                  <div><b>OS:</b> {inst.os}</div>
                  <div><b>Security Groups:</b> <span className="font-mono text-cyan-300">{inst.security_groups.join(', ')}</span></div>
                  {inst.quarantine_reason && (
                    <div className="text-rose-300"><b>Reason:</b> {inst.quarantine_reason}</div>
                  )}
                </div>
                <div className="flex items-center justify-between gap-2 pt-1">
                  {inst.state === 'quarantined' ? (
                    <button disabled={user.role !== 'admin'} onClick={() => release(inst.instance_id)} className="btn-primary">
                      Release from Quarantine
                    </button>
                  ) : (
                    <button disabled={user.role !== 'admin'} onClick={() => quarantine(inst.instance_id)} className="btn-danger">
                      Quarantine (Swap SG)
                    </button>
                  )}
                  {user.role === 'admin' && (
                    <button onClick={() => deleteEc2(inst.instance_id)} className="btn-secondary p-2 text-rose-300" title="Remove asset">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'playbooks' && (
        <div className="space-y-5">
          <div className="panel p-4 flex flex-wrap items-center gap-3">
            <label className="text-xs font-semibold text-slate-300">Target EC2 Asset:</label>
            <select className="input-field font-mono text-xs" value={targetEc2Id} onChange={(e) => setTargetEc2Id(e.target.value)}>
              {ec2.map((inst) => (
                <option key={inst.instance_id} value={inst.instance_id}>
                  {inst.name} ({inst.private_ip}) [{inst.state}]
                </option>
              ))}
            </select>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            {playbooks.available.map((pb: any) => (
              <div key={pb.id} className="panel p-4 flex flex-col justify-between gap-3">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-sm font-bold text-white">{pb.name}</div>
                    {!pb.builtin && user.role === 'admin' && (
                      <button onClick={() => deletePlaybook(pb.id)} className="text-rose-400 hover:text-rose-300 cursor-pointer" title="Delete custom playbook">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">{pb.description}</div>
                  {pb.steps && (
                    <div className="flex flex-wrap gap-1 mt-2">
                      {pb.steps.map((s: any, i: number) => (
                        <span key={i} className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-cyan-300 border border-slate-700">
                          {i + 1}. {s.action}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <button disabled={user.role !== 'admin'} onClick={() => runPlaybook(pb.id)} className="btn-primary self-start flex items-center gap-1.5">
                  <Play className="w-3.5 h-3.5" /> Execute Playbook
                </button>
              </div>
            ))}
          </div>

          {user.role === 'admin' && (
            <form onSubmit={createCustomPlaybook} className="panel p-4 space-y-3">
              <div className="text-sm font-semibold text-white flex items-center gap-1.5">
                <Plus className="w-4 h-4 text-cyan-400" /> Create Custom SOAR Playbook
              </div>
              <div className="grid md:grid-cols-2 gap-2.5">
                <input className="input-field" placeholder="Playbook name" value={pbName} onChange={(e) => setPbName(e.target.value)} required />
                <input className="input-field" placeholder="Short description" value={pbDesc} onChange={(e) => setPbDesc(e.target.value)} />
              </div>
              <div className="flex flex-wrap gap-2">
                {(playbooks.step_catalog || []).map((st: any) => {
                  const active = pbSteps.includes(st.action);
                  return (
                    <button
                      type="button"
                      key={st.action}
                      onClick={() => togglePbStep(st.action)}
                      className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                        active ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/50' : 'bg-slate-900 text-slate-400 border-slate-700'
                      }`}
                    >
                      {active ? '✓ ' : '+ '}{st.action}
                    </button>
                  );
                })}
              </div>
              <button type="submit" disabled={pbSteps.length === 0} className="btn-primary">
                Save Custom Playbook ({pbSteps.length} step(s))
              </button>
            </form>
          )}

          <div className="panel p-4 space-y-3">
            <h3 className="text-xs uppercase font-semibold text-slate-400">Lambda Functions Registry</h3>
            <div className="grid md:grid-cols-2 gap-2.5 text-xs">
              {lambdas.functions.map((f: any) => (
                <div key={f.function_name} className="p-3 rounded bg-slate-900/70 border border-slate-800">
                  <div className="flex justify-between">
                    <span className="font-mono font-bold text-cyan-300">{f.function_name}</span>
                    <span className="text-slate-400">{f.invocations} runs</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">{f.description}</div>
                </div>
              ))}
            </div>
          </div>

          {playbooks.history.length > 0 && (
            <div className="panel p-4 space-y-3">
              <h3 className="text-xs uppercase font-semibold text-slate-400">Playbook Execution Traces</h3>
              {playbooks.history.slice(0, 4).map((job: any) => (
                <div key={job.job_id} className="p-3 rounded bg-slate-900/70 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-bold text-white">{job.playbook} ({job.job_id})</span>
                    <StatusBadge status={job.status} />
                  </div>
                  <div className="space-y-1">
                    {job.steps.map((s: any, i: number) => (
                      <div key={i} className="text-[11px] flex items-center justify-between gap-2 bg-slate-950/70 rounded px-2.5 py-1.5">
                        <span className="text-slate-200">
                          <span className="text-cyan-400 font-mono mr-2">[{s.aws_service}]</span>
                          <b>{s.step}:</b> {s.detail}
                        </span>
                        <span className="text-emerald-300 font-mono shrink-0">{s.duration_ms}ms</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === 'sqs' && (
        <div className="space-y-4">
          <div className="grid md:grid-cols-2 gap-4">
            {Object.entries(sqs.queues).map(([q, counts]: [string, any]) => (
              <div key={q} className="panel p-4">
                <div className="flex items-center justify-between">
                  <div className="font-mono text-sm font-bold text-white">{q}</div>
                  {q.includes('dlq') && (
                    <button disabled={user.role !== 'admin'} onClick={redrive} className="btn-secondary text-xs">
                      Redrive DLQ
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-3 gap-2 mt-3 text-center text-xs">
                  <div className="p-2 rounded bg-slate-900 border border-slate-800">
                    <div className="text-lg font-bold text-cyan-300">{counts.visible || 0}</div>
                    <div className="text-[10px] text-slate-400">Visible</div>
                  </div>
                  <div className="p-2 rounded bg-slate-900 border border-slate-800">
                    <div className="text-lg font-bold text-emerald-300">{counts.processed || 0}</div>
                    <div className="text-[10px] text-slate-400">Processed</div>
                  </div>
                  <div className="p-2 rounded bg-slate-900 border border-slate-800">
                    <div className="text-lg font-bold text-rose-300">{counts.dlq || 0}</div>
                    <div className="text-[10px] text-slate-400">DLQ</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
          <div className="panel p-4 overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left py-2 pr-3">Message ID</th>
                  <th className="text-left py-2 pr-3">Queue</th>
                  <th className="text-left py-2 pr-3">Status</th>
                  <th className="text-left py-2">Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {sqs.recent_messages.map((m: any) => (
                  <tr key={m.message_id}>
                    <td className="py-2 pr-3 text-cyan-300">{m.message_id}</td>
                    <td className="py-2 pr-3 text-slate-300">{m.queue_name}</td>
                    <td className="py-2 pr-3"><StatusBadge status={m.status} /></td>
                    <td className="py-2 text-slate-400 truncate max-w-md">{JSON.stringify(m.body)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 's3' && (
        <div className="panel p-4 overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left py-2 pr-3">Object Key</th>
                <th className="text-left py-2 pr-3">Encryption</th>
                <th className="text-left py-2 pr-3">Size</th>
                <th className="text-left py-2 pr-3">SHA-256</th>
                <th className="text-left py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {s3Objects.map((o) => (
                <tr key={o.object_key}>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{o.object_key}</td>
                  <td className="py-2.5 pr-3 text-emerald-300">{o.encryption} {o.object_lock_worm ? '· WORM' : ''}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{o.size_bytes} B</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{o.sha256.slice(0, 16)}…</td>
                  <td className="py-2.5">
                    <button
                      onClick={() => downloadWithAuth(`/api/aws/s3/download/${o.object_key}`, o.object_key.split('/').pop())}
                      className="btn-secondary py-1 px-2 text-[11px] flex items-center gap-1"
                    >
                      <Download className="w-3 h-3" /> Decrypt &amp; Download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'ddb' && (
        <div className="grid lg:grid-cols-4 gap-4">
          <div className="panel p-3 space-y-1">
            {ddbTables.map((t) => (
              <button
                key={t.table_name}
                onClick={() => loadTable(t.table_name)}
                className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded text-xs cursor-pointer ${
                  selectedTable === t.table_name ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-300 hover:bg-slate-800'
                }`}
              >
                <span className="font-mono">{t.table_name}</span>
                <span className="font-mono text-slate-400">{t.item_count}</span>
              </button>
            ))}
          </div>
          <div className="panel p-4 lg:col-span-3">
            <div className="text-xs font-mono text-cyan-300 mb-2">
              {selectedTable} ({ddbItems.length} item(s))
            </div>
            <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto max-h-[420px] text-emerald-200">
              {JSON.stringify(ddbItems, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
