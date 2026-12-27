import React, { useEffect, useState } from 'react';
import { ShieldCheck, CheckCircle2, XCircle, Lock, Users, UserPlus, Trash2, KeyRound } from 'lucide-react';
import { apiRequest } from '../api/client';
import { StatusBadge } from '../components/Badges';
import type { UserProfile } from '../types';

export function AccessAuditPage({
  user,
  onNotify,
}: {
  user: UserProfile;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [users, setUsers] = useState<any[]>([]);
  const [approvals, setApprovals] = useState<any[]>([]);
  const [allowlistText, setAllowlistText] = useState('');
  const [auditEntries, setAuditEntries] = useState<any[]>([]);
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [newUsername, setNewUsername] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newRole, setNewRole] = useState('analyst');
  const [newPassword, setNewPassword] = useState('');
  const [curPwd, setCurPwd] = useState('');
  const [updPwd, setUpdPwd] = useState('');

  async function loadAll() {
    try {
      const [uRes, aRes, alRes, auRes] = await Promise.all([
        apiRequest('/api/auth/users'),
        apiRequest('/api/auth/approvals'),
        apiRequest('/api/auth/allowlist'),
        apiRequest('/api/auth/audit?limit=100'),
      ]);
      setUsers(uRes.users);
      setApprovals(aRes.approvals);
      setAllowlistText((alRes.entries || []).join('\n'));
      setAuditEntries(auRes.entries);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function decide(id: string, decision: 'approve' | 'reject') {
    try {
      await apiRequest(`/api/auth/approvals/${id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, reason: `Decided by ${user.username}` }),
      });
      onNotify(`Approval ${id} marked ${decision.toUpperCase()}.`, 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function saveAllowlist() {
    try {
      const entries = allowlistText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      await apiRequest('/api/auth/allowlist', {
        method: 'POST',
        body: JSON.stringify({ entries }),
      });
      onNotify('Target scope allowlist updated.', 'success');
      loadAll();
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function createNewUser(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/auth/users', {
        method: 'POST',
        body: JSON.stringify({ username: newUsername, full_name: newFullName, role: newRole, password: newPassword }),
      });
      setNewUsername('');
      setNewFullName('');
      setNewPassword('');
      onNotify('User created successfully.', 'success');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function removeUser(username: string) {
    try {
      await apiRequest(`/api/auth/users/${username}`, { method: 'DELETE' });
      onNotify(`Deleted user '${username}'.`, 'info');
      loadAll();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function changeMyPassword(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ current_password: curPwd, new_password: updPwd }),
      });
      setCurPwd('');
      setUpdPwd('');
      onNotify('Password updated successfully.', 'success');
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function verifyChain() {
    try {
      const res = await apiRequest('/api/auth/audit/verify');
      setVerifyResult(res);
      onNotify(
        res.valid ? `SHA-256 chain intact across ${res.checked_entries} entries.` : `Tamper detected at ${res.broken_at}!`,
        res.valid ? 'success' : 'error'
      );
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Access Control, Approvals &amp; Immutable Audit</h1>
        <p className="text-xs text-slate-400 mt-1">
          Enforces RBAC, separation-of-duties approval workflows, CIDR target allowlists, and SHA-256 hash-chained audit logging.
        </p>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        <div className="panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Users className="w-4 h-4 text-cyan-400" /> RBAC Identities &amp; Roles
          </h2>
          <div className="space-y-2.5">
            {users.map((u) => (
              <div key={u.username} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">{u.full_name} <span className="font-mono text-slate-500">({u.username})</span></span>
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded uppercase font-mono text-[10px] bg-cyan-500/20 text-cyan-300 border border-cyan-500/35">
                      {u.role}
                    </span>
                    {user.role === 'admin' && u.username !== user.username && (
                      <button onClick={() => removeUser(u.username)} className="text-rose-400 hover:text-rose-300 cursor-pointer" title="Delete user">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
                <div className="text-[11px] font-mono text-slate-400 mt-1">
                  {u.permissions.join(' · ')}
                </div>
              </div>
            ))}
          </div>

          {user.role === 'admin' && (
            <form onSubmit={createNewUser} className="border-t border-slate-800 pt-3 grid sm:grid-cols-2 gap-2">
              <input className="input-field" placeholder="username" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required />
              <input className="input-field" placeholder="Full Name" value={newFullName} onChange={(e) => setNewFullName(e.target.value)} required />
              <select className="input-field" value={newRole} onChange={(e) => setNewRole(e.target.value)}>
                <option value="analyst">analyst</option>
                <option value="auditor">auditor</option>
                <option value="admin">admin</option>
              </select>
              <input type="password" className="input-field" placeholder="Password (min 8)" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
              <button type="submit" className="btn-primary sm:col-span-2 flex items-center justify-center gap-1.5">
                <UserPlus className="w-3.5 h-3.5" /> Create User
              </button>
            </form>
          )}

          <form onSubmit={changeMyPassword} className="border-t border-slate-800 pt-3 grid sm:grid-cols-2 gap-2">
            <input type="password" className="input-field" placeholder="Current password" value={curPwd} onChange={(e) => setCurPwd(e.target.value)} required />
            <input type="password" className="input-field" placeholder="New password (min 8)" value={updPwd} onChange={(e) => setUpdPwd(e.target.value)} required />
            <button type="submit" className="btn-secondary sm:col-span-2 flex items-center justify-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5" /> Change My Password
            </button>
          </form>
        </div>

        <div className="panel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Lock className="w-4 h-4 text-emerald-400" /> Target Scope Allowlist Guardrail
          </h2>
          <p className="text-xs text-slate-400">
            All Nmap scans, TLS audits, IPsec policies, and Metasploit checks are strictly blocked outside these CIDRs/hosts.
          </p>
          <textarea
            rows={5}
            className="input-field w-full font-mono text-xs"
            value={allowlistText}
            onChange={(e) => setAllowlistText(e.target.value)}
            disabled={user.role !== 'admin'}
          />
          <button disabled={user.role !== 'admin'} onClick={saveAllowlist} className="btn-primary">
            Save Allowlist (Admin Only)
          </button>
        </div>
      </div>

      <div className="panel p-5 space-y-3">
        <h2 className="text-sm font-semibold text-white">Pending &amp; Historical Approval Queue</h2>
        {approvals.length === 0 ? (
          <div className="text-xs text-slate-500">
            No approval requests yet. Submit a high-risk Metasploit check while signed in as <b>analyst</b>.
          </div>
        ) : (
          <div className="space-y-2">
            {approvals.map((a) => (
              <div key={a.approval_id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-semibold text-white">{a.title}</div>
                  <div className="text-[11px] text-slate-400">
                    Requested by <b>{a.requested_by}</b> · {a.justification}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge status={a.status} />
                  {a.status === 'PENDING' && user.role === 'admin' && (
                    <>
                      <button onClick={() => decide(a.approval_id, 'approve')} className="btn-primary py-1 px-2.5 text-[11px] flex items-center gap-1">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Approve &amp; Run
                      </button>
                      <button onClick={() => decide(a.approval_id, 'reject')} className="btn-danger py-1 px-2.5 text-[11px] flex items-center gap-1">
                        <XCircle className="w-3.5 h-3.5" /> Reject
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" /> Hash-Chained Immutable Audit Log
          </h2>
          <button onClick={verifyChain} className="btn-primary flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5" /> Verify Cryptographic Chain Integrity
          </button>
        </div>
        {verifyResult && (
          <div className={`p-3 rounded-lg border text-xs ${verifyResult.valid ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-200' : 'bg-rose-950/50 border-rose-500/40 text-rose-200'}`}>
            <b>{verifyResult.valid ? 'VERIFIED INTACT' : 'INTEGRITY FAILURE'}:</b> {verifyResult.reason} ({verifyResult.checked_entries} entries) · Latest Hash:{' '}
            <code className="text-[11px]">{verifyResult.latest_hash?.slice(0, 24)}…</code>
          </div>
        )}
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="text-slate-400 border-b border-slate-800 sticky top-0 bg-[#0d1424]">
              <tr>
                <th className="text-left py-2 pr-2">#</th>
                <th className="text-left py-2 pr-2">Actor</th>
                <th className="text-left py-2 pr-2">Action</th>
                <th className="text-left py-2 pr-2">Resource</th>
                <th className="text-left py-2 pr-2">Outcome</th>
                <th className="text-left py-2">SHA-256 Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {auditEntries.map((e) => (
                <tr key={e.entry_id}>
                  <td className="py-2 pr-2 font-mono text-slate-400">{e.seq}</td>
                  <td className="py-2 pr-2 text-slate-200">{e.actor} <span className="text-slate-500">({e.role})</span></td>
                  <td className="py-2 pr-2 font-mono text-cyan-300">{e.action}</td>
                  <td className="py-2 pr-2 font-mono text-slate-300">{e.resource}</td>
                  <td className="py-2 pr-2"><StatusBadge status={e.outcome} /></td>
                  <td className="py-2 font-mono text-slate-500">{e.entry_hash.slice(0, 14)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
