import React, { useEffect, useState } from 'react';
import { ShieldCheck, Lock, User, ArrowRight } from 'lucide-react';
import { apiRequest, setStoredToken } from '../api/client';
import type { UserProfile } from '../types';

interface DemoAccount {
  username: string;
  password: string;
  role: string;
  label: string;
}

export function LoginPage({ onLogin }: { onLogin: (user: UserProfile) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [demoMode, setDemoMode] = useState(false);
  const [demoAccounts, setDemoAccounts] = useState<DemoAccount[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    apiRequest<{ demo_mode: boolean; demo_accounts: DemoAccount[] }>('/api/auth/config')
      .then((cfg) => {
        setDemoMode(cfg.demo_mode);
        setDemoAccounts(cfg.demo_accounts || []);
        if (cfg.demo_mode && cfg.demo_accounts?.length > 0) {
          setUsername(cfg.demo_accounts[0].username);
          setPassword(cfg.demo_accounts[0].password);
        }
      })
      .catch(() => {
        setDemoMode(false);
        setDemoAccounts([]);
      });
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await apiRequest<{ access_token: string; user: UserProfile }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      setStoredToken(res.access_token);
      onLogin(res.user);
    } catch (err: any) {
      setError(err.message || 'Login failed');
    } finally {
      setLoading(false);
    }
  }

  function quickFill(u: string, p: string) {
    setUsername(u);
    setPassword(p);
  }

  return (
    <div className="min-h-screen bg-[#0a0f1c] flex items-center justify-center p-6 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,rgba(6,182,212,0.12),transparent_40%),radial-gradient(circle_at_bottom_left,rgba(16,185,129,0.08),transparent_35%)] pointer-events-none" />
      <div className="w-full max-w-4xl grid md:grid-cols-2 gap-6 relative z-10">
        <div className="panel p-8 flex flex-col justify-between">
          <div>
            <div className="inline-flex items-center gap-2.5 text-cyan-400 font-semibold text-sm mb-6">
              <ShieldCheck className="w-6 h-6" />
              <span>AEGISOPS CONTROL PLANE</span>
            </div>
            <h1 className="text-3xl font-bold text-white tracking-tight leading-tight">
              Unified SecOps, NSM &amp; AWS SOAR Console
            </h1>
            <p className="text-slate-400 text-sm mt-3 leading-relaxed">
              Operate packet inspection, IDS triage, SIEM hunting, vulnerability validation, PKI/encryption,
              IPsec policy management, and AWS automated response from one RBAC-protected web interface.
            </p>
            <div className="grid grid-cols-2 gap-2.5 mt-6 text-xs">
              {[
                'Wireshark / PCAP Lab',
                'Suricata & Snort IDS',
                'Sguil Alert Triage',
                'Kibana-Style SIEM',
                'Nmap & Topology',
                'Metasploit BAS (Gated)',
                'OpenSSL & AES-256-GCM',
                'Setkey / IPsec Policy',
                'AWS EC2 & Lambda',
                'S3 WORM + SQS + DDB',
              ].map((item) => (
                <div key={item} className="bg-slate-900/70 border border-slate-800 rounded px-2.5 py-1.5 text-slate-300">
                  {item}
                </div>
              ))}
            </div>
          </div>
          <div className="text-[11px] text-slate-500 mt-6">
            Zero-trust demo environment with PBKDF2-SHA256, HS256 JWT, target allowlists &amp; SHA-256 hash-chained audit logs.
          </div>
        </div>

        <div className="panel p-8 flex flex-col justify-center">
          <h2 className="text-xl font-bold text-white">Sign in to AegisOps</h2>
          <p className="text-xs text-slate-400 mt-1">
            {demoMode ? 'Select a demo RBAC role or enter credentials below.' : 'Enter your authorized credentials to continue.'}
          </p>

          {demoMode && demoAccounts.length > 0 && (
            <div className="grid grid-cols-3 gap-2 mt-5">
              {demoAccounts.map((acct) => (
                <button
                  key={acct.username}
                  type="button"
                  onClick={() => quickFill(acct.username, acct.password)}
                  className={`p-2 rounded-lg border text-left text-xs transition cursor-pointer ${
                    username === acct.username
                      ? 'border-cyan-500/70 bg-cyan-500/10 text-cyan-200'
                      : 'border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="font-bold capitalize">{acct.role}</div>
                  <div className="text-[10px] opacity-75">{acct.label}</div>
                </button>
              ))}
            </div>
          )}

          <form onSubmit={submit} className="space-y-4 mt-6">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  className="input-field w-full pl-9"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  type="password"
                  className="input-field w-full pl-9"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
            </div>
            {error && (
              <div className="text-xs text-rose-300 bg-rose-950/60 border border-rose-500/40 rounded-lg p-2.5">
                {error}
              </div>
            )}
            <button type="submit" disabled={loading} className="btn-primary w-full py-2.5 flex items-center justify-center gap-2">
              {loading ? 'Authenticating...' : 'Enter Control Plane'}
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
