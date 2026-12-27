import React, { useEffect, useState } from 'react';
import { KeyRound, ShieldCheck, Lock, Unlock, Network, Upload } from 'lucide-react';
import { apiRequest, getStoredToken } from '../api/client';
import type { Ec2Instance, UserProfile } from '../types';

export function CryptoIpsecPage({
  user,
  onNotify,
}: {
  user: UserProfile;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [tab, setTab] = useState<'pki' | 'tls' | 'aes' | 'ipsec'>('pki');
  const [opensslInfo, setOpensslInfo] = useState<any>(null);

  // PKI state
  const [cn, setCn] = useState('api.aegis.local');
  const [algo, setAlgo] = useState('ec-p256');
  const [days, setDays] = useState(365);
  const [certBundle, setCertBundle] = useState<any>(null);

  // TLS & PEM inspect state
  const [tlsHost, setTlsHost] = useState('');
  const [tlsPort, setTlsPort] = useState(443);
  const [tlsResult, setTlsResult] = useState<any>(null);
  const [pemInput, setPemInput] = useState('');
  const [pemReport, setPemReport] = useState<any>(null);

  // AES-256-GCM state
  const [plaintext, setPlaintext] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [aad, setAad] = useState('');
  const [encOut, setEncOut] = useState<any>(null);
  const [decOut, setDecOut] = useState<any>(null);
  const [cryptoFile, setCryptoFile] = useState<File | null>(null);
  const [filePassphrase, setFilePassphrase] = useState('');

  // Setkey IPsec state
  const [policies, setPolicies] = useState<any[]>([]);
  const [ec2, setEc2] = useState<Ec2Instance[]>([]);
  const [polName, setPolName] = useState('');
  const [srcSub, setSrcSub] = useState('');
  const [dstSub, setDstSub] = useState('');
  const [encAlgo, setEncAlgo] = useState('aes-gcm-16');
  const [authAlgo, setAuthAlgo] = useState('hmac-sha256');
  const [ipsecMode, setIpsecMode] = useState('tunnel');
  const [applyTarget, setApplyTarget] = useState('');

  async function loadMeta() {
    try {
      const [info, pols, fleet] = await Promise.all([
        apiRequest('/api/crypto/info'),
        apiRequest('/api/crypto/ipsec/policies'),
        apiRequest('/api/aws/ec2'),
      ]);
      setOpensslInfo(info);
      setPolicies(pols.policies);
      setEc2(fleet.instances);
      if (fleet.instances.length > 0) {
        const first = fleet.instances[0];
        const second = fleet.instances[1] || first;
        if (!tlsHost) {
          setTlsHost(first.private_ip);
          const tlsP = first.open_ports?.find((p: any) => p.port === 443 || p.port === 8443);
          if (tlsP) setTlsPort(tlsP.port);
        }
        if (!srcSub) setSrcSub(`${first.private_ip}/32`);
        if (!dstSub) setDstSub(`${second.private_ip}/32`);
        if (!applyTarget) setApplyTarget(first.instance_id);
      }
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadMeta();
  }, []);

  async function genCert() {
    try {
      const res = await apiRequest('/api/crypto/cert/generate', {
        method: 'POST',
        body: JSON.stringify({ common_name: cn, key_algorithm: algo, days_valid: Number(days) }),
      });
      setCertBundle(res);
      setPemInput(res.certificate_pem);
      onNotify(`Generated X.509 certificate & CSR for ${cn}.`, 'success');
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function inspectPem() {
    try {
      const res = await apiRequest('/api/crypto/cert/inspect', {
        method: 'POST',
        body: JSON.stringify({ certificate_pem: pemInput }),
      });
      setPemReport(res);
      onNotify(`Certificate inspected: Grade ${res.grade}`, 'info');
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function auditTls() {
    try {
      const res = await apiRequest('/api/crypto/tls/audit', {
        method: 'POST',
        body: JSON.stringify({ host: tlsHost, port: Number(tlsPort) }),
      });
      setTlsResult(res);
      onNotify(`TLS audit complete: Grade ${res.grade}`, res.grade === 'A' ? 'success' : 'info');
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function doEncrypt() {
    try {
      const res = await apiRequest('/api/crypto/encrypt', {
        method: 'POST',
        body: JSON.stringify({ plaintext, passphrase, aad }),
      });
      setEncOut(res);
      setDecOut(null);
      onNotify('Payload encrypted with AES-256-GCM.', 'success');
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function doDecrypt() {
    if (!encOut) return;
    try {
      const res = await apiRequest('/api/crypto/decrypt', {
        method: 'POST',
        body: JSON.stringify({
          ciphertext: encOut.ciphertext,
          salt: encOut.salt,
          nonce: encOut.nonce,
          passphrase,
          aad,
        }),
      });
      setDecOut(res);
      onNotify('Decryption & GCM authentication tag verified!', 'success');
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function processFileCrypto(mode: 'encrypt' | 'decrypt') {
    if (!cryptoFile) return;
    const fd = new FormData();
    fd.append('file', cryptoFile);
    fd.append('passphrase', filePassphrase);
    try {
      const token = getStoredToken();
      const res = await fetch(`/api/crypto/file/${mode}`, {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: fd,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const fallback =
        mode === 'encrypt'
          ? cryptoFile.name.endsWith('.aegis')
            ? cryptoFile.name
            : `${cryptoFile.name}.aegis`
          : cryptoFile.name.endsWith('.aegis')
          ? cryptoFile.name.slice(0, -6)
          : `decrypted_${cryptoFile.name}`;
      a.download = fallback;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotify(`File ${mode === 'encrypt' ? 'encrypted' : 'decrypted'} successfully (${fallback}).`, 'success');
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function createPolicy(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/crypto/ipsec/policies', {
        method: 'POST',
        body: JSON.stringify({
          name: polName,
          src_subnet: srcSub,
          dst_subnet: dstSub,
          enc_algo: encAlgo,
          auth_algo: authAlgo,
          mode: ipsecMode,
        }),
      });
      onNotify(`IPsec policy '${polName}' validated and saved.`, 'success');
      loadMeta();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  async function applyPolicy(policyId: string) {
    try {
      const res = await apiRequest(`/api/crypto/ipsec/policies/${policyId}/apply`, {
        method: 'POST',
        body: JSON.stringify({ instance_id: applyTarget }),
      });
      onNotify(`Policy deployed to ${res.instance.name} & sealed in S3.`, 'success');
      loadMeta();
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">OpenSSL, Encryption &amp; Setkey IPsec</h1>
          <p className="text-xs text-slate-400 mt-1">
            Engine: <span className="font-mono text-cyan-300">{opensslInfo?.version || 'Loading...'}</span>
          </p>
        </div>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
        {[
          { id: 'pki', label: 'X.509 Cert / CSR', icon: <KeyRound className="w-4 h-4" /> },
          { id: 'tls', label: 'TLS & PEM Inspector', icon: <ShieldCheck className="w-4 h-4" /> },
          { id: 'aes', label: 'AES-256-GCM Vault', icon: <Lock className="w-4 h-4" /> },
          { id: 'ipsec', label: 'Setkey / IPsec Policy', icon: <Network className="w-4 h-4" /> },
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

      {tab === 'pki' && (
        <div className="panel p-5 space-y-4">
          <div className="grid md:grid-cols-4 gap-3">
            <input className="input-field font-mono" value={cn} onChange={(e) => setCn(e.target.value)} placeholder="Common Name" />
            <select className="input-field" value={algo} onChange={(e) => setAlgo(e.target.value)}>
              <option value="ec-p256">ECDSA P-256</option>
              <option value="ec-p384">ECDSA P-384</option>
              <option value="rsa-2048">RSA 2048-bit</option>
              <option value="rsa-4096">RSA 4096-bit</option>
            </select>
            <input className="input-field" type="number" value={days} onChange={(e) => setDays(Number(e.target.value))} />
            <button disabled={user.role === 'auditor'} onClick={genCert} className="btn-primary">
              Generate Cert + CSR
            </button>
          </div>
          {certBundle && (
            <div className="grid lg:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="text-xs font-mono text-slate-300">
                  SHA-256: <span className="text-cyan-300 break-all">{certBundle.sha256_fingerprint}</span>
                </div>
                <div className="text-xs text-slate-400">Valid until: {certBundle.not_after.slice(0, 10)}</div>
                <div className="text-[11px] uppercase font-semibold text-slate-400 pt-2">X.509 Certificate (PEM)</div>
                <pre className="text-[10px] font-mono bg-slate-950 border border-slate-800 rounded p-2.5 overflow-x-auto max-h-56 text-emerald-200">
                  {certBundle.certificate_pem}
                </pre>
              </div>
              <div className="space-y-2">
                <div className="text-[11px] uppercase font-semibold text-slate-400">Certificate Signing Request (CSR)</div>
                <pre className="text-[10px] font-mono bg-slate-950 border border-slate-800 rounded p-2.5 overflow-x-auto max-h-40 text-cyan-200">
                  {certBundle.csr_pem}
                </pre>
                <div className="text-[11px] uppercase font-semibold text-rose-300 pt-1">Private Key (PKCS#8)</div>
                <pre className="text-[10px] font-mono bg-slate-950 border border-rose-500/30 rounded p-2.5 overflow-x-auto max-h-36 text-rose-200">
                  {certBundle.private_key_pem}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'tls' && (
        <div className="grid lg:grid-cols-2 gap-5">
          <div className="panel p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">TLS Endpoint Auditor</h2>
            <div className="flex gap-2">
              <input className="input-field flex-1 font-mono" value={tlsHost} onChange={(e) => setTlsHost(e.target.value)} />
              <input className="input-field w-24 font-mono" type="number" value={tlsPort} onChange={(e) => setTlsPort(Number(e.target.value))} />
              <button disabled={user.role === 'auditor'} onClick={auditTls} className="btn-primary">Audit</button>
            </div>
            {tlsResult && (
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-white">{tlsResult.host}:{tlsResult.port}</span>
                  <span className={`px-2 py-0.5 rounded font-bold ${tlsResult.grade === 'A' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'}`}>
                    Grade {tlsResult.grade}
                  </span>
                </div>
                <div className="font-mono text-cyan-300">{tlsResult.tls_version} · {tlsResult.cipher_suite}</div>
                <ul className="list-disc list-inside text-slate-300 space-y-1">
                  {tlsResult.findings.map((f: string, i: number) => <li key={i}>{f}</li>)}
                </ul>
              </div>
            )}
          </div>

          <div className="panel p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">PEM Certificate Inspector</h2>
            <textarea
              rows={5}
              className="input-field w-full font-mono text-[11px]"
              placeholder="-----BEGIN CERTIFICATE-----..."
              value={pemInput}
              onChange={(e) => setPemInput(e.target.value)}
            />
            <button onClick={inspectPem} className="btn-primary">Inspect PEM</button>
            {pemReport && (
              <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto text-emerald-200 max-h-48">
                {JSON.stringify(pemReport, null, 2)}
              </pre>
            )}
          </div>
        </div>
      )}

      {tab === 'aes' && (
        <div className="panel p-5 space-y-4">
          <div className="grid md:grid-cols-2 gap-3">
            <input className="input-field" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="Passphrase (min 8 chars)" />
            <input className="input-field font-mono" value={aad} onChange={(e) => setAad(e.target.value)} placeholder="Optional AAD context" />
          </div>
          <textarea rows={3} className="input-field w-full font-mono" value={plaintext} onChange={(e) => setPlaintext(e.target.value)} />
          <div className="flex gap-2">
            <button disabled={user.role === 'auditor'} onClick={doEncrypt} className="btn-primary flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5" /> Encrypt (AES-256-GCM)
            </button>
            <button disabled={user.role === 'auditor' || !encOut} onClick={doDecrypt} className="btn-secondary flex items-center gap-1.5">
              <Unlock className="w-3.5 h-3.5" /> Decrypt &amp; Verify Tag
            </button>
          </div>
          {encOut && (
            <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto text-cyan-200">
              {JSON.stringify(encOut, null, 2)}
            </pre>
          )}
          {decOut && (
            <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200">
              <b>Verified Plaintext:</b> <span className="font-mono">{decOut.plaintext}</span>
            </div>
          )}

          <div className="border-t border-slate-800 pt-4 space-y-3">
            <div className="text-sm font-semibold text-white flex items-center gap-1.5">
              <Upload className="w-4 h-4 text-cyan-400" /> Binary File Encryption &amp; Decryption (.aegis / AES-256-GCM)
            </div>
            <div className="grid md:grid-cols-2 gap-3 items-center">
              <input
                type="file"
                className="input-field text-xs"
                onChange={(e) => setCryptoFile(e.target.files?.[0] || null)}
              />
              <input
                type="password"
                className="input-field"
                value={filePassphrase}
                onChange={(e) => setFilePassphrase(e.target.value)}
                placeholder="File passphrase (min 8 chars)"
              />
            </div>
            <div className="flex gap-2">
              <button
                disabled={user.role === 'auditor' || !cryptoFile || filePassphrase.length < 8}
                onClick={() => processFileCrypto('encrypt')}
                className="btn-primary flex items-center gap-1.5"
              >
                <Lock className="w-3.5 h-3.5" /> Encrypt File (.aegis)
              </button>
              <button
                disabled={user.role === 'auditor' || !cryptoFile || filePassphrase.length < 8}
                onClick={() => processFileCrypto('decrypt')}
                className="btn-secondary flex items-center gap-1.5"
              >
                <Unlock className="w-3.5 h-3.5" /> Decrypt File
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === 'ipsec' && (
        <div className="space-y-5">
          <form onSubmit={createPolicy} className="panel p-5 space-y-3">
            <div className="text-sm font-semibold text-white">Build &amp; Lint Setkey / IPsec Policy</div>
            <div className="grid md:grid-cols-3 gap-2.5">
              <input className="input-field" value={polName} onChange={(e) => setPolName(e.target.value)} placeholder="Policy name" />
              <input className="input-field font-mono" value={srcSub} onChange={(e) => setSrcSub(e.target.value)} placeholder="Src CIDR" />
              <input className="input-field font-mono" value={dstSub} onChange={(e) => setDstSub(e.target.value)} placeholder="Dst CIDR" />
              <select className="input-field font-mono" value={encAlgo} onChange={(e) => setEncAlgo(e.target.value)}>
                <option value="aes-gcm-16">aes-gcm-16 (Recommended)</option>
                <option value="aes-cbc">aes-cbc (256-bit)</option>
                <option value="des-cbc">des-cbc (Weak - Test Linter)</option>
                <option value="3des-cbc">3des-cbc (Weak - Test Linter)</option>
              </select>
              <select className="input-field font-mono" value={authAlgo} onChange={(e) => setAuthAlgo(e.target.value)}>
                <option value="hmac-sha256">hmac-sha256</option>
                <option value="hmac-sha384">hmac-sha384</option>
                <option value="hmac-md5">hmac-md5 (Weak - Test Linter)</option>
              </select>
              <select className="input-field" value={ipsecMode} onChange={(e) => setIpsecMode(e.target.value)}>
                <option value="tunnel">Tunnel Mode</option>
                <option value="transport">Transport Mode</option>
              </select>
            </div>
            <button type="submit" disabled={user.role === 'auditor'} className="btn-primary">
              Validate &amp; Generate Setkey + ip xfrm
            </button>
          </form>

          <div className="space-y-4">
            {policies.map((p) => (
              <div key={p.policy_id} className="panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-bold text-white">{p.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {p.src_subnet} ↔ {p.dst_subnet} · {p.enc_algo} · {p.mode} · SPI {p.spi}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <select className="input-field text-xs" value={applyTarget} onChange={(e) => setApplyTarget(e.target.value)}>
                      {ec2.map((inst) => (
                        <option key={inst.instance_id} value={inst.instance_id}>
                          {inst.name} ({inst.private_ip})
                        </option>
                      ))}
                    </select>
                    <button disabled={user.role === 'auditor'} onClick={() => applyPolicy(p.policy_id)} className="btn-secondary">
                      Deploy to EC2
                    </button>
                  </div>
                </div>
                <div className="grid lg:grid-cols-2 gap-3">
                  <div>
                    <div className="text-[10px] uppercase text-slate-400 font-semibold mb-1">/etc/ipsec-tools.conf (setkey)</div>
                    <pre className="text-[10px] font-mono bg-slate-950 border border-slate-800 rounded p-2.5 overflow-x-auto text-cyan-200">
                      {p.setkey_config}
                    </pre>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-slate-400 font-semibold mb-1">Linux ip xfrm Equivalent</div>
                    <pre className="text-[10px] font-mono bg-slate-950 border border-slate-800 rounded p-2.5 overflow-x-auto text-emerald-200">
                      {p.ip_xfrm_config}
                    </pre>
                  </div>
                </div>
                {p.applied_nodes?.length > 0 && (
                  <div className="text-[11px] text-emerald-300 font-mono">
                    Applied on EC2: {p.applied_nodes.join(', ')}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
