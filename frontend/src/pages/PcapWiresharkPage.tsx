import React, { useEffect, useState } from 'react';
import { Download, Upload, Archive, Filter, Network, Plus } from 'lucide-react';
import { apiRequest, downloadWithAuth } from '../api/client';
import type { PacketRow, PcapRecord, UserProfile } from '../types';

export function PcapWiresharkPage({
  user,
  initialPcapId,
  highlightPacketNos,
  onNotify,
}: {
  user: UserProfile;
  initialPcapId?: string;
  highlightPacketNos?: number[];
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const highlightedSet = new Set(highlightPacketNos || []);
  const [pcaps, setPcaps] = useState<PcapRecord[]>([]);
  const [selectedId, setSelectedId] = useState(initialPcapId || '');
  const [displayFilter, setDisplayFilter] = useState('');
  const [packets, setPackets] = useState<PacketRow[]>([]);
  const [selectedPkt, setSelectedPkt] = useState<PacketRow | null>(null);
  const [scenario, setScenario] = useState('http_sqli_attack');
  const [activePcap, setActivePcap] = useState<PcapRecord | null>(null);

  async function loadPcaps(preferId?: string) {
    try {
      const res = await apiRequest('/api/pcap');
      setPcaps(res.pcaps);
      const idToUse = preferId || selectedId || res.pcaps[0]?.pcap_id || '';
      if (idToUse) {
        setSelectedId(idToUse);
        await loadPackets(idToUse, displayFilter);
      }
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function loadPackets(pcapId: string, flt: string) {
    if (!pcapId) return;
    try {
      const q = flt ? `?display_filter=${encodeURIComponent(flt)}` : '';
      const res = await apiRequest(`/api/pcap/${pcapId}/packets${q}`);
      setPackets(res.packets);
      setActivePcap(res.pcap);
      const firstMatch =
        highlightPacketNos && highlightPacketNos.length > 0
          ? res.packets.find((p: PacketRow) => highlightPacketNos.includes(p.no))
          : null;
      setSelectedPkt(firstMatch || res.packets[0] || null);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    loadPcaps(initialPcapId);
  }, [initialPcapId, highlightPacketNos]);

  async function generate() {
    try {
      const res = await apiRequest('/api/pcap/generate', {
        method: 'POST',
        body: JSON.stringify({ scenario }),
      });
      onNotify(`Generated capture ${res.pcap.filename}.`, 'success');
      await loadPcaps(res.pcap.pcap_id);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  async function uploadFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await apiRequest('/api/pcap/upload', { method: 'POST', body: fd });
      onNotify(`Uploaded ${res.pcap.filename} (${res.pcap.packet_count} pkts).`, 'success');
      await loadPcaps(res.pcap.pcap_id);
    } catch (err: any) {
      onNotify(err.message, 'error');
    }
    e.target.value = '';
  }

  async function archiveS3() {
    if (!selectedId) return;
    try {
      const res = await apiRequest(`/api/pcap/${selectedId}/archive-s3`, { method: 'POST' });
      onNotify(`Archived encrypted to S3: ${res.s3_object.object_key}`, 'success');
      loadPcaps(selectedId);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  const protoColor: Record<string, string> = {
    HTTP: 'text-emerald-300',
    DNS: 'text-sky-300',
    SSH: 'text-amber-300',
    TCP: 'text-slate-300',
    UDP: 'text-cyan-300',
    ICMP: 'text-rose-300',
    'TLSv1.3': 'text-indigo-300',
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Wireshark / PCAP Dissector</h1>
          <p className="text-xs text-slate-400 mt-1">
            Inspect classic libpcap frames with protocol trees, hex/ASCII dumps, display filters, .pcap download &amp; S3 WORM archival.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select className="input-field" value={scenario} onChange={(e) => setScenario(e.target.value)}>
            <option value="http_sqli_attack">HTTP SQLi + Meterpreter</option>
            <option value="port_scan_syn">Nmap SYN Sweep</option>
            <option value="dns_tunneling">DNS Tunneling Exfil</option>
            <option value="ssh_bruteforce">SSH Brute Force</option>
            <option value="tls_normal_traffic">Benign TLSv1.3</option>
          </select>
          <button disabled={user.role === 'auditor'} onClick={generate} className="btn-primary flex items-center gap-1.5">
            <Plus className="w-3.5 h-3.5" /> Generate PCAP
          </button>
          <label className={`btn-secondary flex items-center gap-1.5 ${user.role === 'auditor' ? 'opacity-50 pointer-events-none' : ''}`}>
            <Upload className="w-3.5 h-3.5" /> Upload .pcap / .pcapng
            <input type="file" accept=".pcap,.pcapng" className="hidden" onChange={uploadFile} />
          </label>
        </div>
      </div>

      <div className="panel p-4 flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2">
          <Network className="w-4 h-4 text-cyan-400" />
          <select
            className="input-field"
            value={selectedId}
            onChange={(e) => {
              setSelectedId(e.target.value);
              loadPackets(e.target.value, displayFilter);
            }}
          >
            {pcaps.map((p) => (
              <option key={p.pcap_id} value={p.pcap_id}>
                {p.filename} ({p.packet_count} pkts · {p.size_bytes}B)
              </option>
            ))}
          </select>
        </div>
        <div className="flex-1 min-w-[220px] flex items-center gap-2">
          <Filter className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            className="input-field w-full font-mono text-xs"
            placeholder="Filter: http | dns | tcp | ip==10.10.0.99 | port==80"
            value={displayFilter}
            onChange={(e) => setDisplayFilter(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadPackets(selectedId, displayFilter)}
          />
          <button onClick={() => loadPackets(selectedId, displayFilter)} className="btn-secondary">
            Apply
          </button>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => downloadWithAuth(`/api/pcap/${selectedId}/download`, activePcap?.filename || 'capture.pcap')}
            className="btn-secondary flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Open in Wireshark (.pcap)
          </button>
          <button
            disabled={user.role === 'auditor' || !selectedId}
            onClick={archiveS3}
            className="btn-secondary flex items-center gap-1.5"
          >
            <Archive className="w-3.5 h-3.5 text-emerald-400" /> Archive S3
          </button>
        </div>
      </div>

      {highlightPacketNos && highlightPacketNos.length > 0 && (
        <div className="bg-amber-500/10 border border-amber-500/35 text-amber-200 rounded-lg px-4 py-2 text-xs font-medium">
          Pivoted from IDS Alert — Highlighting matched packet(s):{' '}
          <span className="font-mono font-bold">{highlightPacketNos.join(', ')}</span>
        </div>
      )}

      <div className="panel p-3 overflow-x-auto max-h-72 overflow-y-auto">
        <table className="w-full text-xs font-mono">
          <thead className="text-slate-400 border-b border-slate-800 sticky top-0 bg-[#0d1424]">
            <tr>
              <th className="text-left py-1.5 pr-3">No.</th>
              <th className="text-left py-1.5 pr-3">Time</th>
              <th className="text-left py-1.5 pr-3">Source</th>
              <th className="text-left py-1.5 pr-3">Destination</th>
              <th className="text-left py-1.5 pr-3">Protocol</th>
              <th className="text-left py-1.5 pr-3">Len</th>
              <th className="text-left py-1.5">Info</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {packets.map((p) => {
              const isHighlighted = highlightedSet.has(p.no);
              return (
                <tr
                  key={p.no}
                  onClick={() => setSelectedPkt(p)}
                  className={`cursor-pointer ${
                    selectedPkt?.no === p.no
                      ? 'bg-cyan-500/20'
                      : isHighlighted
                      ? 'bg-amber-500/12 hover:bg-amber-500/20'
                      : 'hover:bg-slate-800/40'
                  }`}
                >
                  <td className="py-1.5 pr-3 text-slate-400">
                    {p.no}
                    {isHighlighted && (
                      <span className="ml-1.5 px-1 py-0.5 rounded text-[9px] font-bold bg-rose-500/25 text-rose-300 border border-rose-500/40">
                        IDS
                      </span>
                    )}
                  </td>
                  <td className="py-1.5 pr-3 text-slate-400">{p.relative_time.toFixed(4)}</td>
                  <td className="py-1.5 pr-3 text-slate-200">{p.src_ip}</td>
                  <td className="py-1.5 pr-3 text-slate-200">{p.dst_ip}</td>
                  <td className={`py-1.5 pr-3 font-semibold ${protoColor[p.protocol] || 'text-slate-300'}`}>{p.protocol}</td>
                  <td className="py-1.5 pr-3 text-slate-400">{p.length}</td>
                  <td className="py-1.5 text-slate-300 truncate max-w-md">{p.info}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selectedPkt && (
        <div className="grid lg:grid-cols-2 gap-5">
          <div className="panel p-4">
            <h3 className="text-xs uppercase font-semibold text-slate-400 mb-3">
              Packet #{selectedPkt.no} Protocol Dissection Tree
            </h3>
            <div className="space-y-2.5">
              {selectedPkt.layers.map((layer, idx) => (
                <div key={idx} className="bg-slate-900/75 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs font-semibold text-cyan-300 mb-1.5">{layer.name}</div>
                  <div className="space-y-1 text-[11px] font-mono">
                    {Object.entries(layer.fields).map(([k, v]) => (
                      <div key={k} className="flex gap-2">
                        <span className="text-slate-500 shrink-0">{k}:</span>
                        <span className="text-slate-200 break-all">{String(v)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="panel p-4">
            <h3 className="text-xs uppercase font-semibold text-slate-400 mb-3">
              Raw Frame Hex &amp; ASCII Dump ({selectedPkt.length} bytes)
            </h3>
            <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded-lg p-3 overflow-x-auto text-emerald-200/90 leading-relaxed">
              {selectedPkt.hex_dump.join('\n')}
            </pre>
            {activePcap?.s3_key && (
              <div className="mt-3 text-[11px] text-emerald-300 bg-emerald-500/10 border border-emerald-500/30 rounded p-2 font-mono">
                Sealed in S3 Evidence Locker: {activePcap.s3_key}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
