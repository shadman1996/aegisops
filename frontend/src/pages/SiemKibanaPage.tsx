import React, { useEffect, useState } from 'react';
import { Search, RefreshCw, BarChart3 } from 'lucide-react';
import { apiRequest } from '../api/client';
import { SeverityBadge } from '../components/Badges';

export function SiemKibanaPage({
  onNotify,
}: {
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
}) {
  const [query, setQuery] = useState('');
  const [source, setSource] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [events, setEvents] = useState<any[]>([]);
  const [aggs, setAggs] = useState<any>(null);
  const [selectedEvent, setSelectedEvent] = useState<any>(null);

  async function runSearch(q = query, src = source, sev = severity) {
    try {
      const params = new URLSearchParams();
      if (q) params.set('q', q);
      if (src !== 'all') params.set('source', src);
      if (sev !== 'all') params.set('severity', sev);
      const [sRes, aRes] = await Promise.all([
        apiRequest(`/api/siem/search?${params.toString()}`),
        apiRequest(`/api/siem/aggregations${q ? `?q=${encodeURIComponent(q)}` : ''}`),
      ]);
      setEvents(sRes.events);
      setAggs(aRes);
    } catch (e: any) {
      onNotify(e.message, 'error');
    }
  }

  useEffect(() => {
    runSearch();
  }, []);

  const maxHist = Math.max(1, ...(aggs?.histogram || []).map((h: any) => h.count));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Kibana-Style SIEM Log Explorer</h1>
          <p className="text-xs text-slate-400 mt-1">
            Query unified telemetry across Suricata, Snort, Sguil, Wireshark, Nmap, Metasploit, OpenSSL, Setkey &amp; AWS SOAR.
          </p>
        </div>
        <button onClick={() => runSearch()} className="btn-secondary flex items-center gap-1.5">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="panel p-4 flex flex-wrap gap-2 items-center">
        <div className="flex-1 min-w-[260px] relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            className="input-field w-full pl-9 font-mono text-xs"
            placeholder='KQL query: source:suricata severity:CRITICAL | sql | 10.10.0.99'
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && runSearch()}
          />
        </div>
        <select className="input-field" value={source} onChange={(e) => { setSource(e.target.value); runSearch(query, e.target.value, severity); }}>
          <option value="all">All Sources</option>
          {['suricata', 'snort', 'sguil', 'wireshark', 'nmap', 'metasploit', 'openssl', 'setkey', 'aws_soar'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select className="input-field" value={severity} onChange={(e) => { setSeverity(e.target.value); runSearch(query, source, e.target.value); }}>
          <option value="all">All Severities</option>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <button onClick={() => runSearch()} className="btn-primary">Search</button>
      </div>

      {aggs && (
        <div className="grid lg:grid-cols-3 gap-5">
          <div className="panel p-4 lg:col-span-2">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                <BarChart3 className="w-4 h-4 text-cyan-400" /> Event Volume Histogram ({aggs.total} hits)
              </h2>
            </div>
            <div className="h-32 flex items-end gap-2 pt-3 border-b border-slate-800 px-2">
              {(aggs.histogram || []).map((b: any) => (
                <div key={b.bucket} className="flex-1 flex flex-col items-center gap-1 min-w-[20px]">
                  <div className="text-[10px] text-cyan-300 font-mono">{b.count}</div>
                  <div
                    className="w-full max-w-[36px] bg-gradient-to-t from-cyan-600 to-cyan-400 rounded-t"
                    style={{ height: `${Math.max(8, (b.count / maxHist) * 80)}px` }}
                  />
                  <div className="text-[10px] text-slate-500 font-mono">{b.bucket}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="panel p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase text-slate-400">Events by Source</h2>
            <div className="space-y-1.5 text-xs">
              {(aggs.by_source || []).map((s: any) => (
                <button
                  key={s.key}
                  onClick={() => { setSource(s.key); runSearch(query, s.key, severity); }}
                  className="w-full flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/70 hover:bg-slate-800 cursor-pointer"
                >
                  <span className="font-mono text-slate-200">{s.key}</span>
                  <span className="text-cyan-300 font-mono font-bold">{s.count}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="grid lg:grid-cols-3 gap-5">
        <div className="panel p-4 lg:col-span-2 overflow-x-auto max-h-[420px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="text-slate-400 border-b border-slate-800 sticky top-0 bg-[#0d1424]">
              <tr>
                <th className="text-left py-2 pr-2">Time (UTC)</th>
                <th className="text-left py-2 pr-2">Source</th>
                <th className="text-left py-2 pr-2">Severity</th>
                <th className="text-left py-2">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.map((ev) => (
                <tr
                  key={ev.event_id}
                  onClick={() => setSelectedEvent(ev)}
                  className={`cursor-pointer ${selectedEvent?.event_id === ev.event_id ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'}`}
                >
                  <td className="py-2 pr-2 font-mono text-slate-400 whitespace-nowrap">{ev.timestamp.slice(11, 19)}</td>
                  <td className="py-2 pr-2 font-mono text-cyan-300">{ev.source}</td>
                  <td className="py-2 pr-2"><SeverityBadge severity={ev.severity} /></td>
                  <td className="py-2 text-slate-200">{ev.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel p-4">
          <h3 className="text-xs uppercase font-semibold text-slate-400 mb-2">Raw Event Document (JSON)</h3>
          {selectedEvent ? (
            <pre className="text-[11px] font-mono bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto text-emerald-200 max-h-80">
              {JSON.stringify(selectedEvent, null, 2)}
            </pre>
          ) : (
            <div className="text-xs text-slate-500">Click any log entry to inspect its full JSON fields and metadata.</div>
          )}
        </div>
      </div>
    </div>
  );
}
