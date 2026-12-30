import { useState } from 'react';
import { api } from '../api';
import { useApi, fmtTime } from '../useApi';

export default function ThreatIntel() {
  const { data, loading, refresh } = useApi<{ indicators: any[] }>('/indicators');
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [type, setType] = useState('ipv4');
  const [value, setValue] = useState('');
  const [confidence, setConfidence] = useState('0.9');
  const [classification, setClassification] = useState('malicious');
  const [stix, setStix] = useState('');
  const inds = data?.indicators ?? [];

  const add = async () => {
    setMsg(null);
    if (!value.trim()) return;
    try {
      await api('/indicators', { method: 'POST', body: { type, value: value.trim(), confidence: Number(confidence), classification, source: 'manual', description: 'Manually added from Command Center', tags: ['manual'] } });
      setMsg({ ok: true, text: `Indicator ${value} added` });
      setValue('');
      refresh();
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
  };

  const importStix = async () => {
    setMsg(null);
    if (!stix.trim()) return;
    try {
      const r = await api<{ imported: number }>('/indicators/stix', { method: 'POST', body: { bundle: JSON.parse(stix) } });
      setMsg({ ok: true, text: `Imported ${r.imported} indicator(s)` });
      setStix('');
      refresh();
    } catch (e) { setMsg({ ok: false, text: `STIX import: ${(e as Error).message}` }); }
  };

  return (
    <div className="stack">
      <div className="toolbar"><h2>Threat intelligence</h2></div>
      {msg && <div className={`banner ${msg.ok ? 'ok' : 'err'}`}>{msg.text}</div>}

      <div className="grid2">
        <section className="panel">
          <h3>Add indicator</h3>
          <div className="form-grid">
            <label className="field"><span>Type</span>
              <select value={type} onChange={(e) => setType(e.target.value)}>
                {['ipv4', 'ipv6', 'domain', 'url', 'email', 'file:hash:sha256', 'file:hash:md5', 'file:name', 'host'].map((t) => <option key={t}>{t}</option>)}
              </select>
            </label>
            <label className="field"><span>Value</span><input value={value} onChange={(e) => setValue(e.target.value)} placeholder="e.g. 185.220.101.4" /></label>
            <label className="field"><span>Confidence (0-1)</span><input type="number" step="0.05" min="0" max="1" value={confidence} onChange={(e) => setConfidence(e.target.value)} /></label>
            <label className="field"><span>Classification</span>
              <select value={classification} onChange={(e) => setClassification(e.target.value)}>{['malicious', 'suspicious', 'unknown'].map((c) => <option key={c}>{c}</option>)}</select>
            </label>
          </div>
          <button className="btn primary" onClick={add}>Add to watchlist</button>
        </section>

        <section className="panel">
          <h3>STIX 2.1 bundle import</h3>
          <textarea rows={6} className="mono" placeholder='{"type":"bundle","objects":[...]}' value={stix} onChange={(e) => setStix(e.target.value)} />
          <button className="btn primary" onClick={importStix}>Import STIX bundle</button>
        </section>
      </div>

      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Type</th><th>Value</th><th>Confidence</th><th>Classification</th><th>Source</th><th>TTP</th><th>First seen</th></tr></thead>
          <tbody>
            {inds.map((i) => (
              <tr key={i.id}>
                <td className="mono small">{i.type}</td>
                <td className="mono">{i.value}</td>
                <td>{Math.round(i.confidence * 100)}%</td>
                <td><span className={`badge ${i.classification === 'malicious' ? 'badge-red' : i.classification === 'suspicious' ? 'badge-amber' : 'badge-gray'}`}>{i.classification}</span></td>
                <td className="mono small">{i.source}</td>
                <td className="mono small">{i.ttp ?? '—'}</td>
                <td className="small">{fmtTime(i.firstSeen)}</td>
              </tr>
            ))}
            {!loading && !inds.length && <tr><td colSpan={7} className="empty">No indicators</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
