import { useState } from 'react';
import { useApi, fmtTime, sevClass } from '../useApi';

export default function Events() {
  const [q, setQ] = useState('');
  const [eventType, setEventType] = useState('');
  const { data, loading, refresh } = useApi<{ events: any[] }>(`/events${q ? `?q=${encodeURIComponent(q)}` : ''}${eventType ? `${q ? '&' : '?'}eventType=${encodeURIComponent(eventType)}` : ''}`, [q, eventType]);
  const events = data?.events ?? [];

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>Raw events</h2>
        <input className="input grow" placeholder="Search raw event contents…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button className="btn ghost" onClick={refresh}>Refresh</button>
      </div>
      <div className="hint">Searches the preserved raw event payload (evidence-grounded; nothing is dropped at ingest).</div>
      {loading && !events.length ? <div className="empty">Loading…</div> : !events.length ? <div className="empty">No matching events</div> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Time</th><th>Event type</th><th>Source</th><th>User</th><th>Process</th><th>Network</th><th>Severity</th></tr></thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.id}>
                  <td className="mono small">{fmtTime(e.timestamp)}</td>
                  <td className="mono small">{e.eventType}</td>
                  <td className="mono small">{e.source}</td>
                  <td>{e.user?.name ?? '—'}</td>
                  <td className="mono small">{e.process?.name ?? '—'}</td>
                  <td className="mono small">{(e.network?.srcIp ?? '') + (e.network?.dstIp ? ` → ${e.network.dstIp}` : '') || (e.network?.dnsQuery ?? '—')}</td>
                  <td><span className={`badge badge-${sevClass(e.severity)}`}>{e.severity}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
