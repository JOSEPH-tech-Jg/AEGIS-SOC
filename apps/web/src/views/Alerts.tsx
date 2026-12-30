import { useState } from 'react';
import { useApi, fmtAgo, sevClass } from '../useApi';

export default function Alerts() {
  const [status, setStatus] = useState('');
  const { data, loading, refresh } = useApi<{ alerts: any[] }>(`/alerts${status ? `?status=${status}` : ''}`, [status]);
  const alerts = data?.alerts ?? [];

  const update = async (id: string, s: string) => {
    await fetch(`/api/alerts/${id}`, { method: 'PATCH', headers: { 'content-type': 'application/json', authorization: `Bearer ${localStorage.getItem('aegis_token')}` }, body: JSON.stringify({ status: s }) });
    refresh();
  };

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>Alerts</h2>
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All</option>
          {['NEW', 'TRIAGING', 'INVESTIGATING', 'RESOLVED', 'SUPPRESSED', 'FALSE_POSITIVE'].map((s) => <option key={s}>{s}</option>)}
        </select>
        <button className="btn ghost" onClick={refresh}>Refresh</button>
      </div>
      {loading && !alerts.length ? <div className="empty">Loading…</div> : !alerts.length ? <div className="empty">No alerts</div> : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Severity</th><th>Detection</th><th>Title</th><th>Risk</th><th>Entity</th><th>Age</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id}>
                  <td><span className={`badge badge-${sevClass(a.severity)}`}>{a.severity}</span></td>
                  <td className="mono small">{a.detectionName}</td>
                  <td className="small">{a.title}</td>
                  <td>{a.riskScore}</td>
                  <td className="mono small">{a.entityValue ?? '—'}</td>
                  <td className="small">{fmtAgo(a.timestamp)}</td>
                  <td>{a.status}</td>
                  <td>
                    <select className="select small" value={a.status} onChange={(e) => update(a.id, e.target.value)}>
                      {['NEW', 'TRIAGING', 'INVESTIGATING', 'RESOLVED', 'SUPPRESSED', 'FALSE_POSITIVE'].map((s) => <option key={s}>{s}</option>)}
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
