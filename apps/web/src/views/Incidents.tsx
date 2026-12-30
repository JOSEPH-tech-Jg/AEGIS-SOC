import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useApi, fmtAgo, riskClass } from '../useApi';

export default function Incidents() {
  const [status, setStatus] = useState('');
  const { data, loading, refresh } = useApi<{ incidents: any[] }>(`/incidents${status ? `?status=${status}` : ''}`, [status]);
  const incidents = data?.incidents ?? [];

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>Incidents</h2>
        <select value={status} onChange={(e) => setStatus(e.target.value)} className="select">
          <option value="">All statuses</option>
          {['NEW', 'TRIAGING', 'INVESTIGATING', 'CONTAINMENT', 'ERADICATION', 'RECOVERY', 'MONITORING', 'CLOSED'].map((s) => <option key={s}>{s}</option>)}
        </select>
        <button className="btn ghost" onClick={refresh}>Refresh</button>
      </div>
      {loading && !incidents.length ? <div className="empty">Loading…</div> : !incidents.length ? <div className="empty">No incidents</div> : (
        <table className="table">
          <thead><tr><th>Title</th><th>Severity</th><th>Risk</th><th>Conf</th><th>Status</th><th>Attack chain</th><th>Created</th></tr></thead>
          <tbody>
            {incidents.map((i) => (
              <tr key={i.id}>
                <td><Link to={`/incidents/${i.id}`} className="link">{i.title}</Link></td>
                <td><span className={`badge badge-${sevClass(i.severity)}`}>{i.severity}</span></td>
                <td><span className={`badge badge-${riskClass(i.riskLevel)}`}>{i.riskLevel} · {i.riskScore}</span></td>
                <td>{i.confidence}%</td>
                <td>{i.status}</td>
                <td className="mono small">{i.attackChain?.map((n: any) => n.stage).join(' → ') || '—'}</td>
                <td>{fmtAgo(i.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
function sevClass(s: string) { return (s ?? 'INFO').toLowerCase(); }
