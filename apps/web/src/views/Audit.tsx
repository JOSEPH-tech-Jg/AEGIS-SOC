import { useState } from 'react';
import { useApi, fmtTime } from '../useApi';

export default function Audit() {
  const [limit, setLimit] = useState(100);
  const [actionFilter, setActionFilter] = useState('');
  const [userFilter, setUserFilter] = useState('');
  const { data, loading } = useApi<{ audit: any[] }>(`/audit?limit=${limit}`, [limit]);
  const entries = (data?.audit ?? []).filter((e) =>
    (!actionFilter || String(e.action ?? '').toLowerCase().includes(actionFilter.toLowerCase())) &&
    (!userFilter || String(e.userId ?? '').toLowerCase().includes(userFilter.toLowerCase())),
  );

  return (
    <div className="stack">
      <div className="toolbar"><h2>Audit log</h2></div>
      <section className="panel">
        <div className="inline-form">
          <input value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} placeholder="Filter by action…" />
          <input value={userFilter} onChange={(e) => setUserFilter(e.target.value)} placeholder="Filter by userId…" />
          <select className="select" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            {[50, 100, 250, 500].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        {loading && !entries.length ? <div className="empty">Loading…</div> : !entries.length ? <div className="empty">No audit entries</div> : (
          <table className="table">
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th>Detail</th></tr></thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.id}>
                  <td className="small">{fmtTime(e.timestamp ?? e.createdAt)}</td>
                  <td className="mono small">{e.userId?.slice(0, 8) ?? 'system'}</td>
                  <td className="mono">{e.action}</td>
                  <td className="mono small">{e.targetType ?? '—'}:{e.targetId?.slice(0, 8) ?? ''}</td>
                  <td><span className={`badge ${e.result === 'FAILED' || e.success === false ? 'badge-red' : 'badge-green'}`}>{e.result ?? (e.success ? 'SUCCESS' : 'FAILED')}</span></td>
                  <td className="mono small">{e.metadata ? JSON.stringify(e.metadata).slice(0, 80) : e.reason ? String(e.reason).slice(0, 80) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
