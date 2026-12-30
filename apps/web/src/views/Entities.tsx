import { useState } from 'react';
import { api } from '../api';
import { fmtTime } from '../useApi';

export default function Entities() {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<any[]>([]);
  const [searched, setSearched] = useState(false);
  const [sel, setSel] = useState<any | null>(null);
  const [graph, setGraph] = useState<any | null>(null);
  const [pathTo, setPathTo] = useState('');
  const [path, setPath] = useState<any | null>(null);

  const search = async () => {
    if (!query.trim()) return;
    const r = await api<{ entities: any[] }>(`/entities/search?q=${encodeURIComponent(query)}`);
    setResults(r.entities);
    setSearched(true);
    setSel(null);
    setGraph(null);
    setPath(null);
  };

  const open = async (id: string) => {
    const [c, g] = await Promise.all([
      api<{ entity: any; events: any[]; alerts: any[]; incidents: any[]; indicators: any[] }>(`/entities/${id}/context`),
      api<{ graph: any }>(`/entities/${id}/graph`),
    ]);
    setSel(c);
    setGraph(g.graph);
    setPath(null);
  };

  const findPath = async () => {
    if (!sel || !pathTo.trim()) return;
    const r = await api<{ path: any; message?: string }>(`/entities/${sel.entity.id}/path/${encodeURIComponent(pathTo)}`);
    setPath(r.path);
  };

  const svg = graph ? (() => {
    const nodes = graph.nodes ?? [];
    const edges = graph.edges ?? [];
    const width = Math.max(400, nodes.length * 90 + 80);
    const scale = (i: number) => 60 + i * 90;
    return (
      <svg width={width} height={160}>
        {edges.map((e: any, i: number) => {
          const si = nodes.findIndex((n: any) => n.id === e.from);
          const ti = nodes.findIndex((n: any) => n.id === e.to);
          if (si < 0 || ti < 0) return null;
          return <line key={i} x1={scale(si)} y1={40} x2={scale(ti)} y2={120} className="graph-line" />;
        })}
        {nodes.map((n: any, i: number) => (
          <g key={n.id}>
            <rect x={scale(i) - 36} y={20} width={72} height={40} rx={6} className="graph-node" />
            <text x={scale(i)} y={44} textAnchor="middle" className="graph-text">{n.value ?? n.id}</text>
            <text x={scale(i)} y={58} textAnchor="middle" className="graph-sub">{n.type}</text>
          </g>
        ))}
      </svg>
    );
  })() : null;

  return (
    <div className="stack">
      <div className="toolbar"><h2>Entities &amp; graph</h2></div>
      <section className="panel">
        <div className="inline-form">
          <input value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && search()} placeholder="Search entity (IP, host, user, hash)…" />
          <button className="btn primary" onClick={search}>Search</button>
        </div>
        <table className="table">
          <thead><tr><th>Type</th><th>Value</th><th>Risk</th><th>First seen</th></tr></thead>
          <tbody>
            {results.map((e) => (
              <tr key={e.id} className={sel?.entity?.id === e.id ? 'row-active' : ''} onClick={() => open(e.id)} style={{ cursor: 'pointer' }}>
                <td className="small">{e.type}</td>
                <td className="mono">{e.value}</td>
                <td>{Math.round((e.riskScore ?? 0) * 100)}%</td>
                <td className="small">{fmtTime(e.firstSeen)}</td>
              </tr>
            ))}
            {searched && !results.length && <tr><td colSpan={4} className="empty">No entities match "{query}"</td></tr>}
            {!searched && <tr><td colSpan={4} className="empty">Search for an IP, hostname, user or hash to open its entity context and relationship graph</td></tr>}
          </tbody>
        </table>
      </section>

      {sel && (
        <section className="panel">
          <h3 className="mono">{sel.entity.value}</h3>
          <span className="badge badge-gray">{sel.entity.type}</span>
          <div className="kpis">
            <div className="kpi"><span className="kpi-v">{sel.events?.length ?? 0}</span><span className="kpi-l">events</span></div>
            <div className="kpi"><span className="kpi-v">{sel.alerts?.length ?? 0}</span><span className="kpi-l">alerts</span></div>
            <div className="kpi"><span className="kpi-v">{sel.incidents?.length ?? 0}</span><span className="kpi-l">incidents</span></div>
            <div className="kpi"><span className="kpi-v">{sel.indicators?.length ?? 0}</span><span className="kpi-l">IoC hits</span></div>
          </div>

          <div className="inline-form">
            <input value={pathTo} onChange={(e) => setPathTo(e.target.value)} placeholder="Find path to another entity value…" />
            <button className="btn primary" onClick={findPath}>Find path</button>
          </div>
          {path && <div className="path">{(path.nodes ?? []).map((n: any) => n.value ?? n.id).join('  →  ')}</div>}

          {svg && <div className="graph">{svg}</div>}

          <h4>Events</h4>
          <ul className="feed">
            {(sel.events ?? []).slice(0, 8).map((ev: any) => (
              <li key={ev.id} className="feed-item">
                <span className="badge badge-gray">{ev.eventType ?? ev.type}</span>
                <span className="small">{ev.summary ?? ''}</span>
                <span className="feed-sub">{fmtTime(ev.timestamp)}</span>
              </li>
            ))}
            {(sel.events ?? []).length === 0 && <li className="meta">No events</li>}
          </ul>
          <h4>Alerts</h4>
          <ul className="feed">
            {(sel.alerts ?? []).map((a: any) => (
              <li key={a.id} className="feed-item">
                <span className={`badge badge-${(a.severity ?? 'info').toLowerCase()}`}>{a.severity}</span>
                <span>{a.title}</span>
              </li>
            ))}
            {(sel.alerts ?? []).length === 0 && <li className="meta">None</li>}
          </ul>
          <h4>Indicators</h4>
          <ul className="feed">
            {(sel.indicators ?? []).map((i: any) => (
              <li key={i.id} className="feed-item">
                <span className="mono small">{i.type}</span>
                <span className="mono">{i.value}</span>
              </li>
            ))}
            {(sel.indicators ?? []).length === 0 && <li className="meta">None</li>}
          </ul>
        </section>
      )}
    </div>
  );
}
