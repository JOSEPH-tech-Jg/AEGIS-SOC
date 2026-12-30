import { Link } from 'react-router-dom';
import { BarChart, Bar, XAxis, YAxis, ResponsiveContainer, Cell, Tooltip } from 'recharts';
import { useDashboardStats, fmtAgo, sevClass } from '../useApi';
import { useApi } from '../useApi';

export default function Dashboard() {
  const { stats } = useDashboardStats();
  const { data: incidents } = useApi<{ incidents: any[] }>('/incidents?limit=8');
  const { data: alerts } = useApi<{ alerts: any[] }>('/alerts?limit=6');

  const byRisk = stats ? Object.entries(stats.incidents.byRisk).sort((a, b) => b[1] - a[1]) : [];
  const stages = stats ? Object.entries(stats.mitreStages).sort((a, b) => b[1] - a[1]).slice(0, 8) : [];

  return (
    <div className="stack">
      <div className="kpi-grid">
        <Kpi label="Open incidents" value={stats?.incidents.total ?? '—'} sub={`critical ${stats?.incidents.byRisk.CRITICAL ?? 0} / high ${stats?.incidents.byRisk.HIGH ?? 0}`} tone="red" />
        <Kpi label="Open alerts" value={stats?.alerts.open ?? '—'} sub={`${stats?.alerts.total ?? 0} total`} tone="amber" />
        <Kpi label="Events ingested" value={stats?.events.total ?? '—'} sub={`${stats?.events.pending ?? 0} pending analysis`} tone="blue" />
        <Kpi label="Entities tracked" value={stats?.entities.total ?? '—'} sub={`${stats?.indicators.total ?? 0} indicators`} tone="green" />
      </div>

      <div className="grid2">
        <section className="panel">
          <h3>Incidents by risk level</h3>
          {byRisk.length ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={byRisk.map(([k, v]) => ({ name: k, value: v }))}>
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#8ba3c7' }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#8ba3c7' }} axisLine={false} tickLine={false} width={30} />
                <Tooltip cursor={{ fill: 'rgba(255,255,255,0.04)' }} contentStyle={tooltipStyle} />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {byRisk.map(([k]) => <Cell key={k} fill={riskColor(k)} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty text="No incidents yet" />}
        </section>

        <section className="panel">
          <h3>Attack stages observed (evidence)</h3>
          {stages.length ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={stages.map(([k, v]) => ({ name: k.replace(/_/g, ' '), value: v }))} layout="vertical">
                <XAxis type="number" tick={{ fontSize: 11, fill: '#8ba3c7' }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" width={130} tick={{ fontSize: 10, fill: '#8ba3c7' }} axisLine={false} tickLine={false} />
                <Tooltip cursor={{ fill: 'rgba(255,255,255,0.04)' }} contentStyle={tooltipStyle} />
                <Bar dataKey="value" fill="#4d7cfe" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty text="No attack stages yet" />}
        </section>
      </div>

      <div className="grid2">
        <section className="panel">
          <div className="panel-head">
            <h3>Recent incidents</h3>
            <Link to="/incidents" className="link">View all →</Link>
          </div>
          {incidents?.incidents.length ? (
            <table className="table">
              <thead><tr><th>Title</th><th>Risk</th><th>Stage</th><th>Age</th></tr></thead>
              <tbody>
                {incidents.incidents.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`} className="link">{i.title}</Link></td>
                    <td><span className={`badge badge-${riskClass(i.riskLevel)}`}>{i.riskLevel}</span></td>
                    <td className="mono">{i.attackChain?.map((n: any) => n.stage).join(' → ') || '—'}</td>
                    <td>{fmtAgo(i.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty text="No incidents yet — start the simulated collector" />}
        </section>

        <section className="panel">
          <div className="panel-head">
            <h3>Recent alerts</h3>
            <Link to="/alerts" className="link">View all →</Link>
          </div>
          {alerts?.alerts.length ? (
            <ul className="feed">
              {alerts.alerts.map((a) => (
                <li key={a.id} className="feed-item">
                  <span className={`badge badge-${sevClass(a.severity)}`}>{a.severity}</span>
                  <div>
                    <div className="feed-title">{a.title}</div>
                    <div className="feed-sub">{a.detectionName} · risk {a.riskScore} · {fmtAgo(a.timestamp)}</div>
                  </div>
                </li>
              ))}
            </ul>
          ) : <Empty text="No alerts yet" />}
        </section>
      </div>
    </div>
  );
}

function Kpi({ label, value, sub, tone }: { label: string; value: string | number; sub: string; tone: string }) {
  return (
    <div className="kpi">
      <div className="kpi-label">{label}</div>
      <div className={`kpi-value tone-${tone}`}>{value}</div>
      <div className="kpi-sub">{sub}</div>
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>;
}

function riskColor(level: string): string {
  return { CRITICAL: '#ff3b5c', HIGH: '#ff9f43', MEDIUM: '#ffc53d', LOW: '#3dd68c', INFORMATIONAL: '#5b7ba6' }[level] ?? '#5b7ba6';
}
const tooltipStyle = { background: '#0d1b2e', border: '1px solid #1f3550', color: '#cfe0f5', fontSize: 12 };
const riskClass = (l: string) => (l ?? 'INFORMATIONAL').toLowerCase();
