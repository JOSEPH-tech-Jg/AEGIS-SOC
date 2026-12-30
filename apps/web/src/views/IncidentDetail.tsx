import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useApi, fmtTime, fmtAgo, riskClass } from '../useApi';

const ACTION_TYPES = ['isolate_endpoint', 'block_ip', 'revoke_session', 'force_password_reset', 'disable_account', 'add_indicator_to_watchlist', 'collect_telemetry', 'create_firewall_rule', 'quarantine_file', 'notify_soc'];
const STATUSES = ['NEW', 'TRIAGING', 'INVESTIGATING', 'CONTAINMENT', 'ERADICATION', 'RECOVERY', 'MONITORING', 'CLOSED'];

export default function IncidentDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { data, loading, refresh } = useApi<Detail>(`/incidents/${id}/detail`, [id]);
  const [tab, setTab] = useState<'analysis' | 'evidence' | 'timeline' | 'actions' | 'graph'>('analysis');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [actionSel, setActionSel] = useState('isolate_endpoint');
  const [actionAuth, setActionAuth] = useState('');
  const [pbSel, setPbSel] = useState('');

  useEffect(() => { setMsg(null); }, [tab, id]);

  if (loading && !data) return <div className="empty">Loading incident…</div>;
  if (!data) return <div className="empty">Incident not found. <button className="btn ghost" onClick={() => nav('/incidents')}>Back</button></div>;

  const { incident, alerts, events, timeline, responseActions, approvals, aiAnalyses, cases, playbooks } = data;

  const patch = async (fields: Record<string, unknown>) => {
    try {
      await api(`/incidents/${id}`, { method: 'PATCH', body: fields });
      setMsg({ ok: true, text: 'Incident updated' });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };

  const addNote = async () => {
    if (!note.trim()) return;
    await api(`/incidents/${id}/timeline`, { method: 'POST', body: { title: note, kind: 'note' } });
    setNote('');
    refresh();
  };

  const runAction = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api<{ action: any; policy: string }>(`/incidents/${id}/actions`, {
        method: 'POST',
        body: { action: actionSel, targetValue: incident.entityValue, reason: `Manual action from UI (${new Date().toISOString()})`, authorization: actionAuth || undefined },
      });
      setMsg({ ok: true, text: `Action recorded: ${r.action.status} — policy: ${r.policy}${r.action.result ? ` (${r.action.result})` : ''}` });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const runPlaybook = async () => {
    if (!pbSel) return;
    setBusy(true);
    try {
      const r = await api<{ status: string }>(`/incidents/${id}/playbooks/${pbSel}/run`, { method: 'POST', body: {} });
      setMsg({ ok: true, text: `Playbook finished: ${r.status}` });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const decideApproval = async (a: any, decision: string) => {
    try {
      await api(`/approvals/${a.id}/decide`, { method: 'POST', body: { decision, rationale: `Decided from Command Center by SOC analyst` } });
      setMsg({ ok: true, text: `Approval ${decision.toLowerCase()} — approval ${a.reason}` });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };

  const analyze = async () => {
    setBusy(true);
    try {
      const r = await api<{ analysis: any }>(`/incidents/${id}/analyze`, { method: 'POST', body: {} });
      setMsg({ ok: true, text: `AI analysis complete (${r.analysis.provider}:${r.analysis.model}, grounding ${r.analysis.groundingStatus})` });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const lastAnalysis = aiAnalyses?.[0];

  return (
    <div className="stack">
      <button className="btn ghost back" onClick={() => nav('/incidents')}>← Incidents</button>
      <div className="incident-head">
        <div>
          <h2>{incident.title}</h2>
          <div className="meta mono">{incident.id} · created {fmtTime(incident.createdAt)} · entity {incident.entityType}:{incident.entityValue ?? '—'}</div>
        </div>
        <div className="incident-badges">
          <span className={`badge badge-${sevClass(incident.severity)}`}>{incident.severity}</span>
          <span className={`badge badge-${riskClass(incident.riskLevel)}`}>{incident.riskLevel} · {incident.riskScore}</span>
          <span className="badge badge-blue">{incident.confidence}% conf</span>
          <select className="select" value={incident.status} onChange={(e) => patch({ status: e.target.value })}>
            {STATUSES.map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
      </div>

      {msg && <div className={`banner ${msg.ok ? 'ok' : 'err'}`}>{msg.text}</div>}

      {incident.summary && <div className="panel"><p className="summary">{incident.summary}</p></div>}

      <div className="tabs">
        {(['analysis', 'evidence', 'timeline', 'actions', 'graph'] as const).map((t) => (
          <button key={t} className={`tab${tab === t ? ' active' : ''}`} onClick={() => setTab(t)}>{label(t)}</button>
        ))}
      </div>

      {tab === 'analysis' && <AnalysisPanel analysis={lastAnalysis} onAnalyze={analyze} busy={busy} />}
      {tab === 'evidence' && (
        <div className="stack">
          <section className="panel">
            <h3>Alerts ({alerts?.length ?? 0})</h3>
            {alerts?.length ? alerts.map((a) => (
              <div key={a.id} className="evidence-card">
                <div className="evidence-head">
                  <span className={`badge badge-${sevClass(a.severity)}`}>{a.severity}</span>
                  <strong>{a.title}</strong>
                  <span className="meta">risk {a.riskScore}</span>
                  <span className="meta">{fmtAgo(a.timestamp)}</span>
                </div>
                <div className="meta mono">{a.detectionName} · {a.id}</div>
                <details>
                  <summary>Why this alert? (risk contribution)</summary>
                  <ul className="why-list">
                    {a.why?.factors?.map((f: string, i: number) => <li key={i}>{f}</li>)}
                  </ul>
                </details>
              </div>
            )) : <Empty />}
          </section>
          <section className="panel">
            <h3>Raw evidence events ({events?.length ?? 0})</h3>
            {events?.length ? (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Time</th><th>Type</th><th>User</th><th>Process</th><th>Net</th><th>Sev</th></tr></thead>
                  <tbody>
                    {events.map((e) => (
                      <tr key={e.id}>
                        <td className="mono small">{fmtTime(e.timestamp)}</td>
                        <td>{e.eventType}</td>
                        <td>{e.user?.name ?? '—'}</td>
                        <td className="mono small">{e.process?.name ?? '—'}</td>
                        <td className="mono small">{(e.network?.srcIp ?? '') + (e.network?.dstIp ? ` → ${e.network.dstIp}` : '') || '—'}</td>
                        <td><span className={`badge badge-${sevClass(e.severity)}`}>{e.severity}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty />}
          </section>
        </div>
      )}

      {tab === 'timeline' && (
        <section className="panel">
          <h3>Timeline</h3>
          <div className="timeline">
            {timeline?.map((t) => (
              <div key={t.id} className="tl-item">
                <div className={`tl-dot kind-${t.kind}`} />
                <div className="tl-body">
                  <div className="tl-title">{t.title}</div>
                  {t.detail && <div className="meta">{t.detail}</div>}
                  <div className="meta mono">{fmtTime(t.timestamp)} · {t.kind}</div>
                </div>
              </div>
            ))}
            {!timeline?.length && <Empty />}
          </div>
          <div className="inline-form">
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add analyst note…" />
            <button className="btn primary" onClick={addNote}>Add note</button>
          </div>
        </section>
      )}

      {tab === 'actions' && (
        <div className="stack">
          <section className="panel">
            <h3>Recommended actions</h3>
            {lastAnalysis?.recommendations?.length ? (
              <ul className="rec-list">
                {lastAnalysis.recommendations.map((r: any) => (
                  <li key={r.id} className="rec-item">
                    <div className="rec-head">
                      <span className="rec-prio">#{r.priority}</span>
                      <strong>{r.action}</strong>
                      <span className={`badge badge-${riskClass(r.requiredAuthorization)}`}>{r.requiredAuthorization}</span>
                    </div>
                    <div className="meta">{r.reason}</div>
                    <div className="meta">Benefit: {r.expectedBenefit} · Risk: {r.risk} · Rollback: {r.rollbackPossibility}</div>
                  </li>
                ))}
              </ul>
            ) : <Empty text="Run an AI analysis to get recommendations" />}
          </section>

          <section className="panel">
            <h3>Execute response action</h3>
            <div className="inline-form">
              <select className="select" value={actionSel} onChange={(e) => setActionSel(e.target.value)}>
                {ACTION_TYPES.map((a) => <option key={a}>{a}</option>)}
              </select>
              <select className="select" value={actionAuth} onChange={(e) => setActionAuth(e.target.value)}>
                <option value="">No explicit auth (engine applies policy)</option>
                <option value="APPROVED_HIGH">APPROVED_HIGH</option>
                <option value="EXPLICIT_CRITICAL">EXPLICIT_CRITICAL</option>
              </select>
              <button className="btn danger" disabled={busy} onClick={runAction}>Execute</button>
            </div>
            <div className="hint">High-risk actions require approval; CRITICAL actions require explicit authorization. The response engine hard-gates execution.</div>
          </section>

          <section className="panel">
            <h3>Run playbook</h3>
            <div className="inline-form">
              <select className="select" value={pbSel} onChange={(e) => setPbSel(e.target.value)}>
                <option value="">Select playbook…</option>
                {(playbooks ?? []).map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
              <button className="btn primary" disabled={busy || !pbSel} onClick={runPlaybook}>Run</button>
            </div>
          </section>

          <section className="panel">
            <h3>Response actions ({responseActions?.length ?? 0})</h3>
            {responseActions?.length ? (
              <table className="table">
                <thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Auth</th><th>Reason</th><th>Time</th></tr></thead>
                <tbody>
                  {responseActions.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.action}</td>
                      <td>{a.targetValue ?? '—'}</td>
                      <td><span className={`badge badge-${a.status === 'FAILED' ? 'red' : a.status === 'PENDING' ? 'amber' : 'green'}`}>{a.status}</span></td>
                      <td className="mono small">{a.authorization ?? '—'}</td>
                      <td className="small">{a.reason ?? '—'}</td>
                      <td className="small">{fmtTime(a.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty text="No response actions yet" />}
          </section>

          <section className="panel">
            <h3>Pending approvals ({approvals?.filter((a) => a.status === 'PENDING').length ?? 0})</h3>
            {approvals?.filter((a) => a.status === 'PENDING').length ? (
              <ul className="approval-list">
                {approvals.filter((a) => a.status === 'PENDING').map((a) => (
                  <li key={a.id} className="approval-item">
                    <div>
                      <div className="rec-head"><strong>{a.reason}</strong> <span className={`badge badge-${riskClass(a.risk)}`}>{a.risk}</span></div>
                      <div className="meta mono">requested by {a.requestedBy} · {fmtAgo(a.requestedAt)}</div>
                      {a.actionId && <div className="meta">Links to blocked response action {a.actionId}</div>}
                    </div>
                    <div className="btn-row">
                      <button className="btn primary" onClick={() => decideApproval(a, 'APPROVED')}>Approve</button>
                      <button className="btn danger" onClick={() => decideApproval(a, 'DENIED')}>Deny</button>
                      <button className="btn ghost" onClick={() => decideApproval(a, 'MORE_EVIDENCE')}>More evidence</button>
                    </div>
                  </li>
                ))}
              </ul>
            ) : <Empty text="No pending approvals" />}
          </section>
        </div>
      )}

      {tab === 'graph' && <GraphPanel incidentId={id!} />}

      <div className="panel-foot">
        <span className="meta">Linked cases: {(cases ?? []).map((c: any) => c.title).join(', ') || 'none'}</span>
      </div>
    </div>
  );
}

function AnalysisPanel({ analysis, onAnalyze, busy }: { analysis: any; onAnalyze: () => void; busy: boolean }) {
  if (!analysis) {
    return (
      <section className="panel">
        <h3>AI analysis</h3>
        <Empty text="No analysis yet." />
        <button className="btn primary" onClick={onAnalyze} disabled={busy}>{busy ? 'Analyzing…' : 'Run AI analysis'}</button>
      </section>
    );
  }
  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head">
          <h3>AI analysis</h3>
          <button className="btn ghost" onClick={onAnalyze} disabled={busy}>Re-analyze</button>
        </div>
        <div className="meta mono">{analysis.provider}:{analysis.model} · {fmtTime(analysis.createdAt)}</div>
        <div className="badge-row">
          <span className={`badge ${analysis.groundingStatus === 'GROUNDED' ? 'badge-green' : analysis.groundingStatus === 'PARTIAL' ? 'badge-amber' : 'badge-red'}`}>{analysis.groundingStatus}</span>
          <span className="badge badge-blue">{analysis.confidence}% confidence</span>
          {analysis.insufficientEvidence && <span className="badge badge-amber">Insufficient evidence</span>}
        </div>
        <p className="assessment">{analysis.assessment}</p>
      </section>

      <section className="panel">
        <h3>Reasoning statements</h3>
        <ul className="stmt-list">
          {analysis.statements?.map((s: any, i: number) => (
            <li key={i} className={`stmt stmt-${(s.kind ?? '').toLowerCase()}`}>
              <span className="stmt-kind">{s.kind}</span>
              <span>{s.text}</span>
              <span className="stmt-conf">{s.confidence}%</span>
            </li>
          ))}
        </ul>
      </section>

      {analysis.missingEvidence?.length ? (
        <section className="panel">
          <h3>Missing evidence (gaps)</h3>
          <ul className="gap-list">{analysis.missingEvidence.map((g: string, i: number) => <li key={i}>{g}</li>)}</ul>
        </section>
      ) : null}

      <section className="panel">
        <h3>Evidence grounding ({analysis.evidence?.length ?? 0})</h3>
        {analysis.evidence?.length ? (
          <table className="table">
            <thead><tr><th>Kind</th><th>Summary</th><th>Confidence</th><th>Source</th></tr></thead>
            <tbody>
              {analysis.evidence.map((ev: any) => (
                <tr key={ev.id}>
                  <td className="mono small">{ev.kind}</td>
                  <td className="small">{ev.summary}</td>
                  <td>{ev.confidence ? `${Math.round(ev.confidence * 100)}%` : '—'}</td>
                  <td className="mono small">{ev.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty />}
      </section>
    </div>
  );
}

function GraphPanel({ incidentId }: { incidentId: string }) {
  const { data } = useApi<{ graph: { nodes: any[]; edges: any[] } }>(`/incidents/${incidentId}/graph`);
  const [sel, setSel] = useState<string | null>(null);
  const g = data?.graph;
  if (!g || !g.nodes.length) return <div className="empty">No graph yet</div>;
  const nodes = g.nodes.map((n, i) => {
    const angle = (i / g.nodes.length) * Math.PI * 2;
    const r = Math.min(140, Math.max(70, g.nodes.length * 22));
    return { ...n, x: 350 + Math.cos(angle) * r, y: 200 + Math.sin(angle) * r };
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const linked = g.edges.filter((e) => e.from === sel || e.to === sel);
  const linkedIds = new Set<string>([sel, ...linked.flatMap((e) => [e.from, e.to])].filter(Boolean));
  const center = sel ? byId.get(sel) : null;
  return (
    <section className="panel">
      <div className="panel-head">
        <h3>Incident graph</h3>
        {center && <span className="meta mono">{center.type}: {center.value}</span>}
      </div>
      <div className="graph-tip">Click a node to highlight its connections.</div>
      <svg viewBox="0 0 700 400" className="graph">
        {g.edges.filter((e) => linkedIds.has(e.from) || linkedIds.has(e.to)).map((e, i) => {
          const s = byId.get(e.from);
          const t = byId.get(e.to);
          if (!s || !t) return null;
          return (
            <g key={i}>
              <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="#2c4a6e" strokeWidth={1.5} />
              <text x={(s.x + t.x) / 2} y={(s.y + t.y) / 2 - 4} fill="#5b7ba6" fontSize={9} textAnchor="middle">{e.relation}</text>
            </g>
          );
        })}
        {nodes.map((n) => (
          <g key={n.id} transform={`translate(${n.x},${n.y})`} onClick={() => setSel(n.id)} style={{ cursor: 'pointer' }}>
            <circle r={n._active ? 22 : 13} fill={n._active ? 'rgba(77,124,254,0.35)' : 'rgba(77,124,254,0.12)'} stroke={n._active ? '#4d7cfe' : '#3a5a85'} strokeWidth={1.5} />
            <text y={4} textAnchor="middle" fill="#eaf2ff" fontSize={9}>{short(n.value)}</text>
            <text y={n._active ? 32 : 26} textAnchor="middle" fill="#8ba3c7" fontSize={9}>{n.type}</text>
          </g>
        ))}
      </svg>
    </section>
  );
}

interface Detail {
  incident: any;
  alerts: any[];
  events: any[];
  timeline: any[];
  responseActions: any[];
  approvals: any[];
  aiAnalyses: any[];
  cases: any[];
  playbooks: any[];
}

function Empty({ text = 'Nothing here yet' }: { text?: string }) { return <div className="empty">{text}</div>; }
function label(t: string) { return { analysis: 'AI Analysis', evidence: 'Evidence', timeline: 'Timeline', actions: 'Response', graph: 'Graph' }[t] ?? t; }
function sevClass(s: string) { return (s ?? 'INFO').toLowerCase(); }
function short(s: string) { return s && s.length > 14 ? s.slice(0, 13) + '…' : s ?? '?'; }
