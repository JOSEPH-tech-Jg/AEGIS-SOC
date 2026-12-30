import { useState } from 'react';
import { api } from '../api';
import { useApi, fmtTime } from '../useApi';

export default function Playbooks() {
  const { data, loading, refresh } = useApi<{ playbooks: any[] }>('/playbooks');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [execs, setExecs] = useState<Record<string, any[]>>({});
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const playbooks = data?.playbooks ?? [];

  const run = async (pb: any) => {
    setMsg(null);
    const incidentId = prompt(`Run "${pb.name}" against incident. Enter incident id:`);
    if (!incidentId) return;
    try {
      const r = await api<{ executionId: string; status: string; log: any[] }>(`/incidents/${incidentId}/playbooks/${pb.id}/run`, { method: 'POST', body: {} });
      setMsg({ ok: true, text: `Execution ${r.executionId.slice(0, 8)} → ${r.status}` });
      toggle(pb.id);
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
  };

  const toggle = async (id: string) => {
    if (expanded === id) { setExpanded(null); return; }
    setExpanded(id);
    if (!execs[id]) {
      try {
        const r = await api<{ executions: any[] }>(`/playbooks/${id}/executions`);
        setExecs((m) => ({ ...m, [id]: r.executions }));
      } catch { setExecs((m) => ({ ...m, [id]: [] })); }
    }
  };

  const toggleActive = async (pb: any) => {
    const next = pb.status === 'ACTIVE' ? 'DRAFT' : 'ACTIVE';
    await api(`/playbooks/${pb.id}`, { method: 'PATCH', body: { status: next } });
    refresh();
  };

  return (
    <div className="stack">
      <div className="toolbar"><h2>Response playbooks</h2></div>
      {msg && <div className={`banner ${msg.ok ? 'ok' : 'err'}`}>{msg.text}</div>}
      {loading ? <div className="empty">Loading…</div> : !playbooks.length ? <div className="empty">No playbooks</div> : (
        playbooks.map((pb) => (
          <section key={pb.id} className="panel">
            <div className="playbook-head" onClick={() => toggle(pb.id)} style={{ cursor: 'pointer' }}>
              <div>
                <h3>{pb.name}</h3>
                <div className="badge-row">
                  <span className={`badge ${pb.status === 'ACTIVE' ? 'badge-green' : 'badge-gray'}`}>{pb.status}</span>
                  <span className="badge badge-gray">{(pb.triggers ?? ['manual'])[0]}</span>
                  {pb.requiresApproval && <span className="badge badge-amber">approval</span>}
                </div>
              </div>
              <div className="badge-row">
                <button className="btn" onClick={(e) => { e.stopPropagation(); run(pb); }}>Run on incident</button>
                <button className="btn" onClick={(e) => { e.stopPropagation(); toggleActive(pb); }}>{pb.status === 'ACTIVE' ? 'Deactivate' : 'Activate'}</button>
              </div>
            </div>
            {pb.description && <p className="summary">{pb.description}</p>}
            {expanded === pb.id && (
              <>
                <ol className="steps">
                  {(pb.steps ?? []).map((s: any, i: number) => (
                    <li key={i} className="step">
                      <div className="step-title">{i + 1}. {s.name} <span className="mono small">({s.type})</span></div>
                      {s.target && <div className="meta">target: <span className="mono">{s.target}</span></div>}
                      {s.timeout && <div className="meta">timeout: {s.timeout}s</div>}
                    </li>
                  ))}
                </ol>
                <h4>Recent executions</h4>
                <table className="table">
                  <thead><tr><th>Execution</th><th>Status</th><th>Trigger</th><th>Started</th></tr></thead>
                  <tbody>
                    {(execs[pb.id] ?? []).map((ex: any) => (
                      <tr key={ex.id}>
                        <td className="mono small">{ex.id.slice(0, 8)}</td>
                        <td><span className={`badge ${ex.status === 'SUCCEEDED' ? 'badge-green' : ex.status === 'FAILED' ? 'badge-red' : ex.status === 'WAITING_APPROVAL' ? 'badge-amber' : 'badge-blue'}`}>{ex.status}</span></td>
                        <td className="small">{ex.triggeredBy}</td>
                        <td className="small">{fmtTime(ex.startedAt)}</td>
                      </tr>
                    ))}
                    {(execs[pb.id] ?? []).length === 0 && <tr><td colSpan={4} className="empty">No executions yet</td></tr>}
                  </tbody>
                </table>
              </>
            )}
          </section>
        ))
      )}
    </div>
  );
}
