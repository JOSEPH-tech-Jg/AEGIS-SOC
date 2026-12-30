import { useState } from 'react';
import { api } from '../api';
import { useApi, fmtTime } from '../useApi';

export default function Detections() {
  const { data, loading, refresh } = useApi<{ detections: any[] }>('/detections');
  const { data: coverage } = useApi<{ matrix: any[]; totalTechniques: number; coveredTechniques: number }>('/mitre/coverage');
  const [open, setOpen] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [form, setForm] = useState<any>({
    name: '', description: '', severity: 'MEDIUM', confidence: 0.8, type: 'sigma',
    selections: JSON.stringify([{ fields: { 'eventType': 'process.executed' }, eventType: ['process.executed'] }], null, 2),
    condition: 'any',
  });

  const dets = data?.detections ?? [];

  const save = async () => {
    setMsg(null);
    let logic: any;
    try {
      const selections = JSON.parse(form.selections);
      if (form.type === 'sigma') logic = { type: 'sigma', sigma: { selections, condition: form.condition } };
      else if (form.type === 'threshold') logic = { type: 'threshold', sigma: { selections, condition: form.condition }, threshold: { field: 'user', value: Number(form.thresholdValue) || 5, windowMinutes: Number(form.windowMinutes) || 10 } };
      else if (form.type === 'correlation') logic = { type: 'correlation', correlation: { ruleRefs: form.ruleRefs.split(',').map((s: string) => s.trim()).filter(Boolean), windowMinutes: Number(form.windowMinutes) || 15, minHits: Number(form.minHits) || 2 } };
      else if (form.type === 'ioc') logic = { type: 'ioc', ioc: { indicatorTypes: ['ipv4', 'domain', 'file:hash:sha256'] } };
      else return;
    } catch (e) {
      setMsg({ ok: false, text: `selections JSON invalid: ${(e as Error).message}` });
      return;
    }
    try {
      const body = { name: form.name, description: form.description, severity: form.severity, confidence: Number(form.confidence), logic };
      await api('/detections', { method: 'POST', body });
      setMsg({ ok: true, text: 'Detection created' });
      setOpen(false);
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };

  const deploy = async (d: any) => {
    try {
      await api(`/detections/${d.id}/deploy`, { method: 'POST', body: {} });
      setMsg({ ok: true, text: `Deployed ${d.name}` });
      refresh();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };
  const test = async (d: any) => {
    try {
      const r = await api<{ issues: any[]; passed: number; failed: number }>(`/detections/${d.id}/test`, { method: 'POST', body: {} });
      setMsg({ ok: true, text: `Test: passed ${r.passed}, failed ${r.failed}${r.issues.length ? ` — ${r.issues[0].message}` : ''}` });
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>Detections</h2>
        <button className="btn primary" onClick={() => setOpen(!open)}>{open ? 'Close' : 'New detection'}</button>
      </div>
      {msg && <div className={`banner ${msg.ok ? 'ok' : 'err'}`}>{msg.text}</div>}

      {open && (
        <section className="panel">
          <h3>Create detection (detection-as-code)</h3>
          <div className="form-grid">
            <label className="field"><span>Name</span><input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <label className="field"><span>Description</span><input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
            <label className="field"><span>Severity</span>
              <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>{['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => <option key={s}>{s}</option>)}</select>
            </label>
            <label className="field"><span>Logic type</span>
              <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>{['sigma', 'threshold', 'correlation', 'ioc'].map((s) => <option key={s}>{s}</option>)}</select>
            </label>
            {form.type !== 'ioc' && (
              <label className="field span2"><span>Selections (JSON)</span><textarea rows={4} className="mono" value={form.selections} onChange={(e) => setForm({ ...form, selections: e.target.value })} /></label>
            )}
            {form.type === 'threshold' && (
              <>
                <label className="field"><span>Threshold value</span><input type="number" value={form.thresholdValue ?? 5} onChange={(e) => setForm({ ...form, thresholdValue: e.target.value })} /></label>
                <label className="field"><span>Window (min)</span><input type="number" value={form.windowMinutes ?? 10} onChange={(e) => setForm({ ...form, windowMinutes: e.target.value })} /></label>
              </>
            )}
            {form.type === 'correlation' && (
              <>
                <label className="field"><span>Rule refs (comma-sep)</span><input value={form.ruleRefs ?? ''} onChange={(e) => setForm({ ...form, ruleRefs: e.target.value })} /></label>
                <label className="field"><span>Min hits</span><input type="number" value={form.minHits ?? 2} onChange={(e) => setForm({ ...form, minHits: e.target.value })} /></label>
              </>
            )}
          </div>
          <button className="btn primary" onClick={save}>Validate & create</button>
        </section>
      )}

      {coverage && (
        <section className="panel">
          <div className="panel-head">
            <h3>MITRE ATT&amp;CK coverage</h3>
            <span className="meta">{coverage.coveredTechniques} / {coverage.totalTechniques} techniques covered by active detections</span>
          </div>
          <div className="badge-row">
            {coverage.matrix.map((c: any) => (
              <span key={c.id} className={`badge ${c.status === 'covered' ? 'badge-green' : 'badge-gray'}`} title={`${c.name} — ${c.detectionCount} rule(s)`}>
                {c.id} {c.status === 'covered' ? `(${c.detectionCount})` : ''}
              </span>
            ))}
          </div>
        </section>
      )}

      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Name</th><th>Type</th><th>Severity</th><th>Conf</th><th>Status</th><th>MITRE</th><th>Version</th><th>Actions</th></tr></thead>
          <tbody>
            {dets.map((d) => (
              <tr key={d.id}>
                <td className="small"><strong>{d.name}</strong><div className="meta mono">{d.id}</div></td>
                <td className="mono small">{d.logic?.type}</td>
                <td><span className={`badge badge-${d.severity.toLowerCase()}`}>{d.severity}</span></td>
                <td>{Math.round(d.confidence * 100)}%</td>
                <td>{d.status}</td>
                <td className="mono small">{d.mitre?.map((m: any) => `${m.id}:${m.name}`).join(', ') || '—'}</td>
                <td>v{d.version}</td>
                <td>
                  <div className="btn-row">
                    {d.status !== 'ACTIVE' && <button className="btn ghost" onClick={() => deploy(d)}>Deploy</button>}
                    {d.testCases?.length ? <button className="btn ghost" onClick={() => test(d)}>Test</button> : null}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
