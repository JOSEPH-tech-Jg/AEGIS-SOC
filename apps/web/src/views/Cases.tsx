import { useState } from 'react';
import { api } from '../api';
import { useApi, fmtTime } from '../useApi';

export default function Cases() {
  const { data, loading, refresh } = useApi<{ cases: any[] }>('/cases');
  const [sel, setSel] = useState<any | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [note, setNote] = useState('');
  const [task, setTask] = useState('');
  const cases = data?.cases ?? [];

  const create = async () => {
    const title = prompt('Case title:');
    if (!title) return;
    try {
      await api('/cases', { method: 'POST', body: { title, description: '', severity: 'MEDIUM' } });
      refresh();
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
  };

  const open = async (c: any) => {
    const r = await api<{ case: any; notes: any[]; tasks: any[] }>(`/cases/${c.id}`);
    setSel({ ...r.case, notes: r.notes, tasks: r.tasks });
  };

  const addNote = async () => {
    if (!note.trim() || !sel) return;
    await api(`/cases/${sel.id}/notes`, { method: 'POST', body: { content: note } });
    setNote('');
    refresh();
    open(sel);
  };

  const addTask = async () => {
    if (!task.trim() || !sel) return;
    await api(`/cases/${sel.id}/tasks`, { method: 'POST', body: { title: task } });
    setTask('');
    refresh();
    open(sel);
  };

  const patchStatus = async (s: string) => {
    if (!sel) return;
    await api(`/cases/${sel.id}`, { method: 'PATCH', body: { status: s } });
    refresh();
    open(sel);
  };

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>Case management</h2>
        <button className="btn primary" onClick={create}>New case</button>
      </div>
      {msg && <div className={`banner ${msg.ok ? 'ok' : 'err'}`}>{msg.text}</div>}
      <div className="grid2">
        <section className="panel">
          {loading && !cases.length ? <div className="empty">Loading…</div> : !cases.length ? <div className="empty">No cases</div> : (
            <table className="table">
              <thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Updated</th></tr></thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={c.id} className={sel?.id === c.id ? 'row-active' : ''} onClick={() => open(c)} style={{ cursor: 'pointer' }}>
                    <td className="small">{c.title}</td>
                    <td><span className={`badge badge-${c.severity.toLowerCase()}`}>{c.severity}</span></td>
                    <td>{c.status}</td>
                    <td className="small">{fmtTime(c.updatedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
        {sel && (
          <section className="panel">
            <h3>{sel.title}</h3>
            <div className="badge-row">
              <span className={`badge badge-${sel.severity.toLowerCase()}`}>{sel.severity}</span>
              <select className="select small" value={sel.status} onChange={(e) => patchStatus(e.target.value)}>
                {['OPEN', 'IN_PROGRESS', 'WAITING', 'CLOSED', 'REOPENED'].map((s) => <option key={s}>{s}</option>)}
              </select>
            </div>
            {sel.description && <p className="summary">{sel.description}</p>}
            <h4>Notes</h4>
            <ul className="feed">
              {(sel.notes ?? []).map((n: any) => (
                <li key={n.id} className="feed-item">
                  <div className="feed-title">{n.content}</div>
                  <div className="feed-sub">{fmtTime(n.createdAt)}</div>
                </li>
              ))}
              {(sel.notes ?? []).length === 0 && <li className="meta">No notes</li>}
            </ul>
            <div className="inline-form">
              <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add note…" />
              <button className="btn primary" onClick={addNote}>Add</button>
            </div>
            <h4>Tasks</h4>
            <ul className="task-list">
              {(sel.tasks ?? []).map((t: any) => (
                <li key={t.id} className={t.status === 'DONE' ? 'task-done' : ''}>
                  <span>{t.title}</span>
                  <span className="meta">{t.status}</span>
                </li>
              ))}
              {(sel.tasks ?? []).length === 0 && <li className="meta">No tasks</li>}
            </ul>
            <div className="inline-form">
              <input value={task} onChange={(e) => setTask(e.target.value)} placeholder="Add task…" />
              <button className="btn primary" onClick={addTask}>Add</button>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
