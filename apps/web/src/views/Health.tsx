import { useState } from 'react';
import { api } from '../api';
import { useApi, fmtTime } from '../useApi';

export default function Health() {
  const { data: health, refresh } = useApi<{ components: any; bus: any; ai: any }>('/system/health');
  const { data: config } = useApi<Record<string, unknown>>('/system/config');
  const { data: meta } = useApi<{ name: string; version: string; capabilities: string[]; docs: string }>('/meta');

  const yes = (v: boolean) => <span className={`badge ${v ? 'badge-green' : 'badge-red'}`}>{v ? 'OK' : 'DOWN'}</span>;

  return (
    <div className="stack">
      <div className="toolbar">
        <h2>System health</h2>
        <button className="btn" onClick={refresh}>Refresh</button>
      </div>

      {health && (
        <section className="panel">
          <h3>Components</h3>
          <table className="table">
            <thead><tr><th>Component</th><th>Status</th><th>Details</th></tr></thead>
            <tbody>
              {(Object.entries(health.components ?? {}) as [string, any][]).map(([name, c]) => (
                <tr key={name}>
                  <td className="mono">{name}</td>
                  <td>{yes(c === 'ok' || c?.ok || c?.status === 'ok' || c?.healthy)}</td>
                  <td className="mono small">{typeof c === 'object' ? JSON.stringify(c) : String(c)}</td>
                </tr>
              ))}
              {health.bus && (
                <tr>
                  <td className="mono">bus</td>
                  <td>{yes(health.bus.clients >= 0)}</td>
                  <td className="mono small">{health.bus.driver} · {health.bus.clients} clients · {(health.bus.topics ?? []).length} topics</td>
                </tr>
              )}
              {health.ai && (
                <tr>
                  <td className="mono">ai</td>
                  <td>{yes(health.ai.ok ?? health.ai.available ?? false)}</td>
                  <td className="mono small">{JSON.stringify(health.ai)}</td>
                </tr>
              )}
            </tbody>
          </table>
        </section>
      )}

      {config && (
        <section className="panel">
          <h3>Effective configuration</h3>
          <table className="table">
            <thead><tr><th>Key</th><th>Value</th></tr></thead>
            <tbody>
              {(Object.entries(config) as [string, any][]).map(([k, v]) => (
                <tr key={k}>
                  <td className="mono small">{k}</td>
                  <td className="mono small">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {meta && (
        <section className="panel">
          <h3>{meta.name}</h3>
          <p className="summary">
            Version <span className="mono">{meta.version}</span> · API docs <span className="mono">{meta.docs}</span>
          </p>
          <div className="badge-row">
            {(meta.capabilities ?? []).map((c) => <span key={c} className="badge badge-blue">{c}</span>)}
          </div>
        </section>
      )}
    </div>
  );
}
