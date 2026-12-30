import { useEffect, useMemo, useState } from 'react';
import { api } from './api';

export interface DashboardStats {
  asOf: string;
  incidents: { total: number; byRisk: Record<string, number> };
  alerts: { open: number; total: number; bySeverity: Record<string, number> };
  events: { total: number; pending: number };
  entities: { total: number };
  indicators: { total: number };
  audit: { total: number };
  mitreStages: Record<string, number>;
}

export function useDashboardStats(): { stats: DashboardStats | null; refresh: () => void } {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const load = () => {
    api<{ [K in keyof DashboardStats]: DashboardStats[K] }>('/dashboard/stats')
      .then((s) => setStats(s as unknown as DashboardStats))
      .catch(() => undefined);
  };
  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, []);
  return { stats, refresh: load };
}

export function useApi<T>(path: string, deps: unknown[] = []): { data: T | null; loading: boolean; error: string | null; refresh: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [n, setN] = useState(0);
  const key = useMemo(() => JSON.stringify(deps), deps);
  useEffect(() => {
    let live = true;
    setLoading(true);
    api<T>(path)
      .then((d) => {
        if (live) {
          setData(d);
          setError(null);
        }
      })
      .catch((e: Error) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, key, n]);
  return { data, loading, error, refresh: () => setN((x) => x + 1) };
}

export function useNow(intervalMs = 1000): Date {
  const [now, setNow] = useState(new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export function fmtTime(iso?: string): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}

export function fmtAgo(iso?: string, now = new Date()): string {
  if (!iso) return '—';
  const s = Math.max(0, Math.floor((now.getTime() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function sevClass(sev: string): string {
  return (sev ?? 'INFO').toLowerCase();
}

export function riskClass(level: string): string {
  return (level ?? 'INFORMATIONAL').toLowerCase();
}
