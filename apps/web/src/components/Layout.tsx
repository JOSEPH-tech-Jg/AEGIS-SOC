import { useEffect, useState } from 'react';
import { Outlet, NavLink, useNavigate } from 'react-router-dom';
import { getToken, setToken, connectWs } from '../api';
import { useNow } from '../useApi';

const NAV = [
  { to: '/', label: 'Command Center', icon: '◈' },
  { to: '/incidents', label: 'Incidents', icon: '⚠' },
  { to: '/alerts', label: 'Alerts', icon: '▲' },
  { to: '/events', label: 'Events', icon: '≋' },
  { to: '/detections', label: 'Detections', icon: '▤' },
  { to: '/cases', label: 'Cases', icon: '◻' },
  { to: '/intel', label: 'Threat Intel', icon: '●' },
  { to: '/entities', label: 'Entities & Graph', icon: '◉' },
  { to: '/playbooks', label: 'Playbooks', icon: '▶' },
  { to: '/audit', label: 'Audit Log', icon: '☰' },
  { to: '/health', label: 'System Health', icon: '♥' },
];

export default function Layout() {
  const nav = useNavigate();
  const now = useNow(1000);
  const [wsOk, setWsOk] = useState(false);
  const [toast, setToast] = useState<{ topic: string; payload: unknown } | null>(null);
  const [conn, setConn] = useState<() => void>(() => () => undefined);

  useEffect(() => {
    const detach = connectWs((msg) => {
      if (msg.topic === 'system.hello') setWsOk(true);
      else {
        setWsOk(true);
        setToast(msg);
        setTimeout(() => setToast(null), 4000);
      }
    });
    setConn(() => detach);
    return () => detach();
  }, []);

  const logout = () => {
    setToken(null);
    conn();
    nav('/login');
  };

  const authed = Boolean(getToken());
  if (!authed) return null;

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">Æ</div>
          <div>
            <div className="brand-name">AEGIS SOC</div>
            <div className="brand-sub">Command Center</div>
          </div>
        </div>
        <nav className="nav">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`} end={n.to === '/'}>
              <span className="nav-icon">{n.icon}</span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="ws-ind"><span className={`dot ${wsOk ? 'ok' : 'down'}`} /> {wsOk ? 'realtime' : 'connecting…'}</div>
          <button className="btn ghost" onClick={logout}>Sign out</button>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div className="topbar-title">AEGIS SOC</div>
          <div className="topbar-right">
            <span className="clock">{now.toLocaleDateString()} {now.toLocaleTimeString()}</span>
            <span className="badge badge-blue">SIMULATION</span>
          </div>
        </header>
        {toast && (
          <div className="toast">
            <span className="toast-topic">{toast.topic}</span>
            <span className="toast-payload">{JSON.stringify(toast.payload).slice(0, 160)}</span>
          </div>
        )}
        <div className="content">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
