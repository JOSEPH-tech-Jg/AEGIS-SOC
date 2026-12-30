import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { login, setToken } from '../api';

export default function Login() {
  const nav = useNavigate();
  const [email, setEmail] = useState('admin@aegis.local');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const res = await login(email, password);
      setToken(res.token);
      nav('/');
    } catch (ex) {
      setErr((ex as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="brand big">
          <div className="brand-mark">Æ</div>
          <div>
            <div className="brand-name">AEGIS SOC</div>
            <div className="brand-sub">Defensive Security Operations Center</div>
          </div>
        </div>
        <label className="field">
          <span>Email</span>
          <input value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" />
        </label>
        <label className="field">
          <span>Password</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </label>
        {err && <div className="form-error">{err}</div>}
        <button className="btn primary" disabled={busy || !email || !password}>
          {busy ? 'Authenticating…' : 'Sign in'}
        </button>
        <div className="login-hint">Default bootstrap credentials: admin@aegis.local / ChangeMe123! (change in production)</div>
      </form>
    </div>
  );
}
