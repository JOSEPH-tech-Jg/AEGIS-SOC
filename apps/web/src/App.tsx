import { Routes, Route, Navigate } from 'react-router-dom';
import { getToken } from './api';
import Layout from './components/Layout';
import Login from './views/Login';
import Dashboard from './views/Dashboard';
import Incidents from './views/Incidents';
import IncidentDetail from './views/IncidentDetail';
import Alerts from './views/Alerts';
import Events from './views/Events';
import Detections from './views/Detections';
import Cases from './views/Cases';
import ThreatIntel from './views/ThreatIntel';
import Entities from './views/Entities';
import Playbooks from './views/Playbooks';
import Health from './views/Health';
import Audit from './views/Audit';

export default function App() {
  const authed = Boolean(getToken());
  return (
    <Routes>
      <Route path="/login" element={authed ? <Navigate to="/" replace /> : <Login />} />
      <Route element={authed ? <Layout /> : <Navigate to="/login" replace />}>
        <Route path="/" element={<Dashboard />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/incidents/:id" element={<IncidentDetail />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/events" element={<Events />} />
        <Route path="/detections" element={<Detections />} />
        <Route path="/cases" element={<Cases />} />
        <Route path="/intel" element={<ThreatIntel />} />
        <Route path="/entities" element={<Entities />} />
        <Route path="/playbooks" element={<Playbooks />} />
        <Route path="/health" element={<Health />} />
        <Route path="/audit" element={<Audit />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
