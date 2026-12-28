/** Routage : /login public, le reste derrière AuthGuard, dans la console SOC (redesign). */
import { Navigate, Route, Routes } from 'react-router-dom';
import type { JSX } from 'react';
import { useAuth } from './hooks/useAuth';
import { LoginPage } from './modules/auth/LoginPage';
import { SocLayout } from './modules/soc/SocLayout';
import { AlarmsRoute, CasesRoute, SearchesRoute } from './modules/soc/routes';
import { DashboardPage } from './modules/dashboard/DashboardPage';
import { IncidentsPage } from './modules/incidents/IncidentsPage';
import { IncidentDetail } from './modules/incidents/IncidentDetail';
import { AgentsPage } from './modules/agents/AgentsPage';
import { TrafficPage } from './modules/traffic/TrafficPage';
import { OTAPage } from './modules/ota/OTAPage';
import { DNSPage } from './modules/dns/DNSPage';
import { ReportsPage } from './modules/reports/ReportsPage';
import { AdminAIPage } from './modules/admin-ai/AdminAIPage';
import { DeployPage } from './modules/deploy/DeployPage';

function AuthGuard({ children }: { children: JSX.Element }): JSX.Element {
  const { user, loading } = useAuth();
  if (loading) return <div className="flex min-h-screen items-center justify-center text-sm text-steel-400">Vérification de la session…</div>;
  if (!user) return <Navigate to="/login" replace />;
  return children;
}

export function App() {
  const { user, demo } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={user && !demo ? <Navigate to="/" replace /> : <LoginPage />} />
      <Route
        element={
          <AuthGuard>
            <SocLayout />
          </AuthGuard>
        }
      >
        {/* Console SOC (redesign) : les dashboards sont rendus par SocLayout. */}
        <Route index element={null} />
        <Route path="detections" element={null} />
        <Route path="alarms" element={<AlarmsRoute />} />
        <Route path="cases" element={<CasesRoute />} />
        <Route path="searches" element={<SearchesRoute />} />
        {/* Modules plateforme (API réelle) — liens dans la barre d'outils SOC. */}
        <Route path="compliance" element={<DashboardPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="agents" element={<AgentsPage />} />
        <Route path="deploy" element={<DeployPage />} />
        <Route path="traffic" element={<TrafficPage />} />
        <Route path="dns" element={<DNSPage />} />
        <Route path="ota" element={<OTAPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="admin-ai" element={<AdminAIPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
