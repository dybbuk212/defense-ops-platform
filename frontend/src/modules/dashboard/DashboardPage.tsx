/** Page Conformité : posture CMMC 2.0 (le SOC redesign vit sur / et /detections). */
import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../lib/api';
import { fmtDate, fmtPct } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Stat } from '../../components/ui/Stat';
import { Loading, ErrorBox } from '../../components/ui/Loading';
import { ComplianceChart } from '../../components/charts/ComplianceChart';
import { RiskOverview } from './RiskOverview';
import { AgentStatus } from './AgentStatus';
import { RecentIncidents } from './RecentIncidents';
import { AttestationCrosswalkPanel } from '../audit/AttestationCrosswalkPanel';
import { PoamFourEyesPanel } from '../audit/PoamFourEyesPanel';
import type { Health, Overview } from '../../lib/types';

export function DashboardPage() {
  const overview = useQuery({ queryKey: ['overview'], queryFn: () => apiGet<Overview>('/audit/overview') });
  const health = useQuery({ queryKey: ['health'], queryFn: () => apiGet<Health>('/health'), retry: false });

  if (overview.isPending) return <Loading />;
  if (overview.error) return <ErrorBox error={overview.error} />;
  const ov = overview.data;

  return (
    <>
      <div>
        <h2 className="text-lg font-semibold text-steel-200">Posture de conformité</h2>
        <p className="text-sm text-steel-400">
          Exécution {ov.latestRun ?? '—'} · hôte {ov.host ?? '—'} · généré le {fmtDate(ov.generatedAt)} ·{' '}
          {ov.generatedBy}
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Score de conformité" value={fmtPct(ov.score.conformityScore)} tone={ov.score.conformityScore >= 80 ? 'ok' : ov.score.conformityScore >= 40 ? 'warn' : 'alert'} hint={`${ov.score.pass} conformes / ${ov.score.controlsEvaluated} évalués`} />
        <Stat label="Remédiables" value={ov.score.wouldChange} tone="warn" hint={`dette ${fmtPct(ov.score.debtScore)}`} />
        <Stat label="Ignorés (SKIPPED)" value={ov.score.skipped} hint="mode Audit — non appliqués" />
        <Stat label="POA&M ouverts" value={ov.poam.open} tone={ov.poam.overdue > 0 ? 'alert' : 'neutral'} hint={`${ov.poam.overdue} en retard`} />
        <Stat label="Agents actifs" value={ov.agents.active} tone={ov.agents.disconnected > 0 ? 'warn' : 'ok'} hint={`${ov.agents.disconnected} déconnectés`} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Score par famille CMMC" className="lg:col-span-2">
          {ov.families.length > 0 ? (
            <ComplianceChart families={ov.families} />
          ) : (
            <p className="py-8 text-center text-sm text-steel-400">Aucune famille évaluée : importez une exécution.</p>
          )}
        </Card>
        <RiskOverview overview={ov} chainValid={health.data?.auditChain.valid} chainCount={health.data?.auditChain.count} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <RecentIncidents />
        <AgentStatus />
      </div>

      {ov.notCoveredByScript.length > 0 && (
        <Card title="Hors périmètre outillé (déclaré)" tone="warn">
          <ul className="list-inside list-disc space-y-1 text-sm text-steel-300">
            {ov.notCoveredByScript.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </Card>
      )}

      <AttestationCrosswalkPanel />

      <PoamFourEyesPanel />
    </>
  );
}
