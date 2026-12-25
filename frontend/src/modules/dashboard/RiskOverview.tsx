/** Synthèse des risques : ce qui bloque une certification, sans arrondi flatteur. */
import { Card } from '../../components/ui/Card';
import { RadialScore } from '../../components/charts/RadialScore';
import { fmtPct } from '../../lib/format';
import type { Overview } from '../../lib/types';

export function RiskOverview({
  overview,
  chainValid,
  chainCount,
}: {
  overview: Overview;
  chainValid?: boolean;
  chainCount?: number;
}) {
  const blockers = [
    overview.score.conformityScore < 80 && `Score ${fmtPct(overview.score.conformityScore)} < seuil usuel 80 %`,
    overview.poam.overdue > 0 && `${overview.poam.overdue} POA&M en retard`,
    overview.score.skipped > 0 && `${overview.score.skipped} contrôles jamais évalués (SKIPPED)`,
    overview.agents.disconnected > 0 && `${overview.agents.disconnected} agent(s) sans télémétrie`,
    chainValid === false && "chaîne d'audit rompue",
  ].filter(Boolean) as string[];

  return (
    <Card title="Risque de certification">
      <div className="flex flex-col items-center gap-3">
        <RadialScore score={overview.score.conformityScore} label="score de conformité" />
        <div className="w-full space-y-1 text-xs text-steel-400">
          <p className="flex justify-between">
            <span>Pratiques couvertes</span>
            <span className="text-steel-200">
              {overview.practices.covered}/{overview.practices.total}
            </span>
          </p>
          <p className="flex justify-between">
            <span>Avec écart documenté</span>
            <span className="text-warn-400">{overview.practices.withGap}</span>
          </p>
          <p className="flex justify-between">
            <span>Non couvertes / inconnues</span>
            <span className="text-alert-400">{overview.practices.notCovered}</span>
          </p>
          <p className="flex justify-between">
            <span>Chaîne d'audit</span>
            <span className={chainValid === false ? 'text-alert-400' : 'text-ok-400'}>
              {chainValid === undefined ? '—' : chainValid ? `intègre (${chainCount})` : 'rompue'}
            </span>
          </p>
        </div>
        {blockers.length > 0 ? (
          <ul className="w-full space-y-1 border-t border-night-600 pt-2 text-xs text-alert-400">
            {blockers.map((b) => (
              <li key={b}>• {b}</li>
            ))}
          </ul>
        ) : (
          <p className="w-full border-t border-night-600 pt-2 text-xs text-ok-400">Aucun bloqueur détecté.</p>
        )}
      </div>
    </Card>
  );
}
