/**
 * Agrégats de la console.
 *
 * Règle : chaque valeur provient d'une requête sur des données importées.
 * Aucun champ n'est complété par une constante, un aléatoire ou une valeur
 * « de démonstration ». Quand une donnée manque, elle est à zéro et la
 * provenance est `null` — l'interface affiche alors « aucune donnée ».
 */
import { query } from '../../config/database.js';
import { latestRun, overview, listPractices } from '../audit/audit.service.js';
import { fleetSummary } from '../agents/agents.service.js';
import { verify } from '../../services/audit-chain.service.js';
import { organizationalGaps } from '../reports/org-gaps.js';
import type { DashboardSummary, PhaseStat } from './dashboard.types.js';

export async function summary(): Promise<DashboardSummary> {
  const ov = await overview();
  const run = await latestRun();
  const practices = await listPractices(run?.runId);
  const chain = await verify(0);
  const fleet = await fleetSummary();

  const phaseRes = await query<{ phase: string; total: string; passed: string }>(
    `SELECT c.phase,
            count(*)::text AS total,
            count(*) FILTER (WHERE r.result IN ('PASS','APPLIED'))::text AS passed
       FROM assessment_results r
       JOIN controls c USING (control_id)
      WHERE r.run_id = $1
      GROUP BY c.phase
      ORDER BY c.phase`,
    [run?.runId ?? ''],
  );
  const byPhase: PhaseStat[] = phaseRes.rows.map((r) => ({
    phase: r.phase,
    total: Number(r.total),
    passed: Number(r.passed),
  }));

  const severityRes = await query<{ severity: string; n: string }>(
    `SELECT severity, count(*)::text AS n FROM poam_items
      WHERE status NOT IN ('Closed','Mitigated') GROUP BY severity`,
  );
  const bySeverity: Record<string, number> = {};
  for (const row of severityRes.rows) bySeverity[row.severity] = Number(row.n);

  const incStatus = await query<{ status: string; n: string }>(
    'SELECT status, count(*)::text AS n FROM incidents GROUP BY status',
  );
  const incSev = await query<{ severity: string; n: string }>(
    'SELECT severity, count(*)::text AS n FROM incidents GROUP BY severity',
  );
  const byStatus: Record<string, number> = {};
  for (const r of incStatus.rows) byStatus[r.status] = Number(r.n);
  const incBySeverity: Record<string, number> = {};
  for (const r of incSev.rows) incBySeverity[r.severity] = Number(r.n);
  const openStatuses = ['open', 'investigating', 'contained', 'eradicated'];
  const incidentsOpen = Object.entries(byStatus)
    .filter(([k]) => openStatuses.includes(k))
    .reduce((a, [, v]) => a + v, 0);

  const otaRes = await query<{ version: string; channel: string; published_at: string | null }>(
    'SELECT version, channel, published_at FROM ota_packages ORDER BY published_at DESC NULLS LAST LIMIT 1',
  );
  const dnsRes = await query<{ overrides: string; enabled: string }>(
    `SELECT count(*)::text AS overrides,
            count(*) FILTER (WHERE enabled)::text AS enabled FROM dns_overrides`,
  );
  const srcRes = await query<{ source_file: string | null }>(
    'SELECT source_file FROM assessments WHERE run_id = $1',
    [run?.runId ?? ''],
  );
  const evRes = await query<{ n: string; bytes: string | null }>(
    'SELECT count(*)::text AS n, coalesce(sum(bytes),0)::text AS bytes FROM evidence_files',
  );

  const covered = practices.filter((p) => p.status === 'covered').length;
  const withGap = practices.filter((p) => p.status === 'covered-with-gap').length;
  const notCovered = practices.filter((p) => p.status === 'not-covered').length;
  const unknown = practices.length - covered - withGap - notCovered;

  // Répartition par domaine : les statuts viennent de practiceStatus(), jamais d'une saisie.
  const domains = new Map<string, { total: number; covered: number; withGap: number; notCovered: number; unknown: number }>();
  for (const p of practices) {
    const d = domains.get(p.domain) ?? { total: 0, covered: 0, withGap: 0, notCovered: 0, unknown: 0 };
    d.total += 1;
    if (p.status === 'covered') d.covered += 1;
    else if (p.status === 'covered-with-gap') d.withGap += 1;
    else if (p.status === 'not-covered') d.notCovered += 1;
    else d.unknown += 1;
    domains.set(p.domain, d);
  }
  const byDomain = [...domains.entries()]
    .map(([domain, v]) => ({ domain, ...v }))
    .sort((a, b) => a.domain.localeCompare(b.domain));

  const latest = otaRes.rows[0];
  const dns = dnsRes.rows[0];
  const ev = evRes.rows[0];

  return {
    generatedAt: new Date().toISOString(),
    provenance: run
      ? {
          host: run.host,
          profile: run.profile,
          mode: run.mode,
          runId: run.runId,
          scriptVersion: run.scriptVersion ?? null,
          generatedAt: run.generatedAt,
          importedAt: run.importedAt ?? null,
          sourceFile: srcRes.rows[0]?.source_file ?? null,
        }
      : null,
    score: ov.score,
    families: ov.families,
    practices: {
      total: practices.length,
      covered,
      withGap,
      notCovered,
      unknown,
      organizational: organizationalGaps().length,
      byDomain,
    },
    controls: { byPhase, total: byPhase.reduce((a, p) => a + p.total, 0) },
    poam: { ...ov.poam, bySeverity },
    agents: {
      total: fleet.active + fleet.disconnected,
      active: fleet.active,
      disconnected: fleet.disconnected,
      outdated: fleet.outdated ?? 0,
      sysmonMissing: fleet.sysmonMissing ?? 0,
    },
    chain: {
      valid: chain.valid,
      count: chain.count,
      mode: chain.mode,
      head: chain.head ?? null,
    },
    incidents: {
      open: incidentsOpen,
      total: Object.values(byStatus).reduce((a, b) => a + b, 0),
      byStatus,
      bySeverity: incBySeverity,
    },
    ota: latest ? { version: latest.version, channel: latest.channel, publishedAt: latest.published_at } : null,
    dns: { overrides: Number(dns?.overrides ?? 0), blockedEnabled: Number(dns?.enabled ?? 0) },
    evidence: { count: Number(ev?.n ?? 0), bytes: Number(ev?.bytes ?? 0) },
    caveats: [
      'Les chiffres proviennent exclusivement des preuves importées et hachées ; aucune valeur de démonstration.',
      run
        ? `Exécution ${run.runId} en mode ${run.mode} sur ${run.host} : le mode Audit mesure des écarts, il ne prouve pas une remédiation.`
        : 'Aucune exécution importée : tous les indicateurs de conformité sont à zéro.',
      'Les 22 pratiques organisationnelles ne sont pas mesurables par un script ; elles sont listées séparément.',
    ],
  };
}
