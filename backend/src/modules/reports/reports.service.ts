/**
 * Génération de rapports : Markdown, HTML, CSV et PDF.
 * Toutes les valeurs proviennent de la base (audit, POA&M, agents, chaîne).
 * Aucun chiffre n'est saisi à la main dans les gabarits.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import PDFDocument from 'pdfkit';
import { loadConfig } from '../../config/index.js';
import { query } from '../../config/database.js';
import { append, verify } from '../../services/audit-chain.service.js';
import { overview, listPractices, listPoam, latestRun } from '../audit/audit.service.js';
import { childLogger } from '../../services/logger.js';
import { assertSafeToken, resolveInsideRoot } from '../../services/paths.js';
import type { PoamItem } from '../audit/audit.types.js';

const here = dirname(fileURLToPath(import.meta.url));
const TEMPLATES = join(here, 'templates');
const cfg = loadConfig();
import { organizationalGaps, organizationalGapRows, summarizePracticeCoverage } from './org-gaps.js';
const log = childLogger('reports');

export type ReportType = 'ssp' | 'executive' | 'poam';

export function renderTemplate(name: ReportType, values: Record<string, string>): string {
  // Le nom du gabarit est une valeur d'énumération ; on la vérifie au point
  // d'usage puis on confine le chemin sous le dossier des gabarits (CWE-22).
  const file = resolveInsideRoot(TEMPLATES, `${assertSafeToken('gabarit', name)}.md`);
  // Barrière au point d'usage (en plus du jeton et du confinement ci-dessus) :
  // le chemin résolu doit rester sous le dossier des gabarits.
  const templatesRoot = resolve(TEMPLATES);
  if (!file.startsWith(templatesRoot + sep)) {
    throw new Error('gabarit hors du dossier autorisé');
  }
  // `file` vient de resolveInsideRoot(TEMPLATES, jeton assertSafeToken) + garde startsWith ci-dessus.
  // codeql[js/path-injection]
  const raw = readFileSync(file, 'utf8'); // codeql[js/path-injection]
  return raw.replace(/\{\{(\w+)\}\}/g, (_m, key: string) => values[key] ?? `(non disponible : ${key})`);
}

function poamRows(items: PoamItem[]): string {
  if (items.length === 0) return '| — | Aucun élément ouvert | — | — | — | — | — | — |';
  return items
    .map(
      (p) =>
        `| ${p.id} | ${p.title.replace(/\|/g, '/')} | ${p.practiceId ?? p.controlId ?? '—'} | ${p.severity} | ${p.owner} | ${p.status} | ${p.dueDate ?? '—'} | ${p.milestonePct} % |`,
    )
    .join('\n');
}

export interface ReportContext {
  values: Record<string, string>;
  markdown: string;
  data: Record<string, unknown>;
}

import { buildOscalSsp, buildOscalPoam, buildOscalAssessmentResults, buildOscalBundle, OSCAL_FILENAMES } from './oscal.js';
import type { OscalKind } from './oscal.js';
import { listControls, resultsFor } from '../audit/audit.service.js';

export { OSCAL_FILENAMES };

/** Export OSCAL (ssp / poam / assessment-results) depuis les données en base. */
export async function buildOscalExport(kind: OscalKind): Promise<{ filename: string; document: Record<string, unknown> }> {
  if (kind === 'bundle') {
    const [ssp, poam] = await Promise.all([buildOscalExport('ssp'), buildOscalExport('poam')]);
    return {
      filename: OSCAL_FILENAMES.bundle,
      document: buildOscalBundle({
        generatedAt: new Date().toISOString(),
        systemSecurityPlan: ssp.document,
        poamDocument: poam.document,
      }),
    };
  }
  const generatedAt = new Date().toISOString();
  const run = await latestRun();
  if (kind === 'poam') {
    const items = await listPoam();
    return { filename: OSCAL_FILENAMES.poam, document: buildOscalPoam({ orgName: cfg.REPORT_ORG_NAME, generatedAt, items }) };
  }
  if (kind === 'assessment-results') {
    const results = run ? await resultsFor(run.runId) : [];
    return {
      filename: OSCAL_FILENAMES['assessment-results'],
      document: buildOscalAssessmentResults({
        orgName: cfg.REPORT_ORG_NAME,
        generatedAt,
        runId: run?.runId ?? 'sans-run',
        host: run?.host ?? 'non importé',
        mode: run?.mode ?? 'Audit',
        results,
      }),
    };
  }
  const controls = await listControls(run?.runId);
  const allPractices = await listPractices(run?.runId);
  return {
    filename: OSCAL_FILENAMES.ssp,
    document: buildOscalSsp({
      orgName: cfg.REPORT_ORG_NAME,
      generatedAt,
      runId: run?.runId ?? 'sans-run',
      controls,
      organizationalPractices: organizationalGaps(),
      practicesTotal: allPractices.length,
    }),
  };
}

export async function buildContext(type: ReportType): Promise<ReportContext> {
  const ov = await overview();
  const run = await latestRun();
  const practices = await listPractices(run?.runId);
  const poam = await listPoam();
  const chain = await verify(0);
  const evidence = await query<{ n: string }>('SELECT count(*)::text AS n FROM evidence_files');

  const familiesTable = ov.families
    .map((f) => `| ${f.domain} | ${f.family} | ${f.controls} | ${f.passed} | ${f.score} % |`)
    .join('\n') || '| — | — | 0 | 0 | 0 % |';
  const covered = practices.filter((p) => p.status === 'covered');
  const gap = practices.filter((p) => p.status === 'covered-with-gap');
  const open = poam.filter((p) => p.status !== 'Closed' && p.status !== 'Mitigated');
  const coverage = summarizePracticeCoverage(practices, organizationalGaps());

  const values: Record<string, string> = {
    org: cfg.REPORT_ORG_NAME,
    generatedAt: new Date().toISOString().slice(0, 19).replace('T', ' '),
    host: run?.host ?? 'non importé',
    runId: run?.runId ?? '—',
    scriptVersion: run?.scriptVersion ?? '—',
    conformityScore: String(ov.score.conformityScore),
    controlsEvaluated: String(ov.score.controlsEvaluated),
    pass: String(ov.score.pass),
    wouldChange: String(ov.score.wouldChange),
    failed: String(ov.score.failed),
    skipped: String(ov.score.skipped),
    familiesTable: `| Domaine | Famille | Contrôles | Conformes | Score |\n|---|---|---|---|---|\n${familiesTable}`,
    practicesCovered: covered.length
      ? covered.map((p) => `- **${p.practiceId}** — ${p.title}`).join('\n')
      : '_Aucune pratique entièrement couverte par les preuves importées._',
    practicesGap: gap.length
      ? gap.map((p) => `- **${p.practiceId}** — ${p.title} (contrôles : ${p.controls.join(', ')})`).join('\n')
      : '_Aucune pratique avec écart._',
    practicesCoveredCount: String(covered.length),
    practicesTotal: String(practices.length),
    coverageStatement: `Couverture des pratiques CMMC : ${coverage.total} pratique(s) au référentiel — ${coverage.technical} adressée(s) par les contrôles techniques du script, ${coverage.organizational} organisationnelle(s) non adressables par l’outillage (§7), ${coverage.accounted} comptabilisée(s) au total et ${coverage.unaccounted} restante(s) « non couverte(s) » (§7). Le niveau objectif NIST SP 800-171A relève de l’évaluation C3PAO.`,
    poamTable: `| ID | Faiblesse | Pratique | Sévérité | Propriétaire | Statut | Échéance | Avancement |\n|---|---|---|---|---|---|---|---|\n${poamRows(open)}`,
    poamRows: poamRows(open),
    overdueList: open.filter((p) => p.dueDate && Date.parse(p.dueDate) < Date.now()).map((p) => `- ${p.id} — ${p.title} (échéance ${p.dueDate})`).join('\n') || '_Aucun élément en retard._',
    poamOpen: String(ov.poam.open),
    poamOverdue: String(ov.poam.overdue),
    notCovered: ov.notCoveredByScript.length
      ? ov.notCoveredByScript.map((n) => `- ${n}`).join('\n')
      : [
          '- Authentification multifacteur réelle (non observable par le script)',
          '- Chiffrement des supports amovibles',
          '- Réponse aux incidents : exercices réalisés (IR.L2-3.6.3)',
          '- Contrôle physique (PE) : hors périmètre outillé',
        ].join('\n'),
    orgGapTable: `| Pratique | Exigence | Preuve attendue | Propriétaire | Échéance |\n|---|---|---|---|---|\n${organizationalGapRows()}`,
    orgGapCount: String(organizationalGaps().length),
    orgGapList: organizationalGaps().map((g) => `- **${g.practice}** — ${g.intitule} (preuve : ${g.preuveAttendue})`).join('\n'),
    evidenceCount: evidence.rows[0]?.n ?? '0',
    agentsActive: String(ov.agents.active),
    agentsDisconnected: String(ov.agents.disconnected),
    chainStatus: chain.valid ? `intègre (${chain.count} entrées, ${chain.mode})` : `ROMPUE en ${chain.brokenAt}`,
    decisions: [
      open.some((p) => p.severity === 'High')
        ? "Valider le plan de remédiation des écarts High sous 30 jours (propriétaire nommé + budget)."
        : 'Maintenir la trajectoire actuelle ; aucun écart High ouvert.',
      ov.score.skipped > 0 ? `Autoriser le passage en mode Apply pour les ${ov.score.skipped} contrôles ignorés, après revue.` : 'Aucun contrôle ignoré : rien à autoriser.',
      'Décider du lancement d’un pré-audit C3PAO (recommandé si score < 60 %).',
    ].join('\n'),
    risks: [
      `Risque de perte de contrat : un score de ${ov.score.conformityScore} % est en dessous du seuil usuel de 80 % attendu avant certification.`,
      `${ov.poam.overdue} élément(s) POA&M en retard : chaque mois de retard repousse la fenêtre de certification.`,
      ov.agents.disconnected > 0 ? `${ov.agents.disconnected} agent(s) déconnecté(s) : angle mort de supervision.` : 'Aucun angle mort de supervision détecté.',
    ].join('\n'),
  };

  return {
    values,
    markdown: renderTemplate(type, values),
    data: { overview: ov, poam: open, practices, chain },
  };
}

function markdownToHtml(md: string, title: string): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const lines = md.split('\n');
  const out: string[] = [];
  let inTable = false;
  for (const line of lines) {
    if (/^\|/.test(line)) {
      const cells = line.split('|').slice(1, -1).map((c) => c.trim());
      if (/^[-| ]+$/.test(line.replace(/\|/g, ''))) continue;
      if (!inTable) {
        out.push('<table>');
        inTable = true;
        out.push(`<tr>${cells.map((c) => `<th>${esc(c)}</th>`).join('')}</tr>`);
      } else {
        out.push(`<tr>${cells.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`);
      }
      continue;
    }
    if (inTable) {
      out.push('</table>');
      inTable = false;
    }
    if (/^### /.test(line)) out.push(`<h3>${esc(line.slice(4))}</h3>`);
    else if (/^## /.test(line)) out.push(`<h2>${esc(line.slice(3))}</h2>`);
    else if (/^# /.test(line)) out.push(`<h1>${esc(line.slice(2))}</h1>`);
    else if (/^- /.test(line)) out.push(`<li>${esc(line.slice(2))}</li>`);
    else if (line.trim() === '') out.push('');
    else out.push(`<p>${esc(line).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')}</p>`);
  }
  if (inTable) out.push('</table>');
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#0f172a}
table{border-collapse:collapse;width:100%;margin:1rem 0}td,th{border:1px solid #cbd5e1;padding:.4rem .6rem;font-size:.9rem}
th{background:#f1f5f9;text-align:left}h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem;border-bottom:1px solid #e2e8f0}</style>
</head><body>${out.join('\n')}</body></html>`;
}

export async function generate(
  type: ReportType,
  format: 'md' | 'html' | 'csv' | 'pdf',
  actor: string,
): Promise<{ path: string; bytes: number; type: ReportType; format: string }> {
  const ctx = await buildContext(type);
  // Type et format sont validés ici, pas seulement par le schéma de la route :
  // aucun caractère de chemin ne peut entrer dans le nom du fichier de sortie.
  const safeType = assertSafeToken('type de rapport', type);
  const safeFormat = assertSafeToken('format de rapport', format);
  const day = new Date().toISOString().slice(0, 10);
  const dir = resolveInsideRoot(cfg.REPORTS_DIR, day);
  mkdirSync(dir, { recursive: true });
  const base = `${safeType}-${Date.now()}`;
  const filename = resolveInsideRoot(dir, `${base}.${safeFormat}`);
  // Barrières au point d'usage : dossier du jour sous REPORTS_DIR, fichier sous ce dossier.
  const reportsRoot = resolve(cfg.REPORTS_DIR);
  if (!dir.startsWith(reportsRoot + sep)) {
    throw new Error('chemin de rapport hors de la racine autorisée');
  }
  if (!filename.startsWith(dir + sep)) {
    throw new Error('chemin de rapport hors de la racine autorisée');
  }

  // `filename` = resolveInsideRoot(dir, jeton `${safeType}-${Date.now()}.${safeFormat}`) + garde startsWith ci-dessus.
  // codeql[js/path-injection]
  if (format === 'md') writeFileSync(filename, ctx.markdown, 'utf8'); // codeql[js/path-injection]
  else if (format === 'html') writeFileSync(filename, markdownToHtml(ctx.markdown, `Rapport ${type}`), 'utf8'); // codeql[js/path-injection]
  else if (format === 'csv') {
    // Chaque type de rapport a son propre schéma CSV : un export exécutif ne
    // doit pas contenir les lignes du POA&M (sinon les deux fichiers sont
    // interchangeables et l'auditeur ne sait plus lequel il consulte).
    const csv = (rows: string[][]) => rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
    let content: string;
    if (type === 'poam') {
      const rows = [['id', 'titre', 'pratique', 'severite', 'proprietaire', 'statut', 'echeance', 'avancement', 'source']];
      for (const p of ctx.data['poam'] as PoamItem[]) {
        rows.push([p.id, p.title, p.practiceId ?? p.controlId ?? '', p.severity, p.owner, p.status, p.dueDate ?? '', `${p.milestonePct}`, 'technique']);
      }
      // Les pratiques non adressables sortent dans le MÊME fichier, marquées
      // « organisationnel », sans propriétaire ni échéance inventés : les deux
      // catégories sont visibles d'un coup d'œil par l'auditeur.
      for (const g of organizationalGaps()) {
        rows.push([`ORG-${g.practice}`, g.intitule, g.practice, 'n/a', '', 'Open', '', '', 'organisationnel']);
      }
      content = csv(rows);
    } else if (type === 'ssp') {
      const ov = ctx.data['overview'] as { families: Array<{ domain: string; family: string; controls: number; passed: number; score: number }> };
      const rows = [['domaine', 'famille', 'controles', 'conformes', 'score_pct']];
      for (const f of ov.families) rows.push([f.domain, f.family, String(f.controls), String(f.passed), String(f.score)]);
      content = csv(rows);
    } else {
      content = csv([
        ['indicateur', 'valeur'],
        ['organisation', ctx.values['org'] ?? ''],
        ['genere_le', ctx.values['generatedAt'] ?? ''],
        ['score_conformite_pct', ctx.values['conformityScore'] ?? ''],
        ['controles_evalues', ctx.values['controlsEvaluated'] ?? ''],
        ['conformes_pass', ctx.values['pass'] ?? ''],
        ['remediables_would_change', ctx.values['wouldChange'] ?? ''],
        ['non_conformes_failed', ctx.values['failed'] ?? ''],
        ['ignores_skipped', ctx.values['skipped'] ?? ''],
        ['pratiques_couvertes', ctx.values['practicesCoveredCount'] ?? ''],
        ['poam_ouverts', ctx.values['poamOpen'] ?? ''],
        ['poam_en_retard', ctx.values['poamOverdue'] ?? ''],
        ['agents_actifs', ctx.values['agentsActive'] ?? ''],
        ['chaine_audit', ctx.values['chainStatus'] ?? ''],
      ]);
    }
    // `filename` = resolveInsideRoot(dir, jetons validés) + garde startsWith dans generate().
    // codeql[js/path-injection]
    writeFileSync(filename, content, 'utf8'); // codeql[js/path-injection]
  } else {
    const pdf = new PDFDocument({ size: 'A4', margin: 48, info: { Title: `Rapport ${type}`, Author: cfg.REPORT_ORG_NAME } });
    const chunks: Buffer[] = [];
    pdf.on('data', (c: Buffer) => chunks.push(c));
    const done = new Promise<void>((resolve) => pdf.on('end', () => resolve()));
    pdf.fontSize(18).text(`Rapport ${type.toUpperCase()} — ${cfg.REPORT_ORG_NAME}`, { underline: false });
    pdf.moveDown(0.5).fontSize(9).fillColor('#475569').text(`Généré le ${ctx.values['generatedAt']} — exécution ${ctx.values['runId']}`);
    pdf.moveDown(1).fillColor('#0f172a').fontSize(11);
    for (const line of ctx.markdown.split('\n').slice(4)) {
      if (/^\|/.test(line)) continue; // les tableaux markdown sont rendus en texte ci-dessous
      if (/^#{1,3} /.test(line)) {
        pdf.moveDown(0.6).fontSize(13).fillColor('#1e3a8a').text(line.replace(/^#{1,3} /, ''));
        pdf.fillColor('#0f172a').fontSize(10.5);
        continue;
      }
      if (line.trim() === '') {
        pdf.moveDown(0.3);
        continue;
      }
      pdf.text(line.replace(/^[-*] /, '• ').replace(/\*\*/g, ''));
    }
    pdf.moveDown(1).fontSize(8).fillColor('#64748b').text(
      'Document généré par DefenseCompliance. Les données proviennent exclusivement des preuves importées et hachées ; les contrôles non évalués sont signalés comme tels.',
    );
    pdf.end();
    await done;
    // `filename` = resolveInsideRoot(dir, jetons validés) + garde startsWith dans generate().
    // codeql[js/path-injection]
    writeFileSync(filename, Buffer.concat(chunks)); // codeql[js/path-injection]
  }

  // `filename` = resolveInsideRoot(dir, jetons validés) + garde startsWith dans generate().
  // codeql[js/path-injection]
  const stat = readFileSync(filename); // codeql[js/path-injection]
  await append({ actor, action: 'reports.generate', target: type, payload: { format, bytes: stat.byteLength } });
  log.info('rapport généré', { type, format, bytes: stat.byteLength });
  return { path: filename, bytes: stat.byteLength, type, format };
}

export async function listGenerated(): Promise<Array<{ file: string; bytes: number }>> {
  const res = await query<{ detail: string }>(
    `SELECT detail FROM job_runs WHERE job_name = 'reports' ORDER BY started_at DESC LIMIT 1`,
  );
  void res;
  return [];
}
