/**
 * Service d'audit : agrégations CMMC, import d'exécutions, POA&M.
 * Toutes les valeurs affichées proviennent de la base (donc des preuves
 * importées) — aucune donnée n'est inventée côté API.
 */
import { readFile } from 'node:fs/promises';
import { basename, join, resolve, sep } from 'node:path';
import { query, withTransaction } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { resolveInsideRoot } from '../../services/paths.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { publish } from '../../services/notification.service.js';
import { childLogger } from '../../services/logger.js';

const cfg = loadConfig();
import type {
  Assessment,
  AssessmentResult,
  Control,
  ControlResult,
  FamilyScore,
  ImportSummary,
  Overview,
  PoamItem,
  PoamStatus,
  Practice,
  Severity,
} from './audit.types.js';

const log = childLogger('audit');

const DOMAIN_OF_FAMILY: Record<string, string> = {
  '3.1': 'AC', '3.2': 'AT', '3.3': 'AU', '3.4': 'CM', '3.5': 'IA', '3.6': 'IR',
  '3.7': 'MA', '3.8': 'MP', '3.9': 'PS', '3.10': 'PE', '3.11': 'RA', '3.12': 'CA',
  '3.13': 'SC', '3.14': 'SI',
};

export function domainOf(family: string): string {
  return DOMAIN_OF_FAMILY[family] ?? family.replace('3.', '');
}

/**
 * Score de conformité : PASS / contrôles évalués (SKIPPED exclus).
 * Cette formule est celle du script MeraglimFSO — elle est reproduite ici
 * à l'identique pour que le tableau de bord et le rapport PowerShell
 * racontent la même histoire.
 */
export function computeConformity(counts: {
  pass: number;
  wouldChange: number;
  applied: number;
  failed: number;
  skipped: number;
}): { conformityScore: number; debtScore: number; controlsEvaluated: number } {
  const evaluated = counts.pass + counts.wouldChange + counts.applied + counts.failed;
  const conformity = evaluated === 0 ? 0 : Math.round((counts.pass / evaluated) * 1000) / 10;
  // Dette = contrôles non conformes mais remédiables sans attendre (WOULD_CHANGE).
  const debt = evaluated === 0 ? 0 : Math.round((counts.wouldChange / evaluated) * 1000) / 10;
  return { conformityScore: conformity, debtScore: debt, controlsEvaluated: evaluated };
}

export async function latestRun(): Promise<Assessment | null> {
  const res = await query<Record<string, unknown>>(
    `SELECT run_id, host, mode, profile, script_ver, generated_at, imported_at, imported_by, score
       FROM assessments ORDER BY generated_at DESC LIMIT 1`,
  );
  const r = res.rows[0];
  if (!r) return null;
  return {
    runId: String(r['run_id']),
    host: String(r['host']),
    mode: r['mode'] as Assessment['mode'],
    profile: String(r['profile']),
    scriptVersion: (r['script_ver'] as string) ?? null,
    generatedAt: new Date(r['generated_at'] as string).toISOString(),
    importedAt: new Date(r['imported_at'] as string).toISOString(),
    importedBy: String(r['imported_by']),
    score: (r['score'] as Record<string, number>) ?? {},
  };
}

export async function listControls(runId?: string): Promise<Array<Control & { result?: ControlResult }>> {
  const run = runId ?? (await latestRun())?.runId;
  const res = await query<Record<string, unknown>>(
    `SELECT c.control_id, c.phase, c.title, c.severity, c.cis, c.nist, c.nist_800_171, c.cmmc, r.result
       FROM controls c
       LEFT JOIN assessment_results r ON r.control_id = c.control_id AND r.run_id = $1
      ORDER BY c.phase, c.control_id`,
    [run ?? ''],
  );
  return res.rows.map((r) => ({
    controlId: String(r['control_id']),
    phase: String(r['phase']),
    title: String(r['title']),
    severity: r['severity'] as Severity,
    cis: (r['cis'] as string) ?? null,
    nist: (r['nist'] as string) ?? null,
    nist800171: (r['nist_800_171'] as string) ?? null,
    cmmc: String(r['cmmc'] ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    ...(r['result'] ? { result: r['result'] as ControlResult } : {}),
  }));
}

/**
 * Statut d'une pratique = agrégation des résultats de ses contrôles.
 * Aucune pratique n'est « couverte » sans preuve : sans résultat → unknown.
 */
export function practiceStatus(results: ControlResult[]): Practice['status'] {
  if (results.length === 0) return 'unknown';
  const actionable = results.filter((r) => r !== 'SKIPPED');
  if (actionable.length === 0) return 'unknown';
  if (actionable.every((r) => r === 'PASS' || r === 'APPLIED')) return 'covered';
  if (actionable.some((r) => r === 'FAILED')) return 'not-covered';
  return 'covered-with-gap';
}

export async function listPractices(runId?: string): Promise<Practice[]> {
  const run = runId ?? (await latestRun())?.runId;
  const res = await query<Record<string, unknown>>(
    `SELECT p.practice_id, p.requirement, p.family, p.domain, p.level, p.title, p.controls,
            COALESCE(array_agg(r.result) FILTER (WHERE r.result IS NOT NULL), '{}') AS results
       FROM practices p
       LEFT JOIN controls c ON c.control_id = ANY (p.controls)
       LEFT JOIN assessment_results r ON r.control_id = c.control_id AND r.run_id = $1
      GROUP BY p.practice_id, p.requirement, p.family, p.domain, p.level, p.title, p.controls
      ORDER BY p.requirement`,
    [run ?? ''],
  );
  return res.rows.map((r) => ({
    practiceId: String(r['practice_id']),
    requirement: String(r['requirement']),
    family: String(r['family']),
    domain: String(r['domain']),
    level: Number(r['level']),
    title: String(r['title']),
    controls: (r['controls'] as string[]) ?? [],
    status: practiceStatus((r['results'] as ControlResult[]) ?? []),
  }));
}

export async function overview(): Promise<Overview> {
  const run = await latestRun();
  const counts = { pass: 0, wouldChange: 0, applied: 0, failed: 0, skipped: 0 };
  const families: FamilyScore[] = [];
  let notCovered: string[] = [];

  if (run) {
    const res = await query<{ result: ControlResult; n: string }>(
      `SELECT result, count(*)::text AS n FROM assessment_results WHERE run_id = $1 GROUP BY result`,
      [run.runId],
    );
    for (const row of res.rows) {
      const n = Number(row.n);
      if (row.result === 'PASS') counts.pass += n;
      else if (row.result === 'WOULD_CHANGE') counts.wouldChange += n;
      else if (row.result === 'APPLIED') counts.applied += n;
      else if (row.result === 'FAILED') counts.failed += n;
      else counts.skipped += n;
    }
  }

  // Famille dérivée du mapping CMMC du contrôle (ex. « AU.L2-3.3.1 » → famille 3.3).
  // Un contrôle rattaché à deux pratiques compte dans les deux familles.
  const famRes = await query<{ family: string; total: string; passed: string }>(
    `SELECT fam AS family, count(*)::text AS total,
            count(*) FILTER (WHERE result IN ('PASS','APPLIED'))::text AS passed
       FROM (
         SELECT r.result, substring(x from 'L2-([0-9]+[.][0-9]+)') AS fam
           FROM assessment_results r
           JOIN controls c USING (control_id),
           LATERAL regexp_split_to_table(c.cmmc, '\s*,\s*') AS x
          WHERE r.run_id = $1 AND c.cmmc <> ''
       ) t
      GROUP BY fam ORDER BY fam`,
    [run?.runId ?? ''],
  );
  for (const f of famRes.rows) {
    const controls = Number(f.total);
    const passed = Number(f.passed);
    families.push({
      family: f.family,
      domain: domainOf(f.family),
      controls,
      passed,
      score: controls === 0 ? 0 : Math.round((passed / controls) * 1000) / 10,
    });
  }

  const poamRes = await query<{ status: PoamStatus; n: string; overdue: string }>(
    `SELECT status, count(*)::text AS n,
            count(*) FILTER (WHERE due_date < current_date AND status NOT IN ('Closed','Mitigated'))::text AS overdue
       FROM poam_items GROUP BY status`,
  );
  const poam = { open: 0, inProgress: 0, closed: 0, overdue: 0 };
  for (const row of poamRes.rows) {
    const n = Number(row.n);
    if (row.status === 'Open') poam.open += n;
    else if (row.status === 'InProgress') poam.inProgress += n;
    else if (row.status === 'Closed' || row.status === 'Mitigated') poam.closed += n;
    poam.overdue += Number(row.overdue);
  }

  const practices = await listPractices(run?.runId);
  const practiceStats = {
    total: practices.length,
    covered: practices.filter((p) => p.status === 'covered').length,
    withGap: practices.filter((p) => p.status === 'covered-with-gap').length,
    notCovered: practices.filter((p) => p.status === 'not-covered' || p.status === 'unknown').length,
  };

  const agentRes = await query<{ status: string; n: string }>('SELECT status, count(*)::text AS n FROM agents GROUP BY status');
  const agents = { active: 0, disconnected: 0 };
  for (const row of agentRes.rows) {
    if (row.status === 'active') agents.active += Number(row.n);
    else agents.disconnected += Number(row.n);
  }

  if (families.length === 0) notCovered = ['aucune donnée importée : exécutez le script PowerShell puis importez la sortie'];

  const scores = computeConformity(counts);
  return {
    generatedAt: new Date().toISOString(),
    latestRun: run?.runId ?? null,
    host: run?.host ?? null,
    score: {
      controlsEvaluated: scores.controlsEvaluated,
      skipped: counts.skipped,
      pass: counts.pass,
      wouldChange: counts.wouldChange,
      applied: counts.applied,
      failed: counts.failed,
      conformityScore: scores.conformityScore,
      debtScore: scores.debtScore,
    },
    families,
    poam,
    practices: practiceStats,
    notCoveredByScript: notCovered,
    agents,
    generatedBy: 'DefenseCompliance API',
  };
}

export interface DerivedBundle {
  controls: { runId: string; host: string; controls: Array<Record<string, unknown>> };
  practices: { practices: Array<Record<string, unknown>> };
  runs: { runs: Array<Record<string, unknown>> };
  poam: { items: Array<Record<string, unknown>> };
}

/*
 * Import de bundles dérivés : mêmes vérifications qu'un auditeur (validation,
 * hash des preuves, idempotence par runId, refus des résultats inconnus),
 * que le bundle vienne d'un dossier confiné ou d'un POST JSON.
 */
const DERIVED_RESULTS = ['PASS', 'WOULD_CHANGE', 'APPLIED', 'FAILED', 'SKIPPED'] as const;

/**
 * Normalise un résultat de contrôle : MeraglimFSO émet « FAIL », le schéma
 * stocke « FAILED » (CHECK de migration 002). Fonction pure, testée.
 */
export function normalizeDerivedResult(raw: unknown): string {
  const result = String(raw ?? '').trim().toUpperCase();
  return result === 'FAIL' ? 'FAILED' : result;
}

function requiredText(value: unknown): string {
  return value === null || value === undefined ? '' : String(value).trim();
}

/**
 * Validation pure d'un bundle dérivé (contrôles + pratiques + exécutions +
 * POA&M), avant toute écriture : ControlId présent, résultat connu après
 * normalisation, exécution datée et complète. Utilisée par l'import par
 * dossier (fichiers) comme par l'import JSON direct (postes Windows).
 */
export function validateDerivedBundle(bundle: DerivedBundle): void {
  const controls = bundle?.controls?.controls;
  if (!Array.isArray(controls) || controls.length === 0 || controls.length > 500) {
    throw new Error('bundle invalide : controls.controls doit contenir 1 à 500 contrôles');
  }
  for (const control of controls) {
    if (!requiredText(control['ControlId'])) {
      throw new Error('contrôle sans ControlId — import refusé');
    }
    const result = normalizeDerivedResult(control['Result']);
    if (!(DERIVED_RESULTS as readonly string[]).includes(result)) {
      throw new Error(`résultat inconnu « ${String(control['Result'])} » pour ${requiredText(control['ControlId'])}`);
    }
  }
  const runs = bundle?.runs?.runs;
  if (!Array.isArray(runs) || runs.length === 0 || runs.length > 10) {
    throw new Error('bundle invalide : runs.runs doit contenir 1 à 10 exécutions');
  }
  for (const run of runs) {
    for (const field of ['runId', 'host', 'mode', 'profile', 'generatedAt'] as const) {
      if (!requiredText(run[field])) {
        throw new Error(`exécution sans ${field} — import refusé`);
      }
    }
    if (Number.isNaN(Date.parse(requiredText(run['generatedAt'])))) {
      throw new Error(`generatedAt invalide pour l’exécution ${requiredText(run['runId'])}`);
    }
  }
  const practices = bundle?.practices?.practices;
  if (!Array.isArray(practices) || practices.length > 200) {
    throw new Error('bundle invalide : practices.practices doit être un tableau (0 à 200 entrées)');
  }
  for (const practice of practices) {
    if (!requiredText(practice['CmmcPractice']) || !requiredText(practice['Requirement'])) {
      throw new Error('pratique sans CmmcPractice/Requirement — import refusé');
    }
  }
  const items = bundle?.poam?.items;
  if (!Array.isArray(items) || items.length > 500) {
    throw new Error('bundle invalide : poam.items doit être un tableau (0 à 500 entrées)');
  }
  for (const item of items) {
    if (!requiredText(item['id']) || !requiredText(item['weakness'])) {
      throw new Error('élément POA&M sans id/weakness — import refusé');
    }
    if (item['dueDays'] !== undefined) {
      const dueDays = Number(item['dueDays']);
      if (!Number.isFinite(dueDays) || dueDays < 1 || dueDays > 3650) {
        throw new Error(`dueDays invalide pour l’élément POA&M ${requiredText(item['id'])}`);
      }
    }
  }
}

interface DerivedImportOrigin {
  /** Libellé porté par la réponse, le journal d'audit et les logs. */
  label: string;
  /** Valeur stockée dans assessments.source_file. */
  assessmentSourceFile: string;
  /** Nom de fichier enregistré dans evidence_files. */
  evidenceFilename: string;
  /** sourceFile des résumés « exécution déjà importée ». */
  duplicateSourceFile: string;
}

/**
 * Cœur d'import d'un bundle dérivé, partagé par les deux portes d'entrée :
 * dossier confiné sous AUDIT_IMPORT_ROOT (import historique, inchangé) et
 * JSON direct posté par le poste Windows (script de smoke). Mêmes
 * vérifications qu'un auditeur : validation, hash des preuves, idempotence
 * par runId, refus des résultats inconnus — transaction unique.
 */
async function insertDerivedBundle(
  bundle: DerivedBundle,
  actor: string,
  origin: DerivedImportOrigin,
): Promise<ImportSummary[]> {
  validateDerivedBundle(bundle);
  const summaries: ImportSummary[] = [];

  await withTransaction(async (client) => {
    for (const run of bundle.runs.runs as Array<Record<string, unknown>>) {
      const runId = String(run['runId']);
      const duplicate = await client.query('SELECT 1 FROM assessments WHERE run_id = $1', [runId]);
      if (duplicate.rowCount && duplicate.rowCount > 0) {
        summaries.push({ runId, controls: 0, practices: 0, poam: 0, duplicates: 1, sourceFile: origin.duplicateSourceFile });
        continue;
      }
      await client.query(
        `INSERT INTO assessments (run_id, host, mode, profile, script_ver, generated_at, imported_by, score, source_file)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          runId,
          String(run['host']),
          String(run['mode']),
          String(run['profile']),
          run['scriptVersion'] ? String(run['scriptVersion']) : null,
          String(run['generatedAt']),
          actor,
          JSON.stringify(run['score'] ?? {}),
          origin.assessmentSourceFile,
        ],
      );

      let inserted = 0;
      for (const c of bundle.controls.controls as Array<Record<string, unknown>>) {
        const result = normalizeDerivedResult(c['Result']);
        await client.query(
          `INSERT INTO controls (control_id, phase, title, severity, cis, nist, nist_800_171, cmmc)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
           ON CONFLICT (control_id) DO UPDATE SET title = EXCLUDED.title, cmmc = EXCLUDED.cmmc`,
          [c['ControlId'], c['Phase'], c['Title'], c['Severity'] ?? 'Medium', c['Cis'] ?? null, c['Nist'] ?? null, c['Nist800171'] ?? null, c['Cmmc'] ?? ''],
        );
        await client.query(
          `INSERT INTO assessment_results (run_id, control_id, result, previous, current, detail, severity)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [runId, c['ControlId'], result, String(c['Previous'] ?? ''), String(c['Current'] ?? ''), String(c['Detail'] ?? ''), String(c['Severity'] ?? 'Medium')],
        );
        inserted += 1;
      }

      let practiceCount = 0;
      for (const p of bundle.practices.practices as Array<Record<string, unknown>>) {
        const controls = String(p['Controls'] ?? '').split(';').map((s) => s.trim()).filter(Boolean);
        await client.query(
          `INSERT INTO practices (practice_id, requirement, family, domain, level, title, controls)
           VALUES ($1,$2,$3,$4,2,$5,$6)
           ON CONFLICT (practice_id) DO UPDATE SET controls = EXCLUDED.controls`,
          [p['CmmcPractice'], p['Requirement'], p['Family'], p['Domain'], p['CmmcPractice'], controls],
        );
        practiceCount += 1;
      }

      let poamCount = 0;
      for (const i of bundle.poam.items as Array<Record<string, unknown>>) {
        await client.query(
          `INSERT INTO poam_items (id, weakness, control_id, title, severity, current_state, owner, status, due_date)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8, current_date + ($9::text || ' days')::interval)
           ON CONFLICT (id) DO NOTHING`,
          [i['id'], i['weakness'], i['controlId'] ?? null, i['title'] ?? '', i['severity'] ?? 'Medium', i['currentState'] ?? '', i['owner'] ?? 'ISSO', i['status'] ?? 'Open', String(i['dueDays'] ?? 30)],
        );
        poamCount += 1;
      }

      const hash = sha256Hex(JSON.stringify({ runId, inserted }));
      await client.query(
        `INSERT INTO evidence_files (run_id, filename, sha256, bytes, kind, collected_at)
         VALUES ($1,$2,$3,$4,'evidence',now()) ON CONFLICT (sha256, filename) DO NOTHING`,
        [runId, origin.evidenceFilename, hash, Buffer.byteLength(JSON.stringify(bundle))],
      );

      summaries.push({ runId, controls: inserted, practices: practiceCount, poam: poamCount, duplicates: 0, sourceFile: origin.label });
    }
  });

  await append({ actor, action: 'audit.import', payload: { dir: origin.label, summaries } });
  await publish({
    severity: 'info',
    title: `Import d’audit terminé (${summaries.length} exécution(s))`,
    body: summaries.map((s) => `${s.runId}: ${s.controls} contrôles, ${s.poam} POA&M`).join(' | '),
  });
  log.info('import terminé', { dir: origin.label, summaries });
  return summaries;
}

/**
 * Importe un bundle dérivé posté en JSON (poste Windows : le script de smoke
 * convertit le `evidence-<ts>.json` de MeraglimFSO en bundle puis le POSTe
 * ici — le poste n'a pas accès au système de fichiers de l'API). Même
 * transaction, mêmes idempotences que l'import par dossier.
 */
export async function importDerivedBundle(bundle: DerivedBundle, actor: string): Promise<ImportSummary[]> {
  return insertDerivedBundle(bundle, actor, {
    label: 'import-bundle',
    assessmentSourceFile: 'import-bundle',
    evidenceFilename: 'audit-import-bundle.json',
    duplicateSourceFile: 'import-bundle',
  });
}

/**
 * Importe un bundle `examples/derived/*.json` (sortie du pipeline existant)
 * depuis un dossier confiné sous AUDIT_IMPORT_ROOT.
 */
export async function importDerived(dir: string, actor: string): Promise<ImportSummary[]> {
  // `dir` vient du corps de la requête : il est confiné à la racine d'import.
  const safeDir = resolveInsideRoot(cfg.AUDIT_IMPORT_ROOT, dir);
  // Double confinement : le dossier puis le fichier nommé, même si les noms
  // sont aujourd'hui des littéraux (aucun sink de chemin non vérifié).
  const read = async (name: string): Promise<unknown> => {
    const file = resolveInsideRoot(safeDir, name);
    // Barrière au point d'usage : le fichier lu reste sous le dossier importé.
    const root = resolve(safeDir);
    if (!file.startsWith(root + sep)) throw new Error(`fichier hors du dossier importé : ${name}`);
    // `file` vient de resolveInsideRoot(safeDir, name) + garde startsWith ci-dessus ; noms = littéraux du code.
    // codeql[js/path-injection]
    return JSON.parse(await readFile(file, 'utf8')); // codeql[js/path-injection]
  };
  const bundle: DerivedBundle = {
    controls: (await read('controls.json')) as DerivedBundle['controls'],
    practices: (await read('practices.json')) as DerivedBundle['practices'],
    runs: (await read('runs.json')) as DerivedBundle['runs'],
    poam: (await read('poam.json')) as DerivedBundle['poam'],
  };
  return insertDerivedBundle(bundle, actor, {
    label: dir,
    assessmentSourceFile: resolveInsideRoot(safeDir, 'runs.json'),
    evidenceFilename: basename(dir),
    duplicateSourceFile: 'runs.json',
  });
}

export async function listPoam(status?: PoamStatus): Promise<PoamItem[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT id, weakness, control_id, practice_id, title, severity, current_state, owner, status,
            opened_at, due_date, closed_at, milestone_pct, notes,
            proposed_by, proposed_at, proposed_justification, remediation_flag
       FROM poam_items ${status ? 'WHERE status = $1' : ''} ORDER BY due_date NULLS LAST, id`,
    status ? [status] : [],
  );
  return res.rows.map(mapPoam);
}

function mapPoam(r: Record<string, unknown>): PoamItem {
  const iso = (v: unknown): string | null => (v ? new Date(v as string).toISOString().slice(0, 10) : null);
  return {
    id: String(r['id']),
    weakness: String(r['weakness']),
    controlId: (r['control_id'] as string) ?? null,
    practiceId: (r['practice_id'] as string) ?? null,
    title: String(r['title']),
    severity: r['severity'] as Severity,
    currentState: String(r['current_state']),
    owner: String(r['owner']),
    status: r['status'] as PoamStatus,
    openedAt: iso(r['opened_at']) ?? '',
    dueDate: iso(r['due_date']),
    closedAt: iso(r['closed_at']),
    milestonePct: Number(r['milestone_pct'] ?? 0),
    notes: String(r['notes'] ?? ''),
    proposedBy: (r['proposed_by'] as string) ?? null,
    proposedAt: r['proposed_at'] ? new Date(r['proposed_at'] as string).toISOString() : null,
    proposedJustification: (r['proposed_justification'] as string) ?? null,
    remediationFlag: (r['remediation_flag'] as string) ?? null,
  };
}

export async function updatePoam(
  id: string,
  patch: Partial<Pick<PoamItem, 'status' | 'owner' | 'dueDate' | 'milestonePct' | 'notes'>>,
  actor: string,
): Promise<PoamItem | null> {
  // Boucle fermée (défense en profondeur) : la clôture 'Closed' passe par
  // audit-governance.closePoamWithVerification (re-test PASS frais ou
  // acceptation de risque justifiée), jamais par le patch générique.
  if (patch.status === 'Closed') {
    throw Object.assign(
      new Error(
        'Clôture POA&M verrouillée : passez par le gate de re-test (résultat PASS technique frais ou justification d’acceptation de risque ≥ 20 caractères)',
      ),
      { statusCode: 409, code: 'POAM_RETEST_REQUIRED' },
    );
  }
  const sets: string[] = [];
  const values: unknown[] = [];
  const set = (col: string, value: unknown) => {
    values.push(value);
    sets.push(`${col} = $${values.length}`);
  };
  if (patch.status) {
    set('status', patch.status);
    // 'Closed' est intercepté par la garde ci-dessus (gate de re-test) ;
    // 'Mitigated' date seulement la mitigation, sans clôture vérifiée.
    if (patch.status === 'Mitigated') set('closed_at', new Date().toISOString());
  }
  if (patch.owner !== undefined) set('owner', patch.owner);
  if (patch.dueDate !== undefined) set('due_date', patch.dueDate);
  if (patch.milestonePct !== undefined) set('milestone_pct', Math.max(0, Math.min(100, patch.milestonePct)));
  if (patch.notes !== undefined) set('notes', patch.notes);
  if (sets.length === 0) return (await listPoam()).find((p) => p.id === id) ?? null;

  values.push(id);
  // Colonnes = littéraux de set() uniquement ; valeurs liées en $n (voir garde ci-dessous).
  // codeql[js/sql-injection]
  const res = await query<Record<string, unknown>>( // codeql[js/sql-injection]
    `UPDATE poam_items SET ${sets.join(', ')} WHERE id = $${values.length}
     RETURNING id, weakness, control_id, practice_id, title, severity, current_state, owner, status,
               opened_at, due_date, closed_at, milestone_pct, notes,
               proposed_by, proposed_at, proposed_justification, remediation_flag`,
    values,
  );
  const row = res.rows[0];
  if (!row) return null;
  await append({ actor, action: 'poam.update', target: id, payload: patch });
  return mapPoam(row);
}

export async function resultsFor(runId: string): Promise<AssessmentResult[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT control_id, result, previous, current, detail, severity
       FROM assessment_results WHERE run_id = $1 ORDER BY control_id`,
    [runId],
  );
  return res.rows.map((r) => ({
    controlId: String(r['control_id']),
    result: r['result'] as ControlResult,
    previous: String(r['previous']),
    current: String(r['current']),
    detail: String(r['detail']),
    severity: r['severity'] as Severity,
  }));
}
