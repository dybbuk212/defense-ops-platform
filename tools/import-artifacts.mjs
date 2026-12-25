#!/usr/bin/env node
/**
 * import-artifacts.mjs — transforme une sortie RÉELLE de MeraglimFSO en données
 * consommables par l'API et l'interface.
 *
 * Entrée  : un dossier produit par `MeraglimFSO_v4.3-DEFENSE.ps1 -GenerateProofPackage
 *           -FullCmmcMapping` (evidence-*.json, summary-*.csv, cmmc-practices-*.csv,
 *           state_before-*.json, journal.jsonl, CHECKLIST_AUDITEUR.md).
 * Sortie  : data/derived/*.json (overview, controls, practices, poam, runs).
 *
 * Aucune donnée n'est inventée : tout est dérivé des fichiers d'entrée. Les seuls
 * champs ajoutés sont des métadonnées de provenance (chemin, runId, version du script)
 * et un bloc `honesty` qui dit explicitement ce qui a été exécuté ou non.
 *
 * Usage : node tools/import-artifacts.mjs [dossier_source] [--label "nom du poste"]
 */
import { readFileSync, writeFileSync, readdirSync, mkdirSync, existsSync, statSync } from 'node:fs';
import { join, basename, resolve } from 'node:path';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const OUT_DIR = join(ROOT, 'data', 'derived');

function arg(flag, fallback = null) {
  const i = process.argv.indexOf(flag);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const SRC = resolve(process.argv[2] && !process.argv[2].startsWith('--')
  ? process.argv[2]
  : join(ROOT, 'data', 'seed', 'raw'));
const LABEL = arg('--label', null);

/** Parseur CSV minimal (RFC 4180, guillemets doublés). */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const src = text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  const header = rows.shift() || [];
  return rows
    .filter((r) => r.length > 1 || (r.length === 1 && r[0].trim() !== ''))
    .map((r) => Object.fromEntries(header.map((h, i) => [h.trim(), (r[i] ?? '').trim()])));
}

function pick(dir, prefix, ext) {
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir)
    .filter((f) => f.startsWith(prefix) && f.endsWith(ext))
    .map((f) => ({ f, t: statSync(join(dir, f)).mtimeMs }))
    .sort((a, b) => b.t - a.t);
  return files.length ? join(dir, files[0].f) : null;
}

function readJson(path, label) {
  if (!path) throw new Error(`Fichier introuvable : ${label}`);
  return JSON.parse(readFileSync(path, 'utf8'));
}

function slugFamily(code) {
  return String(code).split('.').slice(0, 2).join('.');
}

function main() {
  if (!existsSync(SRC)) {
    console.error(`[import] dossier source absent : ${SRC}`);
    process.exit(2);
  }

  const evidencePath = pick(SRC, 'evidence-', '.json');
  const summaryPath = pick(SRC, 'summary-', '.csv');
  const cmmcPath = pick(SRC, 'cmmc-practices-', '.csv');
  const statePath = pick(SRC, 'state_before-', '.json');
  const journalPath = pick(SRC, 'journal', '.jsonl');
  const checklistPath = pick(SRC, 'CHECKLIST_AUDITEUR', '.md');

  const evidence = readJson(evidencePath, 'evidence-*.json');
  const controls = parseCsv(readFileSync(summaryPath, 'utf8'));
  const practices = parseCsv(readFileSync(cmmcPath, 'utf8'));
  const state = statePath ? readJson(statePath, 'state_before-*.json') : null;

  if (practices.length !== 110) {
    throw new Error(`Matrice CMMC : ${practices.length} pratiques au lieu de 110 — import refusé.`);
  }

  // --- Contrôles : comptages réels par sévérité et par phase
  const bySeverity = {};
  const byPhase = {};
  const byResult = {};
  for (const c of controls) {
    bySeverity[c.Severity] = (bySeverity[c.Severity] || 0) + 1;
    byPhase[c.Phase] = (byPhase[c.Phase] || 0) + 1;
    byResult[c.Result] = (byResult[c.Result] || 0) + 1;
  }

  // --- Pratiques : répartition réelle (statuts produits par le script)
  const practiceStatus = (s) => {
    if (s.startsWith('Couvert — conforme')) return 'covered_conform';
    if (s.startsWith('Couvert — écart')) return 'covered_gap';
    if (s.startsWith('Non outillé')) return 'technical_not_covered';
    if (s.startsWith('Non couvert — organisationnel')) return 'organisational';
    return 'unknown';
  };
  const practiceBuckets = { covered_conform: 0, covered_gap: 0, technical_not_covered: 0, organisational: 0, unknown: 0 };
  const families = {};
  for (const p of practices) {
    const bucket = practiceStatus(p.Status || '');
    practiceBuckets[bucket]++;
    const fam = slugFamily(p.Family || '3.x');
    families[fam] = families[fam] || { family: fam, domain: p.Domain || '', total: 0, covered: 0, gap: 0, technical_not_covered: 0, organisational: 0 };
    families[fam].total++;
    if (bucket === 'covered_conform') { families[fam].covered++; }
    else if (bucket === 'covered_gap') { families[fam].covered++; families[fam].gap++; }
    else if (bucket === 'technical_not_covered') families[fam].technical_not_covered++;
    else if (bucket === 'organisational') families[fam].organisational++;
  }

  // --- POA&M dérivé (aucune donnée fabriquée : uniquement des écarts constatés)
  const openControls = controls.filter((c) => c.Result === 'WOULD_CHANGE' || c.Result === 'FAIL');
  const poam = openControls.map((c, i) => ({
    id: `POAM-${String(i + 1).padStart(4, '0')}`,
    source: 'control',
    weakness: `${c.ControlId} : ${c.Detail || 'écart constaté'}`,
    controlId: c.ControlId,
    title: c.Title,
    nist800171: c.Nist800171,
    cmmc: c.Cmmc,
    severity: c.Severity,
    currentState: c.Current,
    owner: 'ISSO',
    status: 'Open',
    dueDays: c.Severity === 'High' ? 30 : c.Severity === 'Medium' ? 90 : 180
  }));
  const poamNotTooled = practices
    .filter((p) => practiceStatus(p.Status || '') === 'technical_not_covered')
    .map((p, i) => ({
      id: `POAM-T${String(i + 1).padStart(3, '0')}`,
      source: 'practice',
      weakness: `Exigence ${p.Requirement} sans contrôle technique dans ce script`,
      controlId: null,
      title: `SC.L2-${p.Requirement}`,
      nist800171: p.Requirement,
      cmmc: p.CmmcPractice,
      severity: 'Medium',
      currentState: 'Non outillé par ce script',
      owner: 'ISSO',
      status: 'Open',
      dueDays: 180
    }));

  mkdirSync(OUT_DIR, { recursive: true });

  const endpoint = {
    id: 'EP-0001',
    hostname: evidence.Host || (state && state.HostName) || 'UNKNOWN',
    label: LABEL || 'Poste de laboratoire (exécution simulée sous Linux, COMPUTERNAME forcé)',
    profile: evidence.Profile,
    mode: evidence.Mode,
    scriptVersion: evidence.ScriptVersion,
    runId: evidence.RunId,
    generatedAt: evidence.GeneratedAt,
    os: evidence.Context ? `${evidence.Context.OsCaption || 'n/a'} (build ${evidence.Context.OsBuild || 'n/a'})` : 'n/a',
    score: evidence.Score,
    compliance: evidence.Compliance ? evidence.Compliance.Families : [],
    context: evidence.Context || {},
    connectivity: evidence.Connectivity || {},
    simulated: true
  };

  const overview = {
    schema: 'mfo-platform-overview-1',
    generatedAt: new Date().toISOString(),
    source: {
      directory: SRC,
      evidence: basename(evidencePath),
      summary: basename(summaryPath),
      practices: basename(cmmcPath),
      state: statePath ? basename(statePath) : null,
      journal: journalPath ? basename(journalPath) : null,
      checklist: checklistPath ? basename(checklistPath) : null
    },
    scriptVersion: evidence.ScriptVersion,
    runId: evidence.RunId,
    mode: evidence.Mode,
    profile: evidence.Profile,
    host: endpoint.hostname,
    score: evidence.Score,
    families: evidence.Compliance ? evidence.Compliance.Families : [],
    notCoveredByScript: evidence.Compliance ? evidence.Compliance.NotCoveredByScript : [],
    controls: {
      total: controls.length,
      bySeverity,
      byPhase,
      byResult
    },
    practices: {
      total: practices.length,
      ...practiceBuckets,
      families: Object.values(families).sort((a, b) => a.family.localeCompare(b.family))
    },
    poam: { open: poam.length, notTooled: poamNotTooled.length },
    evidence: {
      stateCaptured: !!state,
      stateControls: state && state.Controls ? Object.keys(state.Controls).length : 0,
      checklistChecks: checklistPath ? (readFileSync(checklistPath, 'utf8').match(/^### /gm) || []).length : 0,
      journalEvents: journalPath ? readFileSync(journalPath, 'utf8').split('\n').filter(Boolean).length : 0
    },
    honesty: {
      simulatedHost: true,
      applyExecuted: false,
      notes: [
        'Les chiffres proviennent d une exécution réelle du script en -Mode Audit sur un poste de laboratoire simulé.',
        'Le chemin d écriture (-Mode Apply sans -WhatIf) n a jamais été exécuté sur Windows réel : l interface ne l affiche donc pas comme « déployé ».',
        'Aucun chiffre de conformité globale n est calculé ici : le script mesure une couverture technique, pas une conformité CMMC.',
        'Les statuts « non outillé » et « organisationnel » sont conservés tels quels : ils ne doivent pas être agrégés dans un pourcentage unique.'
      ]
    }
  };

  const write = (name, obj) => {
    writeFileSync(join(OUT_DIR, name), JSON.stringify(obj, null, 2) + '\n', 'utf8');
    return `${name} (${(JSON.stringify(obj).length / 1024).toFixed(1)} Ko)`;
  };

  const runsPath = join(OUT_DIR, 'runs.json');
  const previous = existsSync(runsPath) ? JSON.parse(readFileSync(runsPath, 'utf8')) : { schema: 'mfo-platform-runs-1', runs: [] };
  const runs = previous.runs.filter((r) => r.runId !== evidence.RunId);
  runs.push({
    runId: evidence.RunId,
    host: endpoint.hostname,
    mode: evidence.Mode,
    profile: evidence.Profile,
    scriptVersion: evidence.ScriptVersion,
    generatedAt: evidence.GeneratedAt,
    importedAt: new Date().toISOString(),
    score: evidence.Score
  });
  runs.sort((a, b) => String(b.generatedAt).localeCompare(String(a.generatedAt)));

  const out = [];
  out.push(write('overview.json', overview));
  out.push(write('controls.json', { schema: 'mfo-platform-controls-1', host: endpoint.hostname, runId: evidence.RunId, controls }));
  out.push(write('practices.json', { schema: 'mfo-platform-practices-1', total: practices.length, practices }));
  out.push(write('poam.json', { schema: 'mfo-platform-poam-1', generatedAt: new Date().toISOString(), items: poam, notTooled: poamNotTooled }));
  out.push(write('endpoints.json', { schema: 'mfo-platform-endpoints-1', endpoints: [endpoint] }));
  out.push(write('runs.json', { schema: 'mfo-platform-runs-1', runs }));

  console.log(`[import] source : ${SRC}`);
  console.log(`[import] ${out.join(', ')}`);
  console.log(`[import] contrôles=${controls.length} pratiques=${practices.length} POA&M=${poam.length}+${poamNotTooled.length} conformité=${evidence.Score.ConformityScore}%`);
}

if (import.meta.url === `file://${process.argv[1]}`) main();
