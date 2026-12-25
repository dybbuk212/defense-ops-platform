/**
 * tests.mjs — tests d'intégration, exécutables sans dépendance : `node --test server/`
 * Ils vérifient les invariants qui comptent : 110 pratiques, cohérence des compteurs,
 * refus des plans dangereux, intégrité du journal d'audit.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdtempSync, appendFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { AuditLog } from './audit.mjs';
import { buildPlan } from './plan.mjs';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const PORT = 8099;
const BASE = `http://127.0.0.1:${PORT}`;
let child;

before(async () => {
  child = spawn(process.execPath, [join(ROOT, 'server', 'server.mjs')], {
    env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1' },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stderr.on('data', (d) => process.stderr.write(`[server] ${d}`));
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return;
    } catch { /* pas encore prêt */ }
    await sleep(150);
  }
  throw new Error('serveur non démarré');
});

after(() => { if (child) child.kill('SIGTERM'); });

const getJson = async (path) => {
  const r = await fetch(BASE + path);
  return { status: r.status, body: await r.json() };
};
const postJson = async (path, payload) => {
  const r = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-actor': 'test-suite' },
    body: JSON.stringify(payload)
  });
  return { status: r.status, body: await r.json() };
};

test('santé du service', async () => {
  const { status, body } = await getJson('/api/health');
  assert.equal(status, 200);
  assert.equal(body.status, 'ok');
  assert.equal(body.derivedData, true, 'les données doivent être importées (tools/import-artifacts.mjs)');
});

test('overview : provenance et cohérence du score', async () => {
  const { status, body } = await getJson('/api/overview');
  assert.equal(status, 200);
  assert.match(body.scriptVersion, /^4\.\d+\.\d+-DEFENSE$/, 'version du script exposée par la preuve');
  assert.equal(body.practices.total, 110);
  // Sémantique réelle du moteur de score : ControlsEvaluated exclut les contrôles
  // hors profil (SKIPPED). Pass + WouldChange + Failed === ControlsEvaluated,
  // et le catalogue complet = ControlsEvaluated + Skipped.
  assert.equal(
    body.score.Pass + body.score.WouldChange + body.score.Failed,
    body.score.ControlsEvaluated,
    'statuts mesurés == contrôles évalués'
  );
  assert.equal(
    body.score.ControlsEvaluated + body.score.Skipped,
    body.controls.total,
    'contrôles évalués + hors profil == catalogue complet'
  );
  assert.ok(body.honesty.notes.length >= 3, 'le bloc honesty doit rester présent');
  assert.equal(body.honesty.applyExecuted, false, 'Apply réel non exécuté : ne pas prétendre le contraire');
});

test('matrice : exactement 110 pratiques, aucun statut inconnu', async () => {
  const { status, body } = await getJson('/api/practices');
  assert.equal(status, 200);
  assert.equal(body.practices.length, 110);
  for (const p of body.practices) {
    assert.ok(p.Requirement && p.CmmcPractice, 'chaque pratique a son exigence et son identifiant CMMC');
    assert.ok(!String(p.Status).includes('undefined'));
  }
  const { body: o } = await getJson('/api/overview');
  const sum = o.practices.covered_conform + o.practices.covered_gap + o.practices.technical_not_covered + o.practices.organisational;
  assert.equal(sum, 110, 'les quatre compteurs doivent couvrir les 110 pratiques, sans recouvrement');
});

test('stats statiques servies', async () => {
  const index = await fetch(`${BASE}/`);
  assert.equal(index.status, 200);
  assert.match(await index.text(), /Defense Ops/);
  const logo = await fetch(`${BASE}/assets/logo.jpeg`);
  assert.equal(logo.status, 200);
  assert.match(logo.headers.get('content-type'), /image\/jpeg/);
});

test('plan : refusé si le SIEM n est pas le bastion (le piège qui isole le poste)', async () => {
  const { status, body } = await postJson('/api/plan', {
    hostname: 'POSTE-DEMO',
    profile: 'DefenseStandard',
    bastionIp: '10.0.0.1',
    wazuhManagerIp: '10.0.0.50',
    enableStrictBastionRouting: true
  });
  assert.equal(status, 422);
  assert.equal(body.executable, false);
  assert.ok(body.errors.some((e) => /Wazuh/.test(e) && /bastion/i.test(e)), 'message explicite attendu');
});

test('plan : refusé sans exécution Audit importée pour ce poste', async () => {
  const { status, body } = await postJson('/api/plan', { hostname: 'POSTE-INCONNU', profile: 'DefenseStandard' });
  assert.equal(status, 422);
  assert.ok(body.errors.some((e) => /Audit/.test(e)));
});

test('plan : accepté quand les garde-fous sont respectés, sans -Force implicite', async () => {
  const { status, body } = await postJson('/api/plan', {
    hostname: 'POSTE-DEMO',
    profile: 'DefenseStandard',
    bastionIp: '10.0.0.50',
    wazuhManagerIp: '10.0.0.50',
    enableStrictBastionRouting: true,
    enableForcedProxy: true,
    proxyServer: '10.0.0.50',
    proxyPort: 3128,
    bastionProbePort: 3128,
    domainJoined: false
  });
  assert.equal(status, 200);
  assert.equal(body.executable, true);
  assert.ok(body.warnings.some((w) => /Wazuh/.test(w)), 'avertissement agent/SIEM attendu');
  const allCommands = body.steps.map((s) => s.command).join(' ');
  assert.ok(!/-Force\b/.test(allCommands), 'aucun -Force proposé par défaut');
  assert.ok(/WhatIf/.test(allCommands), 'une étape de simulation doit exister');
  assert.ok(/Rollback/.test(allCommands), 'une étape de retour arrière doit exister');
  assert.ok(/RECOVERY|DefaultOutboundAction Allow/.test(allCommands), 'procédure de secours hors bande incluse');
});

test('plan : FIPS sur domaine lève un avertissement Kerberos', async () => {
  const { body } = await postJson('/api/plan', {
    hostname: 'POSTE-DEMO', profile: 'DefenseStandard', enableFips: true, domainJoined: true
  });
  assert.ok(body.warnings.some((w) => /RC4|Kerberos/i.test(w)));
});

test('plan : -Force explicite est accepté mais toujours accompagné de l avertissement', async () => {
  const { body } = await postJson('/api/plan', {
    hostname: 'POSTE-DEMO', profile: 'DefenseStandard', force: true
  });
  assert.ok(body.warnings.some((w) => /-Force/.test(w)));
});

test('banc unitaire du planificateur (sans HTTP)', () => {
  const runs = [{ host: 'X', mode: 'Audit' }];
  const p = buildPlan({ hostname: 'X', profile: 'DefenseStandard', bastionIp: '10.0.0.9', enableStrictBastionRouting: true }, { runs });
  assert.equal(p.executable, true);
  assert.ok(p.steps.some((s) => /Pré-vol|sonde/i.test(s.title)));
});

test('journal d audit : chaîne valide puis altération détectée', async () => {
  await postJson('/api/notes', { note: 'test d intégrité', target: 'POSTE-DEMO' });
  const { body } = await getJson('/api/audit/verify');
  assert.equal(body.valid, true);
  assert.ok(body.count > 0);

  const dir = mkdtempSync(join(tmpdir(), 'mfo-audit-'));
  const file = join(dir, 'a.jsonl');
  const log = new AuditLog(file);
  log.append({ actor: 'a', action: 'x', target: 't', result: 'success', detail: { n: 1 } });
  log.append({ actor: 'a', action: 'y', target: 't', result: 'success', detail: { n: 2 } });
  assert.equal(log.verifyChain().valid, true);

  // Altération : on modifie le détail de la première entrée.
  const lines = readFileSync(file, 'utf8').trim().split('\n');
  const tampered = JSON.parse(lines[0]);
  tampered.detail = { n: 99 };
  appendFileSync(file, '', 'utf8');
  const rew = [JSON.stringify(tampered), lines[1]].join('\n') + '\n';
  const { writeFileSync } = await import('node:fs');
  writeFileSync(file, rew, 'utf8');
  const v = new AuditLog(file).verifyChain();
  assert.equal(v.valid, false, 'une entrée modifiée doit être détectée');
  assert.equal(v.brokenAt, 0);
});
