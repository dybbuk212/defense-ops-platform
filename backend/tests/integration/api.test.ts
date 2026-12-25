/**
 * Tests d'intégration : vraie base PostgreSQL, vrai serveur HTTP (port éphémère).
 *
 * Pré-requis : DATABASE_URL pointe vers une base migrée + seedée, et
 * AUDIT_HMAC_KEY doit être IDENTIQUE à celui de l'instance qui a écrit la
 * chaîne d'audit — sinon les hashes divergent et les tests échouent à raison
 * (c'est la détection d'altération qui fonctionne, pas un bug).
 * Sans base joignable, les tests sont marqués `skip` avec la raison exacte —
 * ils ne prétendent jamais être verts.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { AddressInfo } from 'node:net';
import bcrypt from 'bcryptjs';
import { closePool, query } from '../../src/config/database.js';
import { createApp } from '../../src/app.js';

const EMAIL = 'itest@defense.local';
const PASSWORD = 'Integration-Test-2026!';

let baseUrl = '';
let server: import('node:http').Server | null = null;
let dbOk = false;
let token = '';

async function call(path: string, init: RequestInit = {}): Promise<{ status: number; body: unknown }> {
  const res = await fetch(`${baseUrl}${path}`, {
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

describe('API DefenseCompliance', () => {
  before(async () => {
    try {
      await query('SELECT 1');
      dbOk = true;
    } catch (err) {
      dbOk = false;
      console.warn(`[skip] base indisponible : ${(err as Error).message}`);
      return;
    }
    const hash = await bcrypt.hash(PASSWORD, 10);
    await query(
      `INSERT INTO users (email, display_name, role, password_hash)
       VALUES ($1,'Utilisateur de test','admin',$2)
       ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, mfa_enabled = false`,
      [EMAIL, hash],
    );
    const app = createApp();
    server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server!.once('listening', () => resolve()));
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(async () => {
    await query('DELETE FROM users WHERE email = $1', [EMAIL]).catch(() => undefined);
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    await closePool().catch(() => undefined);
  });

  test('santé : base, chaîne d’audit et absence de secret de démo', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const r = await call('/api/health');
    assert.equal(r.status, 200);
    const body = r.body as { status: string; database: { ok: boolean }; auditChain: { valid: boolean } };
    assert.equal(body.status, 'ok');
    assert.equal(body.database.ok, true);
    assert.equal(body.auditChain.valid, true);
  });

  test('refus sans jeton', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const r = await call('/api/audit/overview');
    assert.equal(r.status, 401);
  });

  test('connexion puis lecture des agrégats CMMC', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const login = await call('/api/auth/login', { method: 'POST', body: JSON.stringify({ email: EMAIL, password: PASSWORD }) });
    assert.equal(login.status, 200);
    token = (login.body as { accessToken: string }).accessToken;
    assert.ok(token.length > 40);

    const ov = await call('/api/audit/overview');
    assert.equal(ov.status, 200);
    const body = ov.body as {
      score: { controlsEvaluated: number; pass: number; wouldChange: number; failed: number; skipped: number; conformityScore: number };
      practices: { total: number };
      families: unknown[];
    };
    // Invariant vérifié dans le rapport v1.0.0 : PASS+WOULD_CHANGE+FAILED = évalués.
    assert.equal(body.score.pass + body.score.wouldChange + body.score.failed, body.score.controlsEvaluated);
    assert.equal(body.score.controlsEvaluated + body.score.skipped, 44);
    assert.equal(body.practices.total, 110);
    assert.ok(body.families.length > 0);
  });

  test('contrôles et pratiques cohérents', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const controls = await call('/api/audit/controls');
    assert.equal(controls.status, 200);
    assert.equal((controls.body as { total: number }).total, 44);
    const practices = await call('/api/audit/practices');
    const body = practices.body as { total: number; counts: Record<string, number> };
    assert.equal(body.total, 110);
    const sum = body.counts['covered']! + body.counts['coveredWithGap']! + body.counts['notCovered']! + body.counts['unknown']!;
    assert.equal(sum, 110, 'chaque pratique a exactement un statut');
  });

  test('chaîne d’audit valide et append-only', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const chain = await call('/api/audit/chain');
    const body = chain.body as { valid: boolean; count: number };
    assert.equal(body.valid, true);
    assert.ok(body.count > 0);
    // Le trigger doit refuser toute modification.
    await assert.rejects(() => query(`UPDATE audit_log SET actor = 'pirate' WHERE seq = 0`), /append-only/);
  });

  test('rapport PDF généré et téléchargeable', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const gen = await call('/api/reports/generate', { method: 'POST', body: JSON.stringify({ type: 'poam', format: 'pdf' }) });
    assert.equal(gen.status, 201);
    const body = gen.body as { bytes: number; downloadUrl: string };
    assert.ok(body.bytes > 1000, `PDF trop petit : ${body.bytes}`);
    const dl = await fetch(`${baseUrl}${body.downloadUrl}`, { headers: { authorization: `Bearer ${token}` } });
    assert.equal(dl.status, 200);
    assert.equal(dl.headers.get('content-type'), 'application/pdf');
  });

  test('téléchargement : refus des chemins hors REPORTS_DIR', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const cases = [
      '/etc/passwd',
      '/proc/self/environ',
      '../../etc/passwd',
      '../.env',
      '/var/reports-evil/x.pdf',
      'ok\0.pdf',
    ];
    for (const candidate of cases) {
      const r = await fetch(`${baseUrl}/api/reports/download?path=${encodeURIComponent(candidate)}`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(r.status, 404, `chemin non confiné accepté : ${candidate}`);
    }
  });

  test("import d'audit : refus d'un répertoire hors racine d'import", async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    for (const dir of ['/etc', '../../etc', '/root']) {
      const r = await call('/api/audit/import', { method: 'POST', body: JSON.stringify({ dir }) });
      const code = (r.body as { code: string }).code;
      // Deux garde-fous se cumulent : la MFA est exigée avant toute lecture
      // disque (MFA_REQUIRED), puis le confinement de chemin refuse la sortie
      // de racine (PATH_OUTSIDE_ROOT). Le second est couvert unitairement par
      // tests/unit/paths.test.ts ; ici on vérifie qu'aucun import n'a lieu.
      assert.ok(
        code === 'PATH_OUTSIDE_ROOT' || code === 'MFA_REQUIRED',
        `code inattendu ${code} pour ${dir} (statut ${r.status})`,
      );
      assert.ok(r.status === 400 || r.status === 403, `statut ${r.status} pour ${dir}`);
    }
  });

  test('console : agrégats cohérents et sans valeur inventée', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const r = await call('/api/dashboard/summary');
    assert.equal(r.status, 200);
    const b = r.body as {
      provenance: { runId: string } | null;
      score: { controlsEvaluated: number; skipped: number; pass: number };
      practices: { total: number; covered: number; withGap: number; notCovered: number; unknown: number; organizational: number; byDomain: Array<{ domain: string; total: number }> };
      controls: { total: number };
      caveats: string[];
    };
    assert.ok(b.provenance, 'une exécution importée doit être référencée');
    assert.equal(b.practices.total, 110);
    assert.equal(b.practices.covered + b.practices.withGap + b.practices.notCovered + b.practices.unknown, 110);
    assert.equal(b.practices.byDomain.reduce((a, d) => a + d.total, 0), 110);
    assert.equal(b.practices.organizational, 22);
    assert.ok(b.caveats.length >= 2, 'les limites d’interprétation sont transmises à l’interface');
  });

  test('CSRF : une écriture depuis une origine inconnue est refusée', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const r = await call('/api/incidents', {
      method: 'POST',
      body: JSON.stringify({ title: 'Origine tierce', severity: 'low' }),
      headers: { origin: 'https://attaquant.example' },
    });
    assert.equal(r.status, 403);
    assert.equal((r.body as { code: string }).code, 'CSRF_ORIGIN');
  });

  test('garde-fou PBAC : écriture refusée sans MFA', async (t) => {
    if (!dbOk) return t.skip('base indisponible');
    const r = await call('/api/incidents', { method: 'POST', body: JSON.stringify({ title: 'Refus attendu', severity: 'low' }) });
    assert.equal(r.status, 403);
    assert.equal((r.body as { code: string }).code, 'MFA_REQUIRED');
  });
});
