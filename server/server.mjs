#!/usr/bin/env node
/**
 * server.mjs — API + interface, ZÉRO dépendance externe (Node >= 18, ESM).
 *
 * Pourquoi zéro dépendance : le poste qui héberge cet outil est, par construction,
 * un poste durci. Chaque paquet npm ajouté est une surface d'attaque et une dette
 * de mise à jour. Ici : `node:http`, `node:fs`, `node:crypto`, rien d'autre.
 *
 * Ce que le serveur fait :
 *   - sert l'interface (web/)
 *   - expose les données RÉELLEMENT importées depuis une sortie MeraglimFSO
 *   - journalise chaque action dans un journal d'audit chaîné (server/audit.mjs)
 *   - produit un plan de déploiement commenté (server/plan.mjs) — sans l'exécuter
 *
 * Ce qu'il ne fait PAS (et ne prétend pas faire) :
 *   - il n'exécute aucune commande PowerShell sur un poste distant
 *   - il n'interroge pas un SIEM : les alertes affichées sont des événements
 *     d'audit locaux, pas des alertes Wazuh
 *   - il n'authentifie personne : il est fait pour un réseau d'administration,
 *     derrière un reverse proxy qui porte l'authentification (Cloudflare Access,
 *     Apache + mod_auth_mellon, etc.). Voir docs/SECURITY.md.
 */
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { readFileSync, existsSync } from 'node:fs';
import { join, extname, resolve, normalize } from 'node:path';
import { AuditLog } from './audit.mjs';
import { buildPlan } from './plan.mjs';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const WEB = join(ROOT, 'web');
const DERIVED = join(ROOT, 'data', 'derived');
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';

const audit = new AuditLog(join(ROOT, 'data', 'audit', 'audit-log.jsonl'));

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.jpeg': 'image/jpeg', '.jpg': 'image/jpeg', '.png': 'image/png',
  '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.md': 'text/markdown; charset=utf-8',
  '.ps1': 'text/plain; charset=utf-8', '.csv': 'text/csv; charset=utf-8', '.zip': 'application/zip'
};

function loadDerived(name) {
  const p = join(DERIVED, name);
  if (!existsSync(p)) return null;
  try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; }
}

function json(res, code, body) {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"
  });
  res.end(payload);
}

function badRequest(res, message) {
  json(res, 400, { error: 'bad_request', message });
}

async function readBody(req, limit = 256 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error('corps de requête trop volumineux');
    chunks.push(c);
  }
  if (!chunks.length) return {};
  const text = Buffer.concat(chunks).toString('utf8');
  try { return JSON.parse(text); } catch { throw new Error('JSON invalide'); }
}

const routes = {
  'GET /api/health': async (req, res) => {
    json(res, 200, {
      status: 'ok',
      service: 'defense-ops-platform',
      node: process.version,
      derivedData: existsSync(DERIVED),
      auditHead: audit.lastHash().slice(0, 16),
      time: new Date().toISOString()
    });
  },

  'GET /api/overview': async (req, res) => {
    const o = loadDerived('overview.json');
    if (!o) return json(res, 503, { error: 'no_data', message: 'Lancer tools/import-artifacts.mjs sur une sortie MeraglimFSO.' });
    json(res, 200, o);
  },

  'GET /api/controls': async (req, res, url) => {
    const d = loadDerived('controls.json');
    if (!d) return json(res, 503, { error: 'no_data' });
    const phase = url.searchParams.get('phase');
    const result = url.searchParams.get('result');
    const severity = url.searchParams.get('severity');
    let rows = d.controls;
    if (phase) rows = rows.filter((c) => c.Phase === phase);
    if (result) rows = rows.filter((c) => c.Result === result);
    if (severity) rows = rows.filter((c) => c.Severity === severity);
    json(res, 200, { ...d, controls: rows, filtered: rows.length });
  },

  'GET /api/practices': async (req, res, url) => {
    const d = loadDerived('practices.json');
    if (!d) return json(res, 503, { error: 'no_data' });
    const family = url.searchParams.get('family');
    let rows = d.practices;
    if (family) rows = rows.filter((p) => String(p.Family || '').startsWith(family));
    json(res, 200, { ...d, practices: rows, filtered: rows.length });
  },

  'GET /api/poam': async (req, res) => {
    const d = loadDerived('poam.json');
    if (!d) return json(res, 503, { error: 'no_data' });
    json(res, 200, d);
  },

  'GET /api/endpoints': async (req, res) => {
    const d = loadDerived('endpoints.json');
    json(res, 200, d || { endpoints: [] });
  },

  'GET /api/runs': async (req, res) => {
    const d = loadDerived('runs.json');
    json(res, 200, d || { runs: [] });
  },

  'GET /api/audit': async (req, res, url) => {
    const limit = Math.min(Number(url.searchParams.get('limit') || 100), 1000);
    const all = audit.entries();
    json(res, 200, { total: all.length, entries: all.slice(-limit).reverse() });
  },

  'GET /api/audit/verify': async (req, res) => {
    json(res, 200, audit.verifyChain());
  },

  'POST /api/plan': async (req, res) => {
    let body;
    try { body = await readBody(req); } catch (e) { return badRequest(res, e.message); }
    const runs = (loadDerived('runs.json') || { runs: [] }).runs;
    const plan = buildPlan(body, { runs });
    audit.append({
      actor: String(req.headers['x-actor'] || 'anonymous'),
      action: 'plan.create',
      target: plan.target.hostname || null,
      result: plan.executable ? 'success' : 'blocked',
      detail: {
        profile: plan.target.profile,
        executable: plan.executable,
        errors: plan.errors,
        warnings: plan.warnings,
        options: plan.options
      }
    });
    json(res, plan.executable ? 200 : 422, plan);
  },

  'POST /api/notes': async (req, res) => {
    let body;
    try { body = await readBody(req); } catch (e) { return badRequest(res, e.message); }
    const note = String(body.note || '').trim();
    if (!note) return badRequest(res, 'note vide');
    if (note.length > 2000) return badRequest(res, 'note trop longue (2000 caractères max)');
    const rec = audit.append({
      actor: String(req.headers['x-actor'] || 'anonymous'),
      action: 'note.add',
      target: body.target || null,
      result: 'success',
      detail: { note }
    });
    json(res, 201, rec);
  }
};

async function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  // Les artefacts de preuve sont servis depuis data/seed/raw, pas depuis web/.
  const safe = normalize(rel).replace(/^(\.\.[/\\])+/, '');
  const candidate = safe.startsWith('/artifacts/')
    ? join(ROOT, 'data', 'seed', 'raw', safe.replace('/artifacts/', ''))
    : join(WEB, safe);
  if (!candidate.startsWith(ROOT)) { res.writeHead(403); return res.end('forbidden'); }
  try {
    const st = await stat(candidate);
    if (st.isDirectory()) { res.writeHead(404); return res.end('not found'); }
    const data = await readFile(candidate);
    res.writeHead(200, {
      'Content-Type': MIME[extname(candidate).toLowerCase()] || 'application/octet-stream',
      'Content-Length': data.length,
      'Cache-Control': safe.startsWith('/artifacts/') ? 'no-store' : 'public, max-age=300',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    });
    res.end(data);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const key = `${req.method} ${url.pathname}`;
  try {
    if (routes[key]) return await routes[key](req, res, url);
    if (url.pathname.startsWith('/api/')) return json(res, 404, { error: 'not_found', path: url.pathname });
    if (req.method !== 'GET') { res.writeHead(405); return res.end('method not allowed'); }
    return await serveStatic(req, res, url.pathname);
  } catch (err) {
    audit.append({ actor: 'system', action: 'http.error', target: url.pathname, result: 'error', detail: { message: String(err.message) } });
    json(res, 500, { error: 'internal', message: String(err.message) });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[defense-ops] http://${HOST}:${PORT}  (données : ${existsSync(DERIVED) ? 'importées' : 'ABSENTES — lancer tools/import-artifacts.mjs'})`);
  audit.append({ actor: 'system', action: 'server.start', target: `${HOST}:${PORT}`, result: 'success', detail: { pid: process.pid } });
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    audit.append({ actor: 'system', action: 'server.stop', target: `${HOST}:${PORT}`, result: 'success', detail: { signal: sig } });
    server.close(() => process.exit(0));
  });
}
