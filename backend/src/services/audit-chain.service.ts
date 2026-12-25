/**
 * Chaîne d'audit append-only.
 * Modèle : chaque entrée contient le hash de la précédente (`prev_hash`),
 * ce qui rend toute suppression ou réécriture détectable. Optionnellement
 * signée en HMAC-SHA256 avec `AUDIT_HMAC_KEY`.
 *
 * Stockage : table `audit_log`. Le service est volontairement sans état pour
 * permettre une vérification hors ligne via `/api/audit/verify`.
 */
import { createHash } from 'node:crypto';
import { query, withTransaction } from '../config/database.js';
import { loadConfig } from '../config/index.js';
import { chainHash, canonicalJson, type HashMode } from './crypto.service.js';
import { childLogger } from './logger.js';

const log = childLogger('audit-chain');
const cfg = loadConfig();

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target: string | null;
  payload: unknown;
  prev_hash: string;
  hash: string;
}

export const GENESIS = '0'.repeat(64);

export function hashMode(): HashMode {
  return cfg.AUDIT_HMAC_ENABLED ? 'hmac-sha256' : 'sha256';
}

export function computeEntryHash(e: Omit<AuditEntry, 'hash'>): string {
  return chainHash(
    { seq: e.seq, at: e.at, actor: e.actor, action: e.action, payload: { target: e.target, data: e.payload }, prevHash: e.prev_hash },
    hashMode(),
    cfg.AUDIT_HMAC_KEY,
  );
}

async function lastEntry(): Promise<AuditEntry | null> {
  const res = await query<AuditEntry>(
    'SELECT seq, at, actor, action, target, payload, prev_hash, hash FROM audit_log ORDER BY seq DESC LIMIT 1',
  );
  return res.rows[0] ?? null;
}

/** Ajoute une entrée. Sérialisé par une transaction + verrou advisory. */
export async function append(entry: {
  actor: string;
  action: string;
  target?: string | null;
  payload?: unknown;
}): Promise<AuditEntry> {
  return withTransaction(async (client) => {
    await client.query('SELECT pg_advisory_xact_lock(918273645)');
    const res = await client.query<AuditEntry>(
      'SELECT seq, at, actor, action, target, payload, prev_hash, hash FROM audit_log ORDER BY seq DESC LIMIT 1',
    );
    const prev = res.rows[0] ?? null;
    const prevSeq = prev ? Number(prev.seq) : -1;
    const seq = prevSeq + 1;
    const at = new Date().toISOString();
    const base = {
      seq,
      at,
      actor: entry.actor,
      action: entry.action,
      target: entry.target ?? null,
      payload: entry.payload ?? {},
      prev_hash: prev?.hash ?? GENESIS,
    };
    const hash = computeEntryHash(base);
    await client.query(
      `INSERT INTO audit_log (seq, at, actor, action, target, payload, prev_hash, hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [seq, at, base.actor, base.action, base.target, canonicalJson(base.payload), base.prev_hash, hash],
    );
    log.debug('entrée ajoutée', { seq, action: entry.action });
    return { ...base, hash };
  });
}

export interface ChainReport {
  valid: boolean;
  count: number;
  mode: HashMode;
  head?: string;
  brokenAt?: number;
  reason?: string;
  issues: string[];
}

/** Vérifie l'intégrité de toute la chaîne (ou d'une fenêtre). */
export async function verify(limit = 0): Promise<ChainReport> {
  const sql = `SELECT seq, at, actor, action, target, payload, prev_hash, hash FROM audit_log ORDER BY seq ASC${
    limit > 0 ? ` LIMIT ${limit}` : ''
  }`;
  const res = await query<AuditEntry & { payload: unknown }>(sql);
  const issues: string[] = [];
  let prevHash = GENESIS;
  let expectedSeq = 0;
  let brokenAt: number | undefined;

  for (const row of res.rows) {
    const payload = typeof row.payload === 'string' ? JSON.parse(row.payload) : row.payload;
    const recomputed = chainHash(
      {
        seq: Number(row.seq),
        at: (row.at as unknown) instanceof Date ? (row.at as unknown as Date).toISOString() : String(row.at),
        actor: row.actor,
        action: row.action,
        payload: { target: row.target, data: payload },
        prevHash: row.prev_hash,
      },
      hashMode(),
      cfg.AUDIT_HMAC_KEY,
    );
    const seqNum = Number(row.seq);
    if (seqNum !== expectedSeq) {
      issues.push(`séquence ${seqNum} inattendue (attendu ${expectedSeq})`);
      brokenAt ??= seqNum;
    }
    if (row.prev_hash !== prevHash) {
      issues.push(`maillon rompu en ${seqNum} : prev_hash ≠ hash précédent`);
      brokenAt ??= seqNum;
    }
    if (recomputed !== row.hash) {
      issues.push(`hash divergent en ${seqNum} : contenu modifié`);
      brokenAt ??= seqNum;
    }
    prevHash = row.hash;
    expectedSeq = seqNum + 1;
  }

  const head = res.rows.at(-1)?.hash;
  return {
    valid: issues.length === 0,
    count: res.rows.length,
    mode: hashMode(),
    head,
    brokenAt,
    reason: issues[0],
    issues: issues.slice(0, 20),
  };
}

/** Ancre externe : permet de prouver l'état de la chaîne à un instant T. */
export async function anchor(): Promise<{ seq: number; head: string; at: string; sha256: string }> {
  await append({ actor: 'system', action: 'audit.anchor', payload: { note: 'ancre périodique' } });
  const last = await lastEntry();
  if (!last) throw new Error('chaîne d’audit vide');
  const at = new Date().toISOString();
  return {
    seq: last.seq,
    head: last.hash,
    at,
    sha256: createHash('sha256').update(`${last.seq}:${last.hash}:${at}`).digest('hex'),
  };
}
