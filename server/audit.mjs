/**
 * audit.mjs — journal d'audit append-only avec chaîne de hachage.
 *
 * Chaque entrée contient le SHA-256 de l'entrée précédente : toute suppression ou
 * modification devient détectable (verifyChain). Une signature HMAC optionnelle
 * (AUDIT_HMAC_SECRET) lie en plus l'entrée à un secret serveur.
 *
 * Limite assumée : ceci protège contre une altération *du fichier*, pas contre un
 * administrateur qui réécrirait la chaîne entière et recalculerait les hachages.
 * Pour cela il faut externaliser le dernier hachage (horodatage qualifié, WORM,
 * S3 Object Lock). Le README et /api/audit/verify le disent explicitement.
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, appendFileSync } from 'node:fs';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { dirname } from 'node:path';

export const GENESIS = 'GENESIS';

/** Sérialisation canonique : ordre de champs fixe, rien d'implicite. */
function canonical(record) {
  return JSON.stringify({
    id: record.id,
    at: record.at,
    prev: record.prev,
    actor: record.actor,
    action: record.action,
    target: record.target,
    result: record.result,
    detail: record.detail
  });
}

export class AuditLog {
  constructor(filePath, { hmacSecret = process.env.AUDIT_HMAC_SECRET || null } = {}) {
    this.path = filePath;
    this.hmacSecret = hmacSecret;
    mkdirSync(dirname(filePath), { recursive: true });
    if (!existsSync(filePath)) writeFileSync(filePath, '', 'utf8');
  }

  entries() {
    return readFileSync(this.path, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map((l) => {
        try { return JSON.parse(l); } catch { return { corrupt: true, raw: l }; }
      });
  }

  lastHash() {
    const all = this.entries();
    return all.length ? all[all.length - 1].hash : GENESIS;
  }

  /** Ajoute une entrée. `detail` ne doit jamais contenir de secret en clair. */
  append(entry) {
    const prev = this.lastHash();
    const base = {
      id: randomUUID(),
      at: new Date().toISOString(),
      prev,
      actor: String(entry.actor || 'system'),
      action: String(entry.action || 'unknown'),
      target: entry.target == null ? null : String(entry.target),
      result: String(entry.result || 'success'),
      detail: entry.detail ?? null
    };
    const hash = createHash('sha256').update(prev + canonical(base)).digest('hex');
    const record = { ...base, hash };
    if (this.hmacSecret) {
      record.hmac = createHmac('sha256', this.hmacSecret).update(hash).digest('hex');
    }
    appendFileSync(this.path, JSON.stringify(record) + '\n', 'utf8');
    return record;
  }

  verifyChain() {
    const all = this.entries();
    let prev = GENESIS;
    for (let i = 0; i < all.length; i++) {
      const e = all[i];
      if (e.corrupt) return { valid: false, brokenAt: i, reason: 'ligne illisible' };
      if (e.prev !== prev) return { valid: false, brokenAt: i, reason: `prev incohérent (attendu ${String(prev).slice(0, 12)}…)` };
      const expected = createHash('sha256').update(prev + canonical(e)).digest('hex');
      if (expected !== e.hash) return { valid: false, brokenAt: i, reason: 'hachage non reproductible' };
      if (this.hmacSecret && e.hmac) {
        const h = createHmac('sha256', this.hmacSecret).update(e.hash).digest('hex');
        if (h !== e.hmac) return { valid: false, brokenAt: i, reason: 'signature HMAC invalide' };
      }
      prev = e.hash;
    }
    return {
      valid: true,
      count: all.length,
      head: prev,
      hmacEnabled: !!this.hmacSecret,
      limit: 'La chaîne prouve l intégrité du fichier, pas la conservation du dernier hachage : externaliser le head (horodatage/WORM).'
    };
  }
}
