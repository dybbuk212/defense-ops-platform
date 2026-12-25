/**
 * Limiteur en mémoire (fenêtre glissante). Suffisant pour une instance ;
 * en cluster, basculer sur Redis (documenté dans docs/DEPLOYMENT.md).
 *
 * Deux limites indépendantes ne doivent pas partager le même compteur : le
 * budget « 10 tentatives de connexion / 15 min » et le budget « 60 requêtes /
 * minute » du même routeur comptaient auparavant dans le même seau, si bien
 * qu'un simple appel d'API consommait le quota de connexion. Chaque limiteur
 * porte donc son propre espace de noms.
 */
import type { NextFunction, Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

interface Bucket {
  hits: number[];
}

const buckets = new Map<string, Bucket>();
const MAX_TRACKED_KEYS = 10_000;

function prune(now: number): void {
  if (buckets.size <= MAX_TRACKED_KEYS) return;
  for (const [key, bucket] of buckets) {
    const last = bucket.hits[bucket.hits.length - 1] ?? 0;
    if (now - last > 10 * 60_000) buckets.delete(key);
  }
}

export function rateLimit(opts: { name?: string; windowMs: number; max: number; key?: (req: Request) => string }) {
  const { windowMs, max } = opts;
  const namespace = opts.name ?? randomUUID();
  return (req: Request, res: Response, next: NextFunction): void => {
    const subject = opts.key?.(req) ?? req.ip ?? 'unknown';
    const key = `${namespace}:${subject}`;
    const now = Date.now();
    const bucket = buckets.get(key) ?? { hits: [] };
    bucket.hits = bucket.hits.filter((t) => now - t < windowMs);
    if (bucket.hits.length >= max) {
      buckets.set(key, bucket);
      res.setHeader('retry-after', Math.ceil(windowMs / 1000));
      res.status(429).json({ error: 'trop de requêtes', code: 'RATE_LIMIT', max, windowMs });
      return;
    }
    bucket.hits.push(now);
    buckets.set(key, bucket);
    prune(now);
    next();
  };
}

export function resetRateLimits(): void {
  buckets.clear();
}
