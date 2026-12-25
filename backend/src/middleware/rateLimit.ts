/**
 * Limiteur en mémoire (fenêtre glissante). Suffisant pour une instance ;
 * en cluster, basculer sur Redis (documenté dans docs/DEPLOYMENT.md).
 */
import type { NextFunction, Request, Response } from 'express';

interface Bucket {
  hits: number[];
}

const buckets = new Map<string, Bucket>();

export function rateLimit(opts: { windowMs: number; max: number; key?: (req: Request) => string }) {
  const { windowMs, max } = opts;
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = opts.key?.(req) ?? req.ip ?? 'unknown';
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
    next();
  };
}

export function resetRateLimits(): void {
  buckets.clear();
}
