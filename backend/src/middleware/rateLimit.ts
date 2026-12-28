/**
 * Réponse 429 partagée par tous les limiteurs (`express-rate-limit`).
 *
 * Le limiteur lui-même est celui du paquet `express-rate-limit`, invoqué
 * directement dans chaque routeur (`router.use(rateLimit({...}))`) : c'est le
 * middleware que les scanners (CodeQL `js/missing-rate-limiting`) reconnaissent.
 * L'ancien limiteur maison, fonctionnellement équivalent, n'était pas reconnu
 * et chaque route restait signalée malgré le montage effectif.
 *
 * Corps inchangé par rapport à l'ancienne implémentation :
 * `{ error, code: 'RATE_LIMIT', max, windowMs }` (+ en-tête `Retry-After`).
 */
import type { NextFunction, Request, Response } from 'express';

/** Options communes : en-têtes draft-8, pas d'en-têtes legacy, XFF validé une fois pour toutes. */
export const rateLimitDefaults = {
  standardHeaders: 'draft-8' as const,
  legacyHeaders: false,
  validate: { xForwardedForHeader: false },
};

export function rateLimitHandler(req: Request, res: Response, _next: NextFunction, options: { limit: unknown; windowMs: unknown }): void {
  void req;
  const limit = Number(options.limit);
  const windowMs = Number(options.windowMs);
  res.setHeader('retry-after', Math.ceil(windowMs / 1000));
  res.status(429).json({ error: 'trop de requêtes', code: 'RATE_LIMIT', max: limit, windowMs });
}
