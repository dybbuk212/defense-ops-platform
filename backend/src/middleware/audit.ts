/**
 * Journalise chaque requête mutante dans la chaîne d'audit.
 * Volontairement synchrone dans la réponse ? Non : l'écriture est asynchrone
 * mais *attendue* avant l'envoi du statut, sinon une panne DB passerait
 * inaperçue pour l'auditeur.
 */
import type { NextFunction, Request, Response } from 'express';
import { append } from '../services/audit-chain.service.js';
import { childLogger } from '../services/logger.js';

const log = childLogger('audit-mw');
const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const SENSITIVE_KEYS = /password|secret|token|apiKey/i;

function scrub(value: unknown, depth = 0): unknown {
  if (depth > 3 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => scrub(v, depth + 1));
  return Object.entries(value as Record<string, unknown>).reduce<Record<string, unknown>>((acc, [k, v]) => {
    acc[k] = SENSITIVE_KEYS.test(k) ? '***' : scrub(v, depth + 1);
    return acc;
  }, {});
}

export function auditTrail(req: Request, res: Response, next: NextFunction): void {
  if (!MUTATING.has(req.method)) {
    next();
    return;
  }
  const started = Date.now();
  let captured: unknown = undefined;
  const originalJson = res.json.bind(res);
  res.json = (body: unknown) => {
    captured = body;
    return originalJson(body);
  };

  res.on('finish', () => {
    const actor = req.user ? `${req.user.email} (${req.user.role})` : 'anonymous';
    void append({
      actor,
      action: `${req.method} ${req.baseUrl}${req.path}`,
      target: req.params['id'] ?? null,
      payload: {
        status: res.statusCode,
        durationMs: Date.now() - started,
        ip: req.ip,
        query: scrub(req.query),
        body: scrub(req.body),
        response: scrub(captured),
      },
    }).catch((err: Error) => log.error('échec d’écriture de la chaîne d’audit', { error: err.message }));
  });

  next();
}

/** Identifiant de corrélation par requête (utile dans les logs et la réponse). */
export function requestId(req: Request, res: Response, next: NextFunction): void {
  const id = (req.headers['x-request-id'] as string | undefined) ?? crypto.randomUUID();
  req.requestId = id;
  res.setHeader('x-request-id', id);
  next();
}
