/** Gestion d'erreurs centralisée : jamais de stack trace vers le client en prod. */
import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import { HttpError } from '../services/http.js';
import { childLogger } from '../services/logger.js';
import { loadConfig } from '../config/index.js';

const log = childLogger('http');
const cfg = loadConfig();

export interface ApiError extends Error {
  statusCode?: number;
  code?: string;
  details?: unknown;
}

export function notFound(req: Request, res: Response): void {
  res.status(404).json({ error: 'route inconnue', code: 'NOT_FOUND', path: `${req.method} ${req.originalUrl}` });
}

export function errorHandler(err: ApiError, req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof ZodError) {
    res.status(422).json({ error: 'validation échouée', code: 'VALIDATION', issues: err.issues });
    return;
  }
  if (err instanceof HttpError) {
    log.warn('erreur amont', { url: err.url, status: err.status, requestId: req.requestId });
    res.status(502).json({ error: 'service amont en erreur', code: 'UPSTREAM', upstreamStatus: err.status, detail: err.body.slice(0, 300) });
    return;
  }
  const status = err.statusCode ?? 500;
  if (status >= 500) {
    log.error('erreur serveur', { message: err.message, stack: err.stack, requestId: req.requestId });
  } else {
    log.info('erreur client', { message: err.message, code: err.code, requestId: req.requestId });
  }
  res.status(status).json({
    error: status >= 500 && cfg.isProd ? 'erreur interne' : err.message,
    code: err.code ?? (status >= 500 ? 'INTERNAL' : 'BAD_REQUEST'),
    ...(err.details ? { details: err.details } : {}),
    requestId: req.requestId,
  });
}

/** Enveloppe une fonction async pour propager les rejets à Express 4. */
export function asyncH(fn: (req: Request, res: Response, next: NextFunction) => Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    void fn(req, res, next).catch(next);
  };
}
