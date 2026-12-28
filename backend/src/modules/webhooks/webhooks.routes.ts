/**
 * Routes webhook des capteurs auto-hébergés (montées AVANT le middleware
 * d'authentification utilisateur : l'authentification y est un secret
 * partagé / une signature HMAC, jamais un JWT d'analyste).
 */
import { Router } from 'express';
import type { NextFunction, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitDefaults, rateLimitHandler } from '../../middleware/rateLimit.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import { loadConfig } from '../../config/index.js';
import { verifyWebhookAuth } from './webhooks.service.js';
import * as ctrl from './webhooks.controller.js';

export const webhooksRouter = Router();

webhooksRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 600, handler: rateLimitHandler }));

const cfg = loadConfig();

function webhookGuard(req: Request, res: Response, next: NextFunction): void {
  if (!cfg.WEBHOOKS_ENABLED) {
    res.status(503).json({ error: 'webhooks désactivés (WEBHOOKS_ENABLED=false)', code: 'WEBHOOKS_DISABLED' });
    return;
  }
  if (!verifyWebhookAuth(req.headers as Record<string, string | undefined>, req.body)) {
    res.status(401).json({ error: 'signature ou secret webhook invalide', code: 'WEBHOOK_UNAUTHORIZED' });
    return;
  }
  next();
}

webhooksRouter.post('/suricata', webhookGuard, validate(ctrl.schemas.suricata), asyncH(ctrl.postSuricata));
webhooksRouter.post('/wazuh', webhookGuard, validate(ctrl.schemas.wazuh), asyncH(ctrl.postWazuh));
webhooksRouter.post('/velociraptor', webhookGuard, validate(ctrl.schemas.velociraptor), asyncH(ctrl.postVelociraptor));
webhooksRouter.post('/openvas', webhookGuard, validate(ctrl.schemas.openvas), asyncH(ctrl.postOpenVas));
