/**
 * Routes télémétrie réseau :
 *  - `telemetryWebhookRouter` (monté AVANT le JWT analyste, comme
 *    /api/webhooks) : POST /suricata pour le shipper eve HMAC de l'enclave —
 *    authentifié par signature HMAC-SHA256 sur JSON canonique ou secret
 *    partagé, jamais par un jeton d'analyste (le capteur n'en a pas) ;
 *  - `telemetryRouter` (monté après authentification, sous /api/traffic) :
 *    flux alarmes webShark/Alarmes (traffic:read) et déclenchement de
 *    collecte Velociraptor (incidents:write ⇒ MFA obligatoire).
 */
import { Router, type NextFunction, type Request, type Response } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitDefaults, rateLimitHandler } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import { loadConfig } from '../../config/index.js';
import { verifyWebhookAuth } from '../webhooks/webhooks.service.js';
import * as ctrl from './telemetry.controller.js';

const cfg = loadConfig();

function telemetryWebhookGuard(req: Request, res: Response, next: NextFunction): void {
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

export const telemetryWebhookRouter = Router();
telemetryWebhookRouter.use(
  rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 600, handler: rateLimitHandler }),
);
telemetryWebhookRouter.post(
  '/suricata',
  telemetryWebhookGuard,
  validate(ctrl.schemas.suricata),
  asyncH(ctrl.postSuricataWebhook),
);

export const telemetryRouter = Router();
telemetryRouter.get('/alarms', authorize('traffic:read'), asyncH(ctrl.getAlarms));
telemetryRouter.get('/forensics', authorize('traffic:read'), asyncH(ctrl.getForensics));
telemetryRouter.post(
  '/forensics/collect',
  authorize('incidents:write'),
  validate(ctrl.schemas.collect),
  asyncH(ctrl.postForensicsCollect),
);
telemetryRouter.post(
  '/forensics/result',
  authorize('incidents:write'),
  validate(ctrl.schemas.result),
  asyncH(ctrl.postForensicsResult),
);
telemetryRouter.post(
  '/forensics/refresh',
  authorize('incidents:write'),
  validate(ctrl.schemas.refresh),
  asyncH(ctrl.postForensicsRefresh),
);
