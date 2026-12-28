import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitDefaults, rateLimitHandler } from '../../middleware/rateLimit.js';
import { asyncH } from '../../middleware/errorHandler.js';
import * as ctrl from './soc.controller.js';

export const socRouter = Router();

// Même budget que le dashboard (rafraîchissement 30 s côté UI).
socRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));
socRouter.get('/summary', asyncH(ctrl.getSummary));
