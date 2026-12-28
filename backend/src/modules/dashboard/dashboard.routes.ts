import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import * as controller from './dashboard.controller.js';

export const dashboardRouter = Router();

// Budget propre au module : la console est rafraîchie toutes les 30 s côté UI.
dashboardRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));
dashboardRouter.get('/summary', controller.getSummary);
