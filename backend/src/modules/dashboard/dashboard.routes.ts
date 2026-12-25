import { Router } from 'express';
import { rateLimit } from '../../middleware/rateLimit.js';
import * as controller from './dashboard.controller.js';

export const dashboardRouter = Router();

// Budget propre au module : la console est rafraîchie toutes les 30 s côté UI.
dashboardRouter.use(rateLimit({ name: 'dashboard', windowMs: 60_000, max: 120 }));
dashboardRouter.get('/summary', controller.getSummary);
