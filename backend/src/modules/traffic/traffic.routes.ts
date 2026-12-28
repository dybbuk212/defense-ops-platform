import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './traffic.controller.js';

export const trafficRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
trafficRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));

trafficRouter.get('/summary', authorize('traffic:read'), asyncH(ctrl.getSummary));
trafficRouter.get('/aliases', authorize('traffic:read'), asyncH(ctrl.getAliases));
trafficRouter.get('/isolations', authorize('traffic:read'), asyncH(ctrl.getPending));
trafficRouter.post('/isolate', authorize('traffic:isolate'), validate(ctrl.schemas.isolate), asyncH(ctrl.postIsolate));
trafficRouter.post('/isolate/undo', authorize('traffic:isolate'), validate(ctrl.schemas.undo), asyncH(ctrl.postUndo));
