import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './agents.controller.js';

export const agentsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
agentsRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));

agentsRouter.get('/', authorize('agents:read'), asyncH(ctrl.getAgents));
agentsRouter.get('/summary', authorize('agents:read'), asyncH(ctrl.getSummary));
agentsRouter.post('/sync', authorize('agents:restart'), asyncH(ctrl.postSync));
agentsRouter.post('/:agentId/restart', authorize('agents:restart'), asyncH(ctrl.postRestart));
agentsRouter.put('/:id/sysmon', authorize('agents:restart'), validate(ctrl.schemas.sysmon), asyncH(ctrl.postSysmon));
