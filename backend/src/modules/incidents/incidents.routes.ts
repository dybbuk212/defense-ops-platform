import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './incidents.controller.js';

export const incidentsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
incidentsRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));

incidentsRouter.get('/playbooks', authorize('incidents:read'), asyncH(ctrl.getPlaybooks));
incidentsRouter.get('/', authorize('incidents:read'), validate(ctrl.schemas.list, 'query'), asyncH(ctrl.getList));
incidentsRouter.get('/:id', authorize('incidents:read'), asyncH(ctrl.getOne));
incidentsRouter.post('/', authorize('incidents:write'), validate(ctrl.schemas.create), asyncH(ctrl.postCreate));
incidentsRouter.post('/:id/transition', authorize('incidents:write'), validate(ctrl.schemas.transition), asyncH(ctrl.postTransition));
incidentsRouter.post('/:id/events', authorize('incidents:write'), validate(ctrl.schemas.event), asyncH(ctrl.postEvent));
incidentsRouter.post('/:id/playbook', authorize('incidents:write'), validate(ctrl.schemas.run), asyncH(ctrl.postRunPlaybook));
