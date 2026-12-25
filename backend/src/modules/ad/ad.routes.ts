import { Router } from 'express';
import { rateLimit } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './ad.controller.js';

export const adRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
adRouter.use(rateLimit({ name: 'ad', windowMs: 60_000, max: 60 }));

adRouter.get('/users', authorize('ad:read'), validate(ctrl.schemas.list, 'query'), asyncH(ctrl.getUsers));
adRouter.get('/report', authorize('ad:read'), validate(ctrl.schemas.report, 'query'), asyncH(ctrl.getReport));
adRouter.get('/health', authorize('ad:read'), asyncH(ctrl.getHealth));
adRouter.post('/users/state', authorize('ad:write'), validate(ctrl.schemas.toggle), asyncH(ctrl.postToggle));
