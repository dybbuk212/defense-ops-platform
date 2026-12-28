import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './dns.controller.js';

export const dnsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
dnsRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 60, handler: rateLimitHandler }));

dnsRouter.get('/', authorize('dns:read'), asyncH(ctrl.getList));
dnsRouter.get('/blocklist', authorize('dns:read'), asyncH(ctrl.getBlocklist));
dnsRouter.post('/', authorize('dns:write'), validate(ctrl.schemas.create), asyncH(ctrl.postCreate));
dnsRouter.delete('/:id', authorize('dns:write'), asyncH(ctrl.deleteOne));
dnsRouter.post('/block', authorize('dns:write'), validate(ctrl.schemas.block), asyncH(ctrl.postBlock));
