import { Router } from 'express';
import { rateLimit } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './dns.controller.js';

export const dnsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
dnsRouter.use(rateLimit({ name: 'dns', windowMs: 60_000, max: 60 }));

dnsRouter.get('/', authorize('dns:read'), asyncH(ctrl.getList));
dnsRouter.get('/blocklist', authorize('dns:read'), asyncH(ctrl.getBlocklist));
dnsRouter.post('/', authorize('dns:write'), validate(ctrl.schemas.create), asyncH(ctrl.postCreate));
dnsRouter.delete('/:id', authorize('dns:write'), asyncH(ctrl.deleteOne));
dnsRouter.post('/block', authorize('dns:write'), validate(ctrl.schemas.block), asyncH(ctrl.postBlock));
