import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './reports.controller.js';

export const reportsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
reportsRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 30, handler: rateLimitHandler }));

reportsRouter.get('/preview', authorize('reports:read'), validate(ctrl.schemas.preview, 'query'), asyncH(ctrl.getPreview));
reportsRouter.post('/generate', authorize('reports:generate'), validate(ctrl.schemas.generate), asyncH(ctrl.postGenerate));
reportsRouter.get('/download', authorize('reports:read'), asyncH(ctrl.getDownload));
reportsRouter.get('/oscal', authorize('reports:read'), validate(ctrl.schemas.oscal, 'query'), asyncH(ctrl.getOscal));
