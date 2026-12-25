import { Router } from 'express';
import { rateLimit } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './reports.controller.js';

export const reportsRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
reportsRouter.use(rateLimit({ name: 'reports', windowMs: 60_000, max: 30 }));

reportsRouter.get('/preview', authorize('reports:read'), validate(ctrl.schemas.preview, 'query'), asyncH(ctrl.getPreview));
reportsRouter.post('/generate', authorize('reports:generate'), validate(ctrl.schemas.generate), asyncH(ctrl.postGenerate));
reportsRouter.get('/download', authorize('reports:read'), asyncH(ctrl.getDownload));
