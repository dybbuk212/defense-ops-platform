/** Routes du module audit — préfixe /api/audit. */
import { Router } from 'express';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './audit.controller.js';

export const auditRouter = Router();

auditRouter.get('/overview', authorize('audit:read'), asyncH(ctrl.getOverview));
auditRouter.get('/controls', authorize('audit:read'), asyncH(ctrl.getControls));
auditRouter.get('/practices', authorize('audit:read'), asyncH(ctrl.getPractices));
auditRouter.get('/poam', authorize('audit:read'), asyncH(ctrl.getPoam));
auditRouter.patch('/poam/:id', authorize('audit:write'), validate(ctrl.schemas.poamPatch), asyncH(ctrl.patchPoam));
auditRouter.post('/import', authorize('audit:write'), validate(ctrl.schemas.importBody), asyncH(ctrl.postImport));
auditRouter.get('/chain', authorize('audit:read'), asyncH(ctrl.getChain));
auditRouter.post('/chain/anchor', authorize('audit:write'), asyncH(ctrl.postAnchor));
