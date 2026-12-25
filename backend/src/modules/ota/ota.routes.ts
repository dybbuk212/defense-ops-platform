import { Router } from 'express';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './ota.controller.js';

export const otaRouter = Router();

otaRouter.get('/packages', authorize('ota:read'), asyncH(ctrl.getPackages));
otaRouter.get('/rollouts', authorize('ota:read'), asyncH(ctrl.getRollouts));
otaRouter.get('/key', authorize('ota:read'), asyncH(ctrl.getKeyStatus));
otaRouter.post('/publish', authorize('ota:deploy'), validate(ctrl.schemas.publish), asyncH(ctrl.postPublish));
otaRouter.post('/plan', authorize('ota:deploy'), validate(ctrl.schemas.plan), asyncH(ctrl.postPlan));
otaRouter.post('/rollouts/:id/result', authorize('ota:deploy'), validate(ctrl.schemas.stage), asyncH(ctrl.postStage));
