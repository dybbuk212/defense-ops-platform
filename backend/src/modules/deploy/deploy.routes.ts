import { Router } from 'express';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './deploy.controller.js';

export const deployRouter = Router();

deployRouter.get('/profiles', authorize('deploy:execute'), asyncH(ctrl.getProfiles));
deployRouter.post('/execute', authorize('deploy:execute'), validate(ctrl.schemas.execute), asyncH(ctrl.postExecute));
deployRouter.get('/history', authorize('deploy:execute'), validate(ctrl.schemas.history, 'query'), asyncH(ctrl.getHistory));
deployRouter.get('/history/:id', authorize('deploy:execute'), asyncH(ctrl.getDetail));
