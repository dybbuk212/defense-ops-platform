import { Router } from 'express';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './agents.controller.js';

export const agentsRouter = Router();

agentsRouter.get('/', authorize('agents:read'), asyncH(ctrl.getAgents));
agentsRouter.get('/summary', authorize('agents:read'), asyncH(ctrl.getSummary));
agentsRouter.post('/sync', authorize('agents:restart'), asyncH(ctrl.postSync));
agentsRouter.post('/:agentId/restart', authorize('agents:restart'), asyncH(ctrl.postRestart));
agentsRouter.put('/:id/sysmon', authorize('agents:restart'), validate(ctrl.schemas.sysmon), asyncH(ctrl.postSysmon));
