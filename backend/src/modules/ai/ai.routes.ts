import { Router } from 'express';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './ai.controller.js';

export const aiRouter = Router();

aiRouter.post('/ask', authorize('ai:ask'), validate(ctrl.schemas.ask), asyncH(ctrl.postAsk));
aiRouter.get('/conversations/:id', authorize('ai:ask'), asyncH(ctrl.getConversation));
aiRouter.post('/messages/:id/feedback', authorize('ai:ask'), validate(ctrl.schemas.feedback), asyncH(ctrl.postFeedback));
aiRouter.get('/guardrails', authorize('ai:ask'), asyncH(ctrl.getGuardrails));
