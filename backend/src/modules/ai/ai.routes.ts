import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './ai.controller.js';

export const aiRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
aiRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 60, handler: rateLimitHandler }));

aiRouter.post('/ask', authorize('ai:ask'), validate(ctrl.schemas.ask), asyncH(ctrl.postAsk));
aiRouter.post('/analyze', authorize('ai:ask'), validate(ctrl.schemas.analyze), asyncH(ctrl.postAnalyze));
aiRouter.get('/conversations/:id', authorize('ai:ask'), asyncH(ctrl.getConversation));
aiRouter.post('/messages/:id/feedback', authorize('ai:ask'), validate(ctrl.schemas.feedback), asyncH(ctrl.postFeedback));
aiRouter.get('/guardrails', authorize('ai:ask'), asyncH(ctrl.getGuardrails));
