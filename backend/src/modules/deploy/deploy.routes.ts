import { Router } from 'express';
import { rateLimit } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './deploy.controller.js';

export const deployRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
deployRouter.use(rateLimit({ name: 'deploy', windowMs: 60_000, max: 30 }));

deployRouter.get('/profiles', authorize('deploy:execute'), asyncH(ctrl.getProfiles));
// Construit la ligne de commande exacte sans rien exécuter : c'est une lecture
// (aucun octet n'est envoyé au poste), donc pas d'exigence MFA ici — l'exigence
// reste sur `/execute`, l'action qui, elle, écrit sur le poste.
deployRouter.post(
  '/plan',
  authorize('deploy:execute', { requireMfa: false }),
  validate(ctrl.schemas.plan),
  asyncH(ctrl.postPlan),
);
deployRouter.post('/execute', authorize('deploy:execute'), validate(ctrl.schemas.execute), asyncH(ctrl.postExecute));
deployRouter.get('/history', authorize('deploy:execute'), validate(ctrl.schemas.history, 'query'), asyncH(ctrl.getHistory));
deployRouter.get('/history/:id', authorize('deploy:execute'), asyncH(ctrl.getDetail));
