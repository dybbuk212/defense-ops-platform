/** Routes du module audit — préfixe /api/audit. */
import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../middleware/rateLimit.js';
import { authorize } from '../../middleware/rbac.js';
import { asyncH } from '../../middleware/errorHandler.js';
import { validate } from '../../middleware/validate.js';
import * as ctrl from './audit.controller.js';

export const auditRouter = Router();

// Budget propre au module (voir docs/SECURITE-DEPENDANCES.md §Limitation de débit).
auditRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 120, handler: rateLimitHandler }));

auditRouter.get('/overview', authorize('audit:read'), asyncH(ctrl.getOverview));
auditRouter.get('/controls', authorize('audit:read'), asyncH(ctrl.getControls));
auditRouter.get('/practices', authorize('audit:read'), asyncH(ctrl.getPractices));
auditRouter.get('/poam', authorize('audit:read'), asyncH(ctrl.getPoam));
auditRouter.patch('/poam/:id', authorize('audit:write'), validate(ctrl.schemas.poamPatch), asyncH(ctrl.patchPoam));
auditRouter.post('/attestations', authorize('audit:write'), validate(ctrl.schemas.attestationCreate), asyncH(ctrl.postAttestation));
auditRouter.get('/attestations', authorize('audit:read'), asyncH(ctrl.getAttestations));
auditRouter.post('/attestations/:id/revoke', authorize('audit:write'), validate(ctrl.schemas.revokeAttestation), asyncH(ctrl.postRevokeAttestation));
// Four-eyes (2.9.0) : proposition + approbation par deux opérateurs distincts.
auditRouter.post('/poam/:id/propose-acceptance', authorize('audit:write'), validate(ctrl.schemas.proposeAcceptance), asyncH(ctrl.postProposeAcceptance));
auditRouter.post('/poam/:id/approve-acceptance', authorize('audit:write'), validate(ctrl.schemas.approveAcceptance), asyncH(ctrl.postApproveAcceptance));
auditRouter.post('/poam/:id/reject-acceptance', authorize('audit:write'), validate(ctrl.schemas.rejectAcceptance), asyncH(ctrl.postRejectAcceptance));
auditRouter.post('/poam/:id/remediation-plan', authorize('audit:write'), asyncH(ctrl.postPoamRemediationPlan));
auditRouter.post('/attestations/:id/approve', authorize('audit:write'), validate(ctrl.schemas.approveAttestation), asyncH(ctrl.postApproveAttestation));
auditRouter.post('/attestations/:id/reject', authorize('audit:write'), validate(ctrl.schemas.rejectAttestation), asyncH(ctrl.postRejectAttestation));
auditRouter.post('/vulns/import', authorize('audit:write'), validate(ctrl.schemas.vulnImport), asyncH(ctrl.postVulnImport));
auditRouter.get('/readiness', authorize('audit:read'), asyncH(ctrl.getReadiness));
auditRouter.get('/crosswalk', authorize('audit:read'), asyncH(ctrl.getCrosswalk));
auditRouter.post('/import', authorize('audit:write'), validate(ctrl.schemas.importBody), asyncH(ctrl.postImport));
auditRouter.post('/import-bundle', authorize('audit:write'), validate(ctrl.schemas.importBundleBody), asyncH(ctrl.postImportBundle));
auditRouter.get('/chain', authorize('audit:read'), asyncH(ctrl.getChain));
auditRouter.post('/chain/anchor', authorize('audit:write'), asyncH(ctrl.postAnchor));
