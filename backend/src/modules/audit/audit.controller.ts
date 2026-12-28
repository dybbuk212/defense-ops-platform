/** Contrôleur HTTP du module audit. */
import type { Request, Response } from 'express';
import { z } from 'zod';
import { anchor, verify } from '../../services/audit-chain.service.js';
import * as service from './audit.service.js';
import * as governance from './audit-governance.service.js';
import * as attestations from './attestation.service.js';
import * as fourEyes from './four-eyes.service.js';
import * as vuln from './vuln-importer.service.js';
import * as remediation from './poam-remediation.service.js';
import { resetConfigCache } from '../../config/index.js';

const poamPatch = z.object({
  status: z.enum(['Open', 'InProgress', 'Mitigated', 'Accepted', 'Closed']).optional(),
  owner: z.string().min(1).max(120).optional(),
  dueDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  milestonePct: z.number().int().min(0).max(100).optional(),
  notes: z.string().max(4000).optional(),
  // Requis (≥ 20 car.) seulement pour une acceptation de risque sur 'Closed'.
  justification: z.string().max(1000).optional(),
});

const importBody = z.object({
  dir: z.string().min(1).max(500).default('./examples/derived'),
});

// Bundle dérivé posté en JSON (poste Windows sans accès au système de
// fichiers de l'API — voir scripts/deploy/Invoke-LiveAuditSmokeTest.ps1 qui
// convertit le evidence-<ts>.json de MeraglimFSO). Mêmes bornes que la
// validation pure du service (validateDerivedBundle) ; le corps reste sous
// la limite express.json (2 Mo) de app.ts.
const derivedRecord = z.record(z.string(), z.unknown());
const importBundleBody = z.object({
  controls: z.object({
    runId: z.string().min(1).max(64),
    host: z.string().min(1).max(255),
    controls: z.array(derivedRecord).min(1).max(500),
  }),
  practices: z
    .object({ practices: z.array(derivedRecord).max(200) })
    .default({ practices: [] }),
  runs: z.object({
    runs: z
      .array(
        z.object({
          runId: z.string().min(1).max(64),
          host: z.string().min(1).max(255),
          mode: z.string().min(1).max(32),
          profile: z.string().min(1).max(64),
          scriptVersion: z.string().max(64).optional(),
          generatedAt: z.string().min(1).max(64),
          score: z.unknown().optional(),
        }),
      )
      .min(1)
      .max(10),
  }),
  poam: z
    .object({ items: z.array(derivedRecord).max(500) })
    .default({ items: [] }),
});

const attestationCreate = z.object({
  practiceId: z.string().min(1).max(32),
  artifactTitle: z.string().min(1).max(255),
  artifactType: z.enum(attestations.ATTESTATION_TYPES),
  artifactSha256: z.string().regex(/^[a-fA-F0-9]{64}$/, 'SHA-256 : 64 caractères hex attendus'),
  storageRef: z.string().min(1).max(500),
  reviewNotes: z.string().min(15).max(4000),
  validDays: z.number().int().min(1).max(365).optional(),
});

const revokeAttestation = z.object({
  reason: z.string().min(15).max(1000),
});

// Four-eyes (2.9.0) : proposition/approbation/rejet par deux opérateurs.
const proposeAcceptance = z.object({
  justification: z.string().trim().min(20).max(1000),
  remediationFlag: z.string().trim().max(65).optional(),
});
const approveAcceptance = z.object({ notes: z.string().trim().max(1000).optional() });
const rejectAcceptance = z.object({ reason: z.string().trim().min(15).max(1000) });
const approveAttestation = z.object({ notes: z.string().trim().max(1000).optional() });
const rejectAttestation = z.object({ reason: z.string().trim().min(15).max(1000) });

// Import scanner : findings normalisés, payload OpenVAS brut, ou JSONL Nuclei.
const vulnImport = z.object({
  scanner: z.enum(['openvas', 'nuclei', 'wazuh-vuln']),
  findings: z.array(z.record(z.string(), z.unknown())).max(500).optional(),
  payload: z.unknown().optional(),
  text: z.string().max(2_000_000).optional(),
});

export async function getOverview(_req: Request, res: Response): Promise<void> {
  res.json(await service.overview());
}

export async function getControls(req: Request, res: Response): Promise<void> {
  const runId = typeof req.query['runId'] === 'string' ? req.query['runId'] : undefined;
  const controls = await service.listControls(runId);
  res.json({ total: controls.length, controls });
}

export async function getPractices(req: Request, res: Response): Promise<void> {
  const runId = typeof req.query['runId'] === 'string' ? req.query['runId'] : undefined;
  const practices = await service.listPractices(runId);
  const counts = {
    covered: practices.filter((p) => p.status === 'covered').length,
    coveredWithGap: practices.filter((p) => p.status === 'covered-with-gap').length,
    notCovered: practices.filter((p) => p.status === 'not-covered').length,
    unknown: practices.filter((p) => p.status === 'unknown').length,
  };
  res.json({ total: practices.length, counts, practices });
}

export async function getPoam(req: Request, res: Response): Promise<void> {
  const status = req.query['status'];
  const items = await service.listPoam(
    typeof status === 'string' ? (status as Parameters<typeof service.listPoam>[0]) : undefined,
  );
  res.json({ total: items.length, items });
}

export async function patchPoam(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof poamPatch>;
  const actor = req.user?.email ?? 'system';
  // Boucle fermée : 'Closed' ne passe JAMAIS par le patch générique — il faut
  // un PASS technique post-remédiation frais ou une acceptation de risque
  // justifiée (≥ 20 car.), route déjà protégée MFA (audit:write).
  if (body.status === 'Closed') {
    const closed = await governance.closePoamWithVerification({
      poamId: req.params['id'] as string,
      actorEmail: actor,
      justification: body.justification,
    });
    const item = (await service.listPoam()).find((p) => p.id === closed.poamId);
    res.json(item ?? closed);
    return;
  }
  const item = await service.updatePoam(req.params['id'] as string, body, actor);
  if (!item) {
    res.status(404).json({ error: 'élément POA&M inconnu', code: 'NOT_FOUND' });
    return;
  }
  res.json(item);
}

/** POST /api/audit/attestations — preuve attestée pour pratique non scriptée (MFA via audit:write). */
export async function postAttestation(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof attestationCreate>;
  const created = await attestations.recordPracticeAttestation({
    ...body,
    attestedBy: req.user?.email ?? 'system',
  });
  res.status(201).json(created);
}

/** GET /api/audit/attestations?practiceId=PE.L2-3.10.1 — historique + état actif/expiré/révoqué. */
export async function getAttestations(req: Request, res: Response): Promise<void> {
  const practiceId = typeof req.query['practiceId'] === 'string' ? (req.query['practiceId'] as string) : undefined;
  const items = await attestations.listPracticeAttestations(practiceId);
  res.json({ total: items.length, items });
}

/** POST /api/audit/attestations/:id/revoke — motif ≥ 15 car. requis. */
export async function postRevokeAttestation(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof revokeAttestation>;
  const out = await attestations.revokePracticeAttestation(
    req.params['id'] as string,
    body.reason,
    req.user?.email ?? 'system',
  );
  res.json({ ok: true, ...out });
}

/** POST /api/audit/poam/:id/propose-acceptance — proposition d'acceptation de risque (premier opérateur). */
export async function postProposeAcceptance(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof proposeAcceptance>;
  const out = await fourEyes.proposePoamRiskAcceptance({
    poamId: req.params['id'] as string,
    proposerEmail: req.user?.email ?? 'system',
    justification: body.justification,
    remediationFlag: body.remediationFlag,
  });
  res.status(201).json(out);
}

/** POST /api/audit/poam/:id/approve-acceptance — approbation par un SECOND opérateur (délègue au gate de clôture). */
export async function postApproveAcceptance(req: Request, res: Response): Promise<void> {
  const out = await fourEyes.approvePoamRiskAcceptance({
    poamId: req.params['id'] as string,
    approverEmail: req.user?.email ?? 'system',
  });
  res.json(out);
}

/** POST /api/audit/poam/:id/reject-acceptance — rejet motivé de la proposition (second opérateur). */
export async function postRejectAcceptance(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof rejectAcceptance>;
  const out = await fourEyes.rejectPoamRiskAcceptance({
    poamId: req.params['id'] as string,
    actorEmail: req.user?.email ?? 'system',
    reason: body.reason,
  });
  res.json(out);
}

/** POST /api/audit/poam/:id/remediation-plan — aperçu dry-run validé contre les paramètres réels du script. */
export async function postPoamRemediationPlan(req: Request, res: Response): Promise<void> {
  const out = await remediation.buildPoamRemediationPlan(req.params['id'] as string, req.user?.email ?? 'system');
  res.json(out);
}

/** POST /api/audit/attestations/:id/approve — approbation four-eyes d'une attestation (second opérateur). */
export async function postApproveAttestation(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof approveAttestation>;
  const out = await fourEyes.approvePracticeAttestation({
    attestationId: req.params['id'] as string,
    approverEmail: req.user?.email ?? 'system',
    notes: body.notes,
  });
  res.json(out);
}

/** POST /api/audit/attestations/:id/reject — rejet motivé d'une attestation (second opérateur). */
export async function postRejectAttestation(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof rejectAttestation>;
  const out = await fourEyes.rejectPracticeAttestation({
    attestationId: req.params['id'] as string,
    actorEmail: req.user?.email ?? 'system',
    reason: body.reason,
  });
  res.json(out);
}

/** POST /api/audit/vulns/import — findings scanner → vulnerability_findings (+ POA&M auto). */
export async function postVulnImport(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof vulnImport>;
  let findings: vuln.CveFinding[];
  if (body.scanner === 'nuclei') {
    if (!body.text) {
      throw Object.assign(new Error('scanner nuclei : champ text (JSONL) requis'), { statusCode: 422 });
    }
    findings = vuln.parseNucleiFindings(body.text);
  } else if (body.payload !== undefined) {
    findings = vuln.parseOpenVasFindings(body.payload, body.scanner);
  } else if (body.findings) {
    findings = vuln.parseOpenVasFindings({ findings: body.findings }, body.scanner);
  } else {
    throw Object.assign(new Error('findings[] ou payload requis'), { statusCode: 422 });
  }
  const out = await vuln.importScanFindings(findings, req.user?.email ?? 'system');
  res.status(201).json(out);
}

/** GET /api/audit/readiness — couverture attestée + score technique effectif (fraîcheur) + expirations proches. */
export async function getReadiness(_req: Request, res: Response): Promise<void> {
  res.json(await attestations.getUnifiedReadiness());
}

/** GET /api/audit/crosswalk — correspondance CMMC ↔ DNSSI (identifiants provisoires, voir migration 007). */
export async function getCrosswalk(req: Request, res: Response): Promise<void> {
  const framework = typeof req.query['framework'] === 'string' ? (req.query['framework'] as string) : undefined;
  const items = await attestations.listCrosswalk(framework);
  res.json({ total: items.length, items });
}

export async function postImport(req: Request, res: Response): Promise<void> {
  const { dir } = req.body as z.infer<typeof importBody>;
  const summaries = await service.importDerived(dir, req.user?.email ?? 'system');
  res.status(201).json({ imported: summaries.length, summaries });
}

/** POST /api/audit/import-bundle — bundle JSON direct (MFA via audit:write). */
export async function postImportBundle(req: Request, res: Response): Promise<void> {
  const bundle = req.body as unknown as service.DerivedBundle;
  const summaries = await service.importDerivedBundle(bundle, req.user?.email ?? 'system');
  res.status(201).json({ imported: summaries.length, summaries });
}

export async function getChain(_req: Request, res: Response): Promise<void> {
  const limit = Number(_req.query['limit'] ?? 0);
  res.json(await verify(Number.isFinite(limit) ? limit : 0));
}

export async function postAnchor(_req: Request, res: Response): Promise<void> {
  res.status(201).json(await anchor());
}

export function reloadConfig(): void {
  // Utilisé uniquement en test : force la relecture de l'environnement.
  resetConfigCache();
}

export const schemas = {
  poamPatch,
  importBody,
  importBundleBody,
  attestationCreate,
  revokeAttestation,
  proposeAcceptance,
  approveAcceptance,
  rejectAcceptance,
  approveAttestation,
  rejectAttestation,
  vulnImport,
};
