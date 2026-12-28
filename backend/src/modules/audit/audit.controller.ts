/** Contrôleur HTTP du module audit. */
import type { Request, Response } from 'express';
import { z } from 'zod';
import { anchor, verify } from '../../services/audit-chain.service.js';
import * as service from './audit.service.js';
import * as governance from './audit-governance.service.js';
import * as attestations from './attestation.service.js';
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

export const schemas = { poamPatch, importBody, importBundleBody, attestationCreate, revokeAttestation };
