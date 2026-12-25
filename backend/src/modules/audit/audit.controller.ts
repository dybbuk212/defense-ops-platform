/** Contrôleur HTTP du module audit. */
import type { Request, Response } from 'express';
import { z } from 'zod';
import { anchor, verify } from '../../services/audit-chain.service.js';
import * as service from './audit.service.js';
import { resetConfigCache } from '../../config/index.js';

const poamPatch = z.object({
  status: z.enum(['Open', 'InProgress', 'Mitigated', 'Accepted', 'Closed']).optional(),
  owner: z.string().min(1).max(120).optional(),
  dueDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  milestonePct: z.number().int().min(0).max(100).optional(),
  notes: z.string().max(4000).optional(),
});

const importBody = z.object({
  dir: z.string().min(1).max(500).default('./examples/derived'),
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
  const item = await service.updatePoam(req.params['id'] as string, req.body as z.infer<typeof poamPatch>, req.user?.email ?? 'system');
  if (!item) {
    res.status(404).json({ error: 'élément POA&M inconnu', code: 'NOT_FOUND' });
    return;
  }
  res.json(item);
}

export async function postImport(req: Request, res: Response): Promise<void> {
  const { dir } = req.body as z.infer<typeof importBody>;
  const summaries = await service.importDerived(dir, req.user?.email ?? 'system');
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

export const schemas = { poamPatch, importBody };
