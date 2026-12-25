import type { Request, Response } from 'express';
import { z } from 'zod';
import { isValidIpv4 } from '../../services/net.util.js';
import * as service from './traffic.service.js';

export const schemas = {
  isolate: z.object({
    ip: z.string().refine(isValidIpv4, 'IPv4 valide attendue (octets ≤ 255)'),
    seconds: z.number().int().min(60).max(3600).optional(),
    dryRun: z.boolean().default(true),
    justification: z.string().min(15).max(1000),
  }),
  undo: z.object({ tokenId: z.string().min(3).max(80) }),
};

export async function getSummary(_req: Request, res: Response): Promise<void> {
  res.json(await service.summary());
}

export async function postIsolate(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.isolate>;
  res.status(201).json(await service.isolate(body, req.user?.email ?? 'system'));
}

export async function postUndo(req: Request, res: Response): Promise<void> {
  const { tokenId } = req.body as z.infer<typeof schemas.undo>;
  const result = await service.undo(tokenId, req.user?.email ?? 'system');
  res.status(result.ok ? 200 : 409).json(result);
}

export async function getPending(_req: Request, res: Response): Promise<void> {
  res.json({ pending: await service.pending() });
}

export async function getAliases(_req: Request, res: Response): Promise<void> {
  res.json({ aliases: await service.aliases() });
}
