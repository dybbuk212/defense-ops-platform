import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './agents.service.js';

export const schemas = {
  restart: z.object({ agentId: z.string().regex(/^\d{1,4}$/, 'identifiant numérique attendu') }),
  sysmon: z.object({ installed: z.boolean() }),
};

export async function getAgents(_req: Request, res: Response): Promise<void> {
  const { source, agents } = await service.list();
  res.json({ source, total: agents.length, agents });
}

export async function getSummary(_req: Request, res: Response): Promise<void> {
  res.json(await service.fleetSummary());
}

export async function postSync(_req: Request, res: Response): Promise<void> {
  res.json(await service.syncFromWazuh(_req.user?.email ?? 'system'));
}

export async function postRestart(req: Request, res: Response): Promise<void> {
  const { agentId } = req.params as unknown as z.infer<typeof schemas.restart>;
  res.json(await service.restart(agentId, req.user?.email ?? 'system'));
}

export async function postSysmon(req: Request, res: Response): Promise<void> {
  const { installed } = req.body as z.infer<typeof schemas.sysmon>;
  await service.setSysmon(req.params['id'] as string, installed, req.user?.email ?? 'system');
  res.status(204).end();
}
