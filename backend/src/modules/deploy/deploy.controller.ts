import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './deploy.service.js';
import { loadConfig } from '../../config/index.js';

export const schemas = {
  execute: z.object({
    hostname: z.string().min(1).max(63),
    profile: z.string().default('DefenseStandard'),
    mode: z.enum(['dry-run', 'apply']).default('dry-run'),
  }),
  history: z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) }),
};

export async function getProfiles(_req: Request, res: Response): Promise<void> {
  const cfg = loadConfig();
  res.json({ dryRunLocked: cfg.DEPLOY_DRY_RUN, profiles: service.profiles() });
}

export async function postExecute(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.execute>;
  const result = await service.execute({ ...body, actor: req.user?.email ?? 'system' });
  res.status(result.status === 'failed' ? 502 : 201).json(result);
}

export async function getHistory(req: Request, res: Response): Promise<void> {
  const { limit } = req.query as unknown as z.infer<typeof schemas.history>;
  res.json({ deployments: await service.history(limit) });
}

export async function getDetail(req: Request, res: Response): Promise<void> {
  const item = await service.detail(Number(req.params['id']));
  if (!item) {
    res.status(404).json({ error: 'déploiement inconnu', code: 'NOT_FOUND' });
    return;
  }
  res.json(item);
}
