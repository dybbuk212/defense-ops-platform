import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './ota.service.js';

export const schemas = {
  publish: z.object({
    filePath: z.string().min(1).max(500),
    version: z.string().regex(/^\d+\.\d+\.\d+(-[a-z0-9.]+)?$/),
    channel: z.enum(['stable', 'beta', 'canary']).default('stable'),
    notes: z.string().max(2000).default(''),
    dryRun: z.boolean().default(true),
  }),
  plan: z.object({ version: z.string().min(1), targetGroup: z.string().min(1).max(120) }),
  stage: z.object({ success: z.number().int().min(0), failure: z.number().int().min(0) }),
};

export async function getPackages(_req: Request, res: Response): Promise<void> {
  const items = await service.packages();
  res.json({ total: items.length, packages: items });
}

export async function postPublish(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.publish>;
  res.status(201).json(await service.publishPackage({ ...body, actor: req.user?.email ?? 'system' }));
}

export async function postPlan(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.plan>;
  res.status(201).json(await service.planRollout(body.version, body.targetGroup, req.user?.email ?? 'system'));
}

export async function getRollouts(_req: Request, res: Response): Promise<void> {
  const items = await service.rollouts();
  res.json({ total: items.length, rollouts: items });
}

export async function postStage(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.stage>;
  res.json(await service.recordStageResult(Number(req.params['id']), body, req.user?.email ?? 'system'));
}

export async function getKeyStatus(_req: Request, res: Response): Promise<void> {
  const kp = service.keypair();
  res.json({ keyPath: process.env['OTA_SIGNING_KEY_PEM'] ?? './keys/ota-signing.pem', exists: kp.existed, algorithm: 'Ed25519' });
}
