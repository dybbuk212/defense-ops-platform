import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './incidents.service.js';

export const schemas = {
  list: z.object({
    status: z.enum(['open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed']).optional(),
    severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
    limit: z.coerce.number().int().min(1).max(500).default(100),
  }),
  create: z.object({
    title: z.string().min(4).max(200),
    severity: z.enum(['low', 'medium', 'high', 'critical']),
    host: z.string().max(63).optional(),
    mitre: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)).max(20).optional(),
    summary: z.string().max(4000).optional(),
    playbookId: z.string().max(40).optional(),
  }),
  transition: z.object({
    to: z.enum(['open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed']),
    note: z.string().max(500).optional(),
  }),
  event: z.object({ kind: z.enum(['note', 'status', 'action', 'evidence', 'ai']).default('note'), body: z.string().min(1).max(8000) }),
  run: z.object({ playbookId: z.string().min(1), dryRun: z.boolean().default(true) }),
};

export async function getList(req: Request, res: Response): Promise<void> {
  const q = req.query as unknown as z.infer<typeof schemas.list>;
  const items = await service.list(q);
  res.json({ total: items.length, items });
}

export async function getOne(req: Request, res: Response): Promise<void> {
  const item = await service.get(req.params['id'] as string);
  if (!item) {
    res.status(404).json({ error: 'incident inconnu', code: 'NOT_FOUND' });
    return;
  }
  res.json(item);
}

export async function postCreate(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.create>;
  const incident = await service.create({ ...body, owner: req.user?.email ?? 'system' });
  res.status(201).json(incident);
}

export async function postTransition(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.transition>;
  const result = await service.transition(req.params['id'] as string, body.to, req.user?.email ?? 'system', body.note);
  res.status(result.allowed ? 200 : 409).json(result);
}

export async function postEvent(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.event>;
  res.status(201).json(await service.addEvent(req.params['id'] as string, req.user?.email ?? 'system', body.kind, body.body));
}

export async function postRunPlaybook(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.run>;
  res.status(200).json(await service.runPlaybook(req.params['id'] as string, body.playbookId, req.user?.email ?? 'system', body.dryRun));
}

export async function getPlaybooks(_req: Request, res: Response): Promise<void> {
  res.json({ playbooks: service.loadPlaybooks() });
}
