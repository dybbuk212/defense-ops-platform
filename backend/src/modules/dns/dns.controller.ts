import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './dns.service.js';

export const schemas = {
  create: z.object({
    host: z.string().min(1).max(63),
    domain: z.string().min(3).max(253),
    ip: z.string().regex(/^(\d{1,3}\.){3}\d{1,3}$/),
    descr: z.string().max(200).default(''),
    push: z.boolean().default(true),
  }),
  block: z.object({ domain: z.string().min(3).max(253), reason: z.string().min(5).max(500) }),
};

export async function getList(_req: Request, res: Response): Promise<void> {
  const entries = await service.list();
  res.json({ total: entries.length, entries });
}

export async function postCreate(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.create>;
  res.status(201).json(await service.create({ ...body, actor: req.user?.email ?? 'system' }));
}

export async function deleteOne(req: Request, res: Response): Promise<void> {
  const ok = await service.remove(Number(req.params['id']), req.user?.email ?? 'system');
  res.status(ok ? 204 : 404).end();
}

export async function getBlocklist(_req: Request, res: Response): Promise<void> {
  const entries = await service.blocklist();
  res.json({ total: entries.length, entries });
}

export async function postBlock(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.block>;
  res.status(201).json(await service.blockDomain(body.domain, body.reason, req.user?.email ?? 'system'));
}
