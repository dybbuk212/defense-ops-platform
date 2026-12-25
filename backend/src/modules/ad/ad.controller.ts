import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './ad.service.js';

export const schemas = {
  list: z.object({ limit: z.coerce.number().int().min(1).max(2000).default(200), enabledOnly: z.coerce.boolean().default(false) }),
  toggle: z.object({ dn: z.string().min(3).max(500), enabled: z.boolean() }),
  report: z.object({ staleDays: z.coerce.number().int().min(7).max(365).default(45), pwdMaxDays: z.coerce.number().int().min(30).max(730).default(365) }),
};

export async function getUsers(req: Request, res: Response): Promise<void> {
  const q = req.query as unknown as z.infer<typeof schemas.list>;
  res.json({ users: await service.users(q.limit, q.enabledOnly) });
}

export async function getReport(req: Request, res: Response): Promise<void> {
  const q = req.query as unknown as z.infer<typeof schemas.report>;
  res.json(await service.complianceReport(q.staleDays, q.pwdMaxDays));
}

export async function postToggle(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.toggle>;
  res.json(await service.setEnabled(body.dn, body.enabled, req.user?.email ?? 'system'));
}

export async function getHealth(_req: Request, res: Response): Promise<void> {
  res.json(await service.health());
}
