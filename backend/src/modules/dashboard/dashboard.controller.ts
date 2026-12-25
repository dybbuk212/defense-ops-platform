import type { Request, Response } from 'express';
import * as service from './dashboard.service.js';

export async function getSummary(_req: Request, res: Response): Promise<void> {
  const data = await service.summary();
  res.json(data);
}
