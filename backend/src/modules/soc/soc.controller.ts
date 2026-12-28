import type { Request, Response } from 'express';
import * as service from './soc.service.js';

export async function getSummary(_req: Request, res: Response): Promise<void> {
  res.json(await service.socSummary());
}
