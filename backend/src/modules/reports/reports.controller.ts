import type { Request, Response } from 'express';
import { open } from 'node:fs/promises';
import { z } from 'zod';
import * as service from './reports.service.js';
import { isAllowedReportFilename, resolveInsideRoot } from '../../services/paths.js';
import { basename, resolve, sep } from 'node:path';
import { loadConfig } from '../../config/index.js';
import { append } from '../../services/audit-chain.service.js';

const cfg = loadConfig();

export const schemas = {
  generate: z.object({
    type: z.enum(['ssp', 'executive', 'poam']).default('ssp'),
    format: z.enum(['md', 'html', 'csv', 'pdf', 'oscal']).default('pdf'),
  }),
  preview: z.object({ type: z.enum(['ssp', 'executive', 'poam']).default('ssp') }),
  oscal: z.object({ kind: z.enum(['ssp', 'poam', 'assessment-results', 'bundle']).default('ssp') }),
};

export async function postGenerate(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.generate>;
  if (body.format === 'oscal') {
    // Branche OSCAL : bundle SSP+POA&M JSON renvoyé directement (pas de
    // fichier PDF/CSV) — même journalisation que GET /oscal.
    const { document } = await service.buildOscalExport('bundle');
    await append({
      actor: req.user?.email ?? 'system',
      action: 'reports.oscal.export',
      payload: { kind: 'bundle', via: 'generate' },
    });
    res.status(200).json({ ...document, downloadUrl: '/api/reports/oscal?kind=bundle' });
    return;
  }
  const result = await service.generate(body.type, body.format, req.user?.email ?? 'system');
  res.status(201).json({ ...result, downloadUrl: `/api/reports/download?path=${encodeURIComponent(result.path)}` });
}

export async function getOscal(req: Request, res: Response): Promise<void> {
  const { kind } = req.query as unknown as z.infer<typeof schemas.oscal>;
  const { filename, document } = await service.buildOscalExport(kind);
  await append({
    actor: req.user?.email ?? 'system',
    action: 'reports.oscal.export',
    payload: { kind, filename },
  });
  res.type('application/json');
  res.setHeader('content-disposition', `attachment; filename="${filename}"`);
  res.send(JSON.stringify(document, null, 2));
}

export async function getPreview(req: Request, res: Response): Promise<void> {
  const { type } = req.query as unknown as z.infer<typeof schemas.preview>;
  const ctx = await service.buildContext(type);
  res.type('text/markdown').send(ctx.markdown);
}

export async function getDownload(req: Request, res: Response): Promise<void> {
  const requested = typeof req.query['path'] === 'string' ? req.query['path'] : '';
  // Confinement strict : le chemin doit rester sous REPORTS_DIR.
  // L'ancien test (`!path.includes('..')`) laissait passer un chemin absolu
  // comme /etc/passwd ou ./var/../.env : voir tests/unit/paths.test.ts.
  let path: string;
  try {
    path = resolveInsideRoot(cfg.REPORTS_DIR, requested);
  } catch {
    res.status(404).json({ error: 'rapport introuvable', code: 'NOT_FOUND' });
    return;
  }
  // Barrière au point d'usage : le chemin résolu doit rester sous REPORTS_DIR.
  const reportsRoot = resolve(cfg.REPORTS_DIR);
  if (path !== reportsRoot && !path.startsWith(reportsRoot + sep)) {
    res.status(404).json({ error: 'rapport introuvable', code: 'NOT_FOUND' });
    return;
  }
  // Extension autorisée uniquement (défense en profondeur sur le nom servi :
  // jamais un autre fichier confiné sous REPORTS_DIR, alerte #41).
  if (!isAllowedReportFilename(basename(path))) {
    res.status(404).json({ error: 'rapport introuvable', code: 'NOT_FOUND' });
    return;
  }
  // Ouverture directe (aucun existsSync préalable : pas de fenêtre TOCTOU
  // entre le test et l'ouverture). `path` vient de
  // resolveInsideRoot(REPORTS_DIR, …) + garde startsWith ci-dessus.
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    // codeql[js/path-injection]
    handle = await open(path, 'r'); // codeql[js/path-injection]
  } catch {
    res.status(404).json({ error: 'rapport introuvable', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.split('.').pop() ?? 'bin';
  const type = ext === 'pdf' ? 'application/pdf' : ext === 'csv' ? 'text/csv' : ext === 'html' ? 'text/html' : 'text/markdown';
  res.type(type);
  res.setHeader('content-disposition', `attachment; filename="${basename(path)}"`);
  handle.createReadStream().pipe(res);
}
