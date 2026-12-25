import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './deploy.service.js';
import { buildPlan } from './deploy-plan.service.js';
import { loadConfig } from '../../config/index.js';

export const schemas = {
  execute: z.object({
    hostname: z.string().min(1).max(63),
    profile: z.string().default('DefenseStandard'),
    mode: z.enum(['dry-run', 'apply']).default('dry-run'),
  }),
  history: z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) }),
  /**
   * Plan de déploiement. `.strict()` : une clé inconnue est refusée au lieu
   * d'être ignorée silencieusement — c'est ainsi qu'un `enableCertRevocation`
   * (paramètre inexistant dans le script) finissait par produire une commande
   * refusée sur le poste, après la préparation.
   */
  plan: z
    .object({
      mode: z.enum(['Audit', 'Apply']).default('Audit'),
      profile: z.enum(['DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk']),
      options: z
        .object({
          enableFips: z.boolean().optional(),
          enableForcedProxy: z.boolean().optional(),
          proxyServer: z.string().max(253).optional(),
          proxyPort: z.number().int().min(1).max(65535).optional(),
          enableStrictBastionRouting: z.boolean().optional(),
          bastionIp: z.string().max(15).optional(),
          bastionProbePort: z.number().int().min(0).max(65535).optional(),
          installSysmon: z.boolean().optional(),
          sysmonMode: z.enum(['Minimal', 'HighFidelity']).optional(),
          sysmonPath: z.string().max(260).optional(),
          extendedLogRetention: z.boolean().optional(),
          generateProofPackage: z.boolean().optional(),
          fullCmmcMapping: z.boolean().optional(),
          asrMode: z.enum(['Audit', 'Block']).optional(),
          defenderMode: z.enum(['Audit', 'Block']).optional(),
          ntlmMode: z.enum(['Off', 'Audit', 'Block']).optional(),
          enableIpsecVerification: z.boolean().optional(),
          enableBitLocker: z.boolean().optional(),
          bitLockerEscrow: z.enum(['EntraID', 'AD', 'None']).optional(),
          enableUsbLock: z.boolean().optional(),
          denyUnencryptedRemovable: z.boolean().optional(),
          disableRdp: z.boolean().optional(),
          disableNetBios: z.boolean().optional(),
          disableWindowsScriptHost: z.boolean().optional(),
          blockOutboundLegacy: z.boolean().optional(),
          blockInboundIcmp: z.boolean().optional(),
          noRestorePoint: z.boolean().optional(),
          noReboot: z.boolean().optional(),
          force: z.boolean().optional(),
        })
        .strict()
        .default({}),
    })
    .strict(),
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

export async function postPlan(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.plan>;
  const plan = buildPlan({
    mode: body.mode,
    profile: body.profile,
    options: body.options,
    orchestratedProfiles: service.profiles().map((p) => p.name),
  });
  // 422 : la requête est bien formée mais le plan n'est pas exécutable (motif(s) joint(s)).
  res.status(plan.executable ? 200 : 422).json(plan);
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
