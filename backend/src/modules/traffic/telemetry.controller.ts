/** Contrôleurs télémétrie : webhook capteur, flux alarmes webShark, collecte Velociraptor. */
import type { Request, Response } from 'express';
import { z } from 'zod';
import { loadConfig } from '../../config/index.js';
import * as service from './telemetry-ingestion.service.js';

const cfg = loadConfig();

export const schemas = {
  suricata: z
    .object({
      timestamp: z.string().optional(),
      event_type: z.string().optional(),
      src_ip: z.string().optional(),
      src_port: z.number().optional(),
      dest_ip: z.string().optional(),
      dest_port: z.number().optional(),
      proto: z.string().optional(),
      evidence_sha256: z
        .string()
        .regex(/^[a-fA-F0-9]{64}$/)
        .optional(),
      tls: z
        .object({
          version: z.string().optional(),
          cipher: z.string().optional(),
          sni: z.string().optional(),
        })
        .passthrough()
        .optional(),
      pcap_metadata: z
        .object({
          sha256: z
            .string()
            .regex(/^[a-fA-F0-9]{64}$/)
            .optional(),
          storage_ref: z.string().optional(),
        })
        .passthrough()
        .optional(),
      alert: z
        .object({
          signature: z.string().min(1).optional(),
          signature_id: z.union([z.number(), z.string()]).optional(),
          severity: z.number().int().min(1).max(4).optional(),
          category: z.string().optional(),
          action: z.string().optional(),
        })
        .passthrough()
        .optional(),
    })
    .passthrough(),
  collect: z.object({
    incidentId: z.string().regex(/^INC-\d{4}-\d+$/, 'identifiant d’incident INC-AAAA-NNNN attendu'),
    clientId: z.string().min(1).max(128),
    hostname: z.string().min(1).max(255),
    artifactName: z.enum(service.VELOCIRAPTOR_ARTIFACTS),
    justification: z.string().min(15).max(1000),
    armLive: z.boolean().optional(),
  }),
};

/** POST /api/traffic/webhooks/suricata — capteur (HMAC, monté avant JWT analyste). */
export async function postSuricataWebhook(req: Request, res: Response): Promise<void> {
  const evt = req.body as service.TelemetryEve;
  const out = await service.ingestSuricataTelemetryEvent(evt, 'webhook:suricata');
  if (!out.stored) {
    res.status(200).json({ ok: true, stored: false, reason: out.reason, fipsCompliant: out.fipsCompliant });
    return;
  }
  res.status(out.created ? 201 : 200).json({ ok: true, ...out });
}

/** GET /api/traffic/alarms — flux Trafic/webShark + dock Alarmes. */
export async function getAlarms(req: Request, res: Response): Promise<void> {
  const nonFipsOnly = req.query['nonFipsOnly'] === 'true';
  const severityRaw = Number(req.query['severity']);
  const limitRaw = Number(req.query['limit']);
  const items = await service.listNetworkAlarms({
    nonFipsOnly,
    ...(Number.isFinite(severityRaw) && req.query['severity'] !== undefined ? { severity: severityRaw } : {}),
    ...(Number.isFinite(limitRaw) && req.query['limit'] !== undefined ? { limit: limitRaw } : {}),
  });
  res.json({
    items,
    caveats: [
      'Les .pcap bruts restent dans le stockage FIPS de l’enclave ; seuls leurs SHA-256 et les en-têtes de flux sont exposés.',
      'fipsCompliant = false signale une suite TLS hors liste approuvée FIPS 140-2/140-3 (vue webShark).',
    ],
  });
}

/**
 * POST /api/traffic/forensics/collect — collecte Velociraptor lecture seule.
 * MFA exigé par la route (permission incidents:write) ; dry-run tant que
 * DEPLOY_DRY_RUN est actif ou que l'armement explicite est absent.
 */
export async function postForensicsCollect(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.collect>;
  const dryRun = cfg.DEPLOY_DRY_RUN ? true : body.armLive !== true;
  const result = await service.triggerVelociraptorCollection({
    incidentId: body.incidentId,
    clientId: body.clientId,
    hostname: body.hostname,
    artifactName: body.artifactName,
    justification: body.justification,
    requestedById: req.user?.id ?? 0,
    requestedByEmail: req.user?.email ?? 'system',
    dryRun,
  });
  res.status(result.status === 'dry_run' ? 200 : 201).json(result);
}

/** GET /api/traffic/forensics — historique des collectes (vue Cas). */
export async function getForensics(req: Request, res: Response): Promise<void> {
  const incidentId = typeof req.query['incidentId'] === 'string' ? (req.query['incidentId'] as string) : undefined;
  const limitRaw = Number(req.query['limit']);
  const items = await service.listForensicArtifacts(
    incidentId,
    Number.isFinite(limitRaw) && req.query['limit'] !== undefined ? limitRaw : 100,
  );
  res.json({ items });
}
