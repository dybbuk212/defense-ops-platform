/** Contrôleurs webhook : validation zod puis ingestion (service). */
import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './webhooks.service.js';
import { ingestSuricataTelemetryEvent, type TelemetryEve } from '../traffic/telemetry-ingestion.service.js';

const eveSchema = z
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
        signature: z.string().min(1),
        signature_id: z.union([z.number(), z.string()]).optional(),
        severity: z.number().int().min(1).max(4).optional(),
        category: z.string().optional(),
        action: z.string().optional(),
      })
      .passthrough(),
  })
  .passthrough();

const wazuhSchema = z
  .object({
    agent: z.object({ name: z.string().optional(), ip: z.string().optional(), id: z.string().optional() }).passthrough().optional(),
    location: z.string().optional(),
    rule: z
      .object({
        level: z.number().optional(),
        description: z.string().min(1),
        groups: z.array(z.string()).optional(),
        mitre: z.object({ id: z.array(z.string()).optional() }).passthrough().optional(),
      })
      .passthrough(),
    full_log: z.string().optional(),
  })
  .passthrough();

const velociraptorSchema = z
  .object({
    flow_id: z.string().optional(),
    incident_id: z.string().optional(),
    host: z.string().optional(),
    client_id: z.string().optional(),
    artifact: z.string().optional(),
    evidence_sha256: z
      .string()
      .regex(/^[a-fA-F0-9]{64}$/)
      .optional(),
    summary: z.string().max(4000).optional(),
  })
  .passthrough();

const openvasSchema = z.object({
  findings: z
    .array(
      z.object({
        host: z.string().min(1),
        name: z.string().min(1),
        cve: z.string().optional(),
        cvss: z.number().min(0).max(10).optional(),
        severity: z.string().optional(),
        port: z.union([z.string(), z.number()]).optional(),
        solution: z.string().optional(),
      }),
    )
    .min(1)
    .max(1000),
});

export const schemas = {
  suricata: eveSchema,
  wazuh: wazuhSchema,
  velociraptor: velociraptorSchema,
  openvas: openvasSchema,
};

export async function postSuricata(req: Request, res: Response): Promise<void> {
  // Passage par le service télémétrie : persistance network_alarms +
  // classification FIPS en plus de l'ingestion incident historique.
  // Les handshakes TLS conformes sans alerte sont ignorés proprement (200,
  // stored:false) ; un TLS non-FIPS seul escalade vers un incident.
  const eve = req.body as unknown as TelemetryEve;
  const out = await ingestSuricataTelemetryEvent(eve, 'webhook:suricata');
  if (!out.stored) {
    res.status(200).json({ ok: true, stored: false, reason: out.reason, fipsCompliant: out.fipsCompliant });
    return;
  }
  res.status(out.created ? 201 : 200).json({ ok: true, ...out });
}

export async function postWazuh(req: Request, res: Response): Promise<void> {
  const wazuh = req.body as z.infer<typeof schemas.wazuh>;
  const alert = service.normalizeWazuh(wazuh);
  if (!alert) {
    res.status(422).json({ error: 'alerte Wazuh sans description', code: 'VALIDATION' });
    return;
  }
  const out = await service.ingestAlert(alert);
  res.status(out.created ? 201 : 200).json({ ok: true, ...out });
}

export async function postVelociraptor(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.velociraptor>;
  const out = await service.ingestVelociraptorFlow({
    flowId: body.flow_id,
    incidentId: body.incident_id,
    host: body.host,
    clientId: body.client_id,
    artifact: body.artifact,
    evidenceSha256: body.evidence_sha256,
    summary: body.summary,
  });
  res.status(200).json({ ok: true, ...out });
}

export async function postOpenVas(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.openvas>;
  const out = await service.ingestOpenVasFindings(body.findings);
  res.status(200).json({ ok: true, ...out });
}
