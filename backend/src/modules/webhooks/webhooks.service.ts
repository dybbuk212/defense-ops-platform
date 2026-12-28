/**
 * Récepteurs webhook de la pile auto-hébergée (Suricata, Wazuh,
 * Velociraptor, OpenVAS, Shuffle…).
 *
 * Contrat : chaque outil pousse du JSON structuré ; cette couche
 * normalise, déduplique, puis écrit dans les tables existantes
 * (incidents, incident_events, traffic_events, poam_items) et dans la
 * chaîne d'audit HMAC. L'API Express reste la source de vérité :
 * aucun webhook ne déclenche d'action d'infrastructure — la création
 * d'incident et l'ouverture de POA&M sont les seuls effets, et le
 * confinement reste soumis à l'approbation humaine (MFA + justification).
 */
import { timingSafeEqual } from 'node:crypto';
import { query } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { append } from '../../services/audit-chain.service.js';
import { canonicalJson, equalHex, hmacSha256Hex, sha256Hex } from '../../services/crypto.service.js';
import { childLogger } from '../../services/logger.js';
import { create as createIncident, addEvent } from '../incidents/incidents.service.js';
import { triageSecurityEvent, redactPii } from '../ai/ai.service.js';
import type { IncidentSeverity } from '../incidents/incidents.types.js';
import type { NormalizedAlert, OpenVasFinding, OpenVasResult, VelociraptorFlowInput } from './webhooks.types.js';

const log = childLogger('webhooks');
const cfg = loadConfig();

/* ------------------------------------------------------------------ */
/* Authentification des webhooks                                       */
/* ------------------------------------------------------------------ */

/**
 * Deux modes acceptés :
 *  1. en-tête `x-defense-signature: sha256=<hmac hex>` calculé sur le JSON
 *     canonique du corps avec WEBHOOK_SECRET (recommandé) ;
 *  2. en-tête `x-webhook-secret: <secret>` (outils simples : hook shell,
 *     Shuffle sans custom header HMAC…).
 * Comparaisons en temps constant (sur hachages pour égaliser les longueurs).
 */
export function verifyWebhookAuth(headers: Record<string, string | undefined>, body: unknown): boolean {
  const secret = cfg.WEBHOOK_SECRET;
  if (!secret || secret.startsWith('change-me')) return false;
  const signature = headers['x-defense-signature'];
  if (signature) {
    const hex = signature.replace(/^sha256=/, '').trim().toLowerCase();
    return equalHex(hex, hmacSha256Hex(secret, canonicalJson(body)));
  }
  const shared = headers['x-webhook-secret'];
  if (shared) {
    const a = Buffer.from(sha256Hex(shared));
    const b = Buffer.from(sha256Hex(secret));
    return a.length === b.length && timingSafeEqual(a, b);
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* Normalisation Suricata (eve.json)                                   */
/* ------------------------------------------------------------------ */

function suricataSeverity(sev: number | undefined): IncidentSeverity {
  // eve.json : severity 1 = la plus grave.
  if (sev !== undefined && sev <= 1) return 'critical';
  if (sev === 2) return 'high';
  if (sev === 3) return 'medium';
  return 'low';
}

export interface SuricataEve {
  timestamp?: string;
  event_type?: string;
  src_ip?: string;
  src_port?: number;
  dest_ip?: string;
  dest_port?: number;
  proto?: string;
  evidence_sha256?: string;
  alert?: {
    signature?: string;
    signature_id?: number | string;
    severity?: number;
    category?: string;
    action?: string;
  };
  tls?: { version?: string; cipher?: string; sni?: string };
  pcap_metadata?: { sha256?: string; storage_ref?: string };
  flow?: Record<string, unknown>;
}

export function normalizeSuricata(eve: SuricataEve): NormalizedAlert | null {
  const signature = eve.alert?.signature?.trim();
  if (!signature) return null;
  const src = eve.src_ip ?? null;
  const dst = eve.dest_ip ?? null;
  // Preuve capteur : métadonnées tshark du shipper (infra/suricata/) ou
  // champ explicite — validée hex64 avant d'être rattachée comme evidence.
  const evidenceRaw = (eve.pcap_metadata?.sha256 ?? eve.evidence_sha256 ?? '').trim().toLowerCase();
  const evidenceSha256 = /^[a-f0-9]{64}$/.test(evidenceRaw) ? evidenceRaw : undefined;
  return {
    source: 'suricata',
    ...(evidenceSha256 ? { evidenceSha256 } : {}),
    title: `Suricata : ${signature}`.slice(0, 200),
    severity: suricataSeverity(eve.alert?.severity),
    host: dst ?? src,
    detail: [
      `signature=${signature}`,
      eve.alert?.category ? `catégorie=${eve.alert.category}` : null,
      eve.proto ? `proto=${eve.proto}` : null,
      src ? `src=${src}${eve.src_port ? `:${eve.src_port}` : ''}` : null,
      dst ? `dst=${dst}${eve.dest_port ? `:${eve.dest_port}` : ''}` : null,
      eve.timestamp ? `ts=${eve.timestamp}` : null,
    ]
      .filter(Boolean)
      .join(' · '),
    mitre: [],
  };
}

/* ------------------------------------------------------------------ */
/* Normalisation Wazuh                                                 */
/* ------------------------------------------------------------------ */

export interface WazuhAlert {
  timestamp?: string;
  agent?: { name?: string; ip?: string; id?: string };
  location?: string;
  rule?: { level?: number; description?: string; groups?: string[]; mitre?: { id?: string[] } };
  full_log?: string;
  data?: Record<string, unknown>;
}

function wazuhSeverity(level: number | undefined): IncidentSeverity {
  if (level !== undefined && level >= 12) return 'critical';
  if (level !== undefined && level >= 8) return 'high';
  if (level !== undefined && level >= 4) return 'medium';
  return 'low';
}

export function normalizeWazuh(alert: WazuhAlert): NormalizedAlert | null {
  const description = alert.rule?.description?.trim();
  if (!description) return null;
  const host = alert.agent?.name ?? null;
  const mitre = (alert.rule?.mitre?.id ?? []).filter((id) => /^T\d{4}(\.\d{3})?$/.test(id));
  return {
    source: 'wazuh',
    title: `Wazuh : ${description}`.slice(0, 200),
    severity: wazuhSeverity(alert.rule?.level),
    host,
    detail: [
      alert.rule?.level !== undefined ? `niveau=${alert.rule.level}` : null,
      alert.agent?.ip ? `agent_ip=${alert.agent.ip}` : null,
      alert.location ? `location=${alert.location}` : null,
      alert.full_log ? redactPii(alert.full_log).slice(0, 300) : null,
    ]
      .filter(Boolean)
      .join(' · '),
    mitre,
  };
}

/* ------------------------------------------------------------------ */
/* Ingestion commune alertes → incidents (+ triage IA optionnel)       */
/* ------------------------------------------------------------------ */

async function findOpenDuplicate(title: string, host: string | null): Promise<string | null> {
  const res = await query<{ id: string }>(
    `SELECT id FROM incidents
      WHERE title = $1 AND status <> 'closed'
        AND ($2::text IS NULL OR host = $2)
        AND detected_at > now() - interval '24 hours'
      ORDER BY detected_at DESC LIMIT 1`,
    [title, host],
  );
  return res.rows[0]?.id ?? null;
}

export async function ingestAlert(alert: NormalizedAlert): Promise<{ created: boolean; incidentId: string }> {
  const actor = `webhook:${alert.source}`;
  const duplicateId = await findOpenDuplicate(alert.title, alert.host);
  if (duplicateId) {
    await addEvent(duplicateId, actor, 'evidence', `Alerte ${alert.source} répétée (dédupliquée) : ${alert.detail}`);
    return { created: false, incidentId: duplicateId };
  }

  const incident = await createIncident({
    title: alert.title,
    severity: alert.severity,
    host: alert.host,
    mitre: alert.mitre,
    summary: alert.detail,
    owner: actor,
  });

  if (alert.source === 'suricata') {
    // Alimente la page Trafic (repli local quand pfSense est injoignable).
    await query(
      `INSERT INTO traffic_events (signature, severity, src_ip) VALUES ($1,$2,$3)`,
      [alert.title.replace(/^Suricata : /, ''), alert.severity === 'critical' ? 1 : alert.severity === 'high' ? 2 : 3, alert.host ?? ''],
    ).catch(() => undefined);
  }

  // Triage IA local (optionnel) : résumé + contrôle NIST, relu par un analyste.
  const triage = await triageSecurityEvent({
    title: alert.title,
    severity: alert.severity,
    host: alert.host,
    detail: alert.detail,
    actor,
  }).catch(() => null);
  if (triage) {
    await addEvent(
      incident.id,
      'ai-triage',
      'ai',
      `Triage IA (${triage.provider}) — contrôle ${triage.controlId ?? 'n/a'} : ${triage.summary} Confinement suggéré : ${triage.containment}`,
    );
  }
  if (alert.evidenceSha256) {
    await addEvent(incident.id, actor, 'evidence', `Preuve jointe (SHA-256) : ${alert.evidenceSha256}`);
  }
  log.info('alerte webhook ingérée', { source: alert.source, incidentId: incident.id, severity: alert.severity });
  return { created: true, incidentId: incident.id };
}

/* ------------------------------------------------------------------ */
/* Velociraptor : preuves forensiques rattachées aux incidents         */
/* ------------------------------------------------------------------ */

export async function ingestVelociraptorFlow(
  flow: VelociraptorFlowInput,
): Promise<{ attached: boolean; incidentId: string | null }> {
  const actor = 'webhook:velociraptor';
  const host = flow.host ?? flow.clientId ?? null;
  const summary = flow.summary ?? `Collecte Velociraptor ${flow.artifact ?? 'flow'}${flow.flowId ? ` (${flow.flowId})` : ''} terminée.`;
  const evidence = flow.evidenceSha256 ? `SHA-256 de la preuve : ${flow.evidenceSha256}. ` : '';

  let targetId = flow.incidentId ?? null;
  if (!targetId && host) {
    const res = await query<{ id: string }>(
      `SELECT id FROM incidents WHERE (host = $1 OR host = $2) AND status <> 'closed' ORDER BY detected_at DESC LIMIT 1`,
      [host, flow.clientId ?? host],
    );
    targetId = res.rows[0]?.id ?? null;
  }

  await append({
    actor,
    action: 'webhook.velociraptor.flow',
    target: targetId ?? undefined,
    payload: { flowId: flow.flowId ?? null, host, artifact: flow.artifact ?? null, evidenceSha256: flow.evidenceSha256 ?? null },
  });

  if (!targetId) return { attached: false, incidentId: null };
  await addEvent(targetId, actor, 'evidence', `${evidence}${summary}`);
  return { attached: true, incidentId: targetId };
}

/* ------------------------------------------------------------------ */
/* OpenVAS : vulnérabilités CVSS ≥ 7.0 → POA&M automatique             */
/* ------------------------------------------------------------------ */

export function openVasSeverity(cvss: number | undefined, declared?: string): 'Low' | 'Medium' | 'High' | 'Critical' {
  if (cvss !== undefined) {
    if (cvss >= 9) return 'Critical';
    if (cvss >= 7) return 'High';
    if (cvss >= 4) return 'Medium';
    return 'Low';
  }
  const s = (declared ?? '').toLowerCase();
  if (s.includes('crit')) return 'Critical';
  if (s.includes('high') || s.includes('élev')) return 'High';
  if (s.includes('med') || s.includes('moyen')) return 'Medium';
  return 'Low';
}

export function isActionableFinding(f: OpenVasFinding): boolean {
  if (typeof f.cvss === 'number') return f.cvss >= 7.0;
  const sev = openVasSeverity(undefined, f.severity);
  return sev === 'High' || sev === 'Critical';
}

export async function ingestOpenVasFindings(findings: OpenVasFinding[]): Promise<OpenVasResult> {
  const result: OpenVasResult = { created: 0, skipped: 0, belowThreshold: 0, poamIds: [] };
  for (const f of findings) {
    if (!isActionableFinding(f)) {
      result.belowThreshold += 1;
      continue;
    }
    const severity = openVasSeverity(f.cvss, f.severity);
    const port = f.port !== undefined && f.port !== '' ? `:${f.port}` : '';
    const weakness = `${f.name}${f.cve ? ` (${f.cve})` : ''} sur ${f.host}${port}${typeof f.cvss === 'number' ? ` — CVSS ${f.cvss}` : ''}`;
    const id = `POAM-VULN-${sha256Hex(`${f.cve ?? f.name}|${f.host}${port}`).slice(0, 12).toUpperCase()}`;
    const inserted = await query<{ id: string }>(
      `INSERT INTO poam_items (id, weakness, control_id, title, severity, current_state, owner, status, due_date)
       VALUES ($1,$2,$3,$4,$5,$6,'ISSO','Open', current_date + interval '30 days')
       ON CONFLICT (id) DO NOTHING RETURNING id`,
      [
        id,
        weakness,
        null,
        f.name.slice(0, 200),
        severity,
        `Détecté par OpenVAS${f.solution ? ` — ${f.solution}` : ' — remédiation requise (scan authentifié hebdomadaire)'}`,
      ],
    );
    if (inserted.rows[0]) {
      result.created += 1;
      result.poamIds.push(id);
    } else {
      result.skipped += 1;
    }
  }
  await append({
    actor: 'webhook:openvas',
    action: 'webhook.openvas.import',
    payload: { total: findings.length, created: result.created, skipped: result.skipped, belowThreshold: result.belowThreshold },
  });
  return result;
}
