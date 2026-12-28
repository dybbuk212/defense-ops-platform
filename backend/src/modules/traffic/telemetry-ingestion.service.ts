/**
 * Ingestion télémétrie réseau — flux des vues Trafic/webShark, Alarmes et Cas.
 *
 * Reçoit les événements Suricata eve.json (alertes + handshakes TLS) et les
 * métadonnées de captures tshark produites par le capteur de l'enclave
 * (infra/suricata/eve-hmac-shipper.py) :
 *  - chaque événement significatif est persisté dans `network_alarms`
 *    (migration 005) — jamais de payload .pcap en base, seulement son
 *    SHA-256 et sa référence de stockage dans le vault de l'enclave ;
 *  - les suites de chiffrement TLS sont classées FIPS 140-2/140-3 ou non :
 *    un chiffrement non conforme sur le trafic de frontière est une
 *    escalade immédiate (contrôle CMMC SC.L2-3.13.11) ;
 *  - les alertes délèguent à `ingestAlert` (déduplication 24 h, trafic local,
 *    triage IA rédigé) — aucun doublon d'incident n'est créé ici ;
 *  - les seuls handshakes TLS sans alerte ne sont stockés que s'ils sont
 *    non conformes FIPS (anti-flood : un TLS conforme sain n'est pas un
 *    événement de sécurité).
 *
 * Déclenchement Velociraptor (bas de fichier) : lecture forensique sur un
 * incident existant, MFA + justification ≥ 15 caractères + dry-run par
 * défaut — même doctrine que l'isolation pfSense. Aucun webhook capteur
 * ne peut déclencher une collecte : seul un analyste authentifié le peut.
 */
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { query } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { redactPii } from '../ai/ai.service.js';
import {
  dispatchCollection,
  fetchFlowStatus,
  isVelociraptorConfigured,
} from '../../services/velociraptor.client.js';
import { childLogger } from '../../services/logger.js';
import { addEvent, create as createIncident } from '../incidents/incidents.service.js';
import type { IncidentSeverity } from '../incidents/incidents.types.js';
import { ingestAlert, normalizeSuricata, type SuricataEve } from '../webhooks/webhooks.service.js';

const log = childLogger('telemetry');

/* ------------------------------------------------------------------ */
/* Classification FIPS des suites TLS (vue webShark)                   */
/* ------------------------------------------------------------------ */

/** Suites approuvées FIPS 140-2/140-3 (TLS 1.2 ECDHE + TLS 1.3 AEAD). */
export const FIPS_APPROVED_CIPHERS = new Set([
  'TLS_AES_256_GCM_SHA384',
  'TLS_AES_128_GCM_SHA256',
  'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  // CBC + ECDHE (Schannel Windows / OpenSSL classiques) : algorithmes
  // approuvés (AES + ECDHE + HMAC-SHA2) — les exclure générait des
  // incidents critiques SC.L2-3.13.11 sur des endpoints conformes.
  'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
  'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
]);

/** Alias OpenSSL → noms IANA utilisés par Suricata dans eve.json. */
const CIPHER_ALIASES: Record<string, string> = {
  'TLS13-AES256-GCM-SHA384': 'TLS_AES_256_GCM_SHA384',
  'TLS13-AES128-GCM-SHA256': 'TLS_AES_128_GCM_SHA256',
  // Noms OpenSSL (sans préfixe TLS_, séparateurs tiret) — certaines
  // captures eve/OpenSSL les émettent tels quels.
  'ECDHE-RSA-AES256-GCM-SHA384': 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  'ECDHE-RSA-AES128-GCM-SHA256': 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384': 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'ECDHE-ECDSA-AES128-GCM-SHA256': 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  'ECDHE-RSA-AES256-SHA384': 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
  'ECDHE-RSA-AES128-SHA256': 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
  'ECDHE-ECDSA-AES256-SHA384': 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
  'ECDHE-ECDSA-AES128-SHA256': 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
};

/** Normalise un nom de suite (alias OpenSSL, casse, espaces) ou null si absent. */
export function normalizeCipherName(cipher: string | null | undefined): string | null {
  const cleaned = cipher?.trim().toUpperCase();
  if (!cleaned) return null;
  return CIPHER_ALIASES[cleaned] ?? cleaned;
}

/** true = suite FIPS approuvée, false = non conforme, null = pas de TLS. */
export function isFipsCompliantCipher(cipher: string | null | undefined): boolean | null {
  const normalized = normalizeCipherName(cipher);
  if (!normalized) return null;
  return FIPS_APPROVED_CIPHERS.has(normalized);
}

/** Alias courts : booléen strict pour les contrôles d'audit/ingestion. */
export function isFipsApprovedCipher(cipher: string | null | undefined): boolean {
  return isFipsCompliantCipher(cipher) === true;
}

/* ------------------------------------------------------------------ */
/* Événement entrant + classification pure                             */
/* ------------------------------------------------------------------ */

export interface TelemetryEve {
  timestamp?: string;
  event_type?: string;
  src_ip?: string;
  src_port?: number;
  dest_ip?: string;
  dest_port?: number;
  proto?: string;
  evidence_sha256?: string;
  alert?: {
    signature_id?: number | string;
    signature?: string;
    severity?: number;
    category?: string;
    action?: string;
  };
  tls?: { version?: string; cipher?: string; sni?: string };
  pcap_metadata?: { sha256?: string; storage_ref?: string };
  [key: string]: unknown;
}

export interface TelemetryClassification {
  source: 'suricata' | 'tshark';
  signatureId: string | null;
  /** Sévérité eve 1 (plus grave) … 4, bornée. */
  severity: number;
  category: string;
  fipsCompliant: boolean | null;
  cipher: string | null;
  isAlert: boolean;
  /** Faut-il persister l'événement ? (TLS conforme sans alerte → non) */
  store: boolean;
  /** Faut-il escalader vers un incident ? (sévérité 1 ou non-FIPS) */
  shouldEscalate: boolean;
}

/**
 * Classification déterministe d'un événement eve — fonction pure (testée).
 * Règles : sévérité = celle de l'alerte si présente, sinon 1 si le TLS est
 * non-FIPS, sinon 3 ; escalade si sévérité 1 OU chiffrement non conforme.
 */
export function classifySuricataTelemetry(evt: TelemetryEve): TelemetryClassification {
  const cipher = normalizeCipherName(evt.tls?.cipher);
  const fipsCompliant = cipher ? FIPS_APPROVED_CIPHERS.has(cipher) : null;
  const isAlert = Boolean(evt.alert?.signature?.trim());
  const rawSeverity = evt.alert?.severity ?? (fipsCompliant === false ? 1 : 3);
  const severity = Math.min(4, Math.max(1, Math.round(rawSeverity)));
  const category =
    evt.alert?.category?.trim() ||
    (fipsCompliant === false
      ? 'CMMC-SC.L2-3.13.11 Non-FIPS Cipher Detected'
      : (evt.event_type ?? 'inconnu'));
  const store = isAlert || fipsCompliant === false;
  return {
    source: evt.pcap_metadata?.sha256 ? 'tshark' : 'suricata',
    signatureId: evt.alert?.signature_id !== undefined ? String(evt.alert.signature_id).slice(0, 64) : null,
    severity,
    category: category.slice(0, 300),
    fipsCompliant,
    cipher,
    isAlert,
    store,
    shouldEscalate: store && (severity === 1 || fipsCompliant === false),
  };
}

/** Sévérité eve (1..4) → sévérité d'incident de la plateforme. */
export function telemetrySeverityToIncident(severity: number): IncidentSeverity {
  if (severity <= 1) return 'critical';
  if (severity === 2) return 'high';
  if (severity === 3) return 'medium';
  return 'low';
}

/* ------------------------------------------------------------------ */
/* Persistance network_alarms                                          */
/* ------------------------------------------------------------------ */

function sanitizeIp(value: string | null | undefined): string | null {
  return value && isIP(value) ? value : null;
}

function sanitizeSha256(value: string | null | undefined): string | null {
  const cleaned = value?.trim().toLowerCase();
  return cleaned && /^[a-f0-9]{64}$/.test(cleaned) ? cleaned : null;
}

function sanitizePort(value: number | null | undefined): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 65535 ? value : null;
}

export interface NetworkAlarmInput {
  source: 'suricata' | 'tshark';
  signatureId: string | null;
  severity: number;
  category: string;
  srcIp?: string | null;
  srcPort?: number | null;
  destIp?: string | null;
  destPort?: number | null;
  proto?: string | null;
  tlsVersion?: string | null;
  tlsCipher?: string | null;
  fipsCompliant?: boolean | null;
  pcapSha256?: string | null;
  pcapPath?: string | null;
  rawMetadata: unknown;
  incidentId?: string | null;
  observedAt?: string | null;
}

export interface NetworkAlarm {
  id: string;
  source: string;
  signatureId: string | null;
  severity: number;
  category: string;
  srcIp: string | null;
  srcPort: number | null;
  destIp: string | null;
  destPort: number | null;
  proto: string | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
  fipsCompliant: boolean | null;
  pcapSha256: string | null;
  pcapPath: string | null;
  incidentId: string | null;
  observedAt: string;
}

/** Insère une alarme réseau (nettoyage défensif : aucune valeur libre en base). */
export async function recordNetworkAlarm(input: NetworkAlarmInput): Promise<string> {
  const observed = input.observedAt && !Number.isNaN(Date.parse(input.observedAt))
    ? new Date(input.observedAt).toISOString()
    : new Date().toISOString();
  const res = await query<{ id: string }>(
    `INSERT INTO network_alarms (
       source, signature_id, severity, category,
       src_ip, src_port, dest_ip, dest_port, proto,
       tls_version, tls_cipher, fips_compliant,
       pcap_sha256, pcap_path, raw_metadata, incident_id, observed_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
     RETURNING id`,
    [
      input.source,
      input.signatureId,
      Math.min(4, Math.max(1, Math.round(input.severity))),
      input.category.slice(0, 300),
      sanitizeIp(input.srcIp),
      sanitizePort(input.srcPort),
      sanitizeIp(input.destIp),
      sanitizePort(input.destPort),
      input.proto?.slice(0, 16) ?? null,
      input.tlsVersion?.slice(0, 32) ?? null,
      input.tlsCipher?.slice(0, 128) ?? null,
      input.fipsCompliant ?? null,
      sanitizeSha256(input.pcapSha256),
      input.pcapPath?.slice(0, 1000) ?? null,
      // Métadonnées redactées (e-mails/jetons éventuels) avant stockage.
      redactPii(JSON.stringify(input.rawMetadata ?? {})).slice(0, 20_000),
      input.incidentId ?? null,
      observed,
    ],
  );
  return res.rows[0]!.id;
}

function mapAlarmRow(row: Record<string, unknown>): NetworkAlarm {
  return {
    id: String(row['id']),
    source: String(row['source']),
    signatureId: (row['signature_id'] as string) ?? null,
    severity: Number(row['severity']),
    category: String(row['category']),
    srcIp: (row['src_ip'] as string) ?? null,
    srcPort: row['src_port'] === null || row['src_port'] === undefined ? null : Number(row['src_port']),
    destIp: (row['dest_ip'] as string) ?? null,
    destPort: row['dest_port'] === null || row['dest_port'] === undefined ? null : Number(row['dest_port']),
    proto: (row['proto'] as string) ?? null,
    tlsVersion: (row['tls_version'] as string) ?? null,
    tlsCipher: (row['tls_cipher'] as string) ?? null,
    fipsCompliant: row['fips_compliant'] === null || row['fips_compliant'] === undefined ? null : Boolean(row['fips_compliant']),
    pcapSha256: (row['pcap_sha256'] as string)?.trim() ?? null,
    pcapPath: (row['pcap_path'] as string) ?? null,
    incidentId: (row['incident_id'] as string) ?? null,
    observedAt: new Date(row['observed_at'] as string).toISOString(),
  };
}

export interface ListAlarmsOptions {
  nonFipsOnly?: boolean;
  severity?: number;
  limit?: number;
}

/** Flux de la vue Trafic/webShark + dock Alarmes (les plus récentes d'abord). */
export async function listNetworkAlarms(opts: ListAlarmsOptions = {}): Promise<NetworkAlarm[]> {
  const where: string[] = [];
  const values: unknown[] = [];
  if (opts.nonFipsOnly) where.push('fips_compliant = false');
  if (opts.severity !== undefined) {
    values.push(Math.min(4, Math.max(1, opts.severity)));
    where.push(`severity = $${values.length}`);
  }
  values.push(Math.min(500, Math.max(1, Math.floor(opts.limit ?? 200))));
  const res = await query<Record<string, unknown>>(
    `SELECT * FROM network_alarms ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY observed_at DESC LIMIT $${values.length}`,
    values,
  );
  return res.rows.map(mapAlarmRow);
}

/* ------------------------------------------------------------------ */
/* Ingestion complète d'un événement eve                               */
/* ------------------------------------------------------------------ */

export interface TelemetryIngestResult {
  stored: boolean;
  alarmId: string | null;
  created: boolean;
  incidentId: string | null;
  fipsCompliant: boolean | null;
  severity: number;
  category: string;
  reason?: string;
}

async function findOpenDuplicateIncident(title: string, host: string | null): Promise<string | null> {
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

/**
 * Point d'entrée unique (webhook /api/traffic/webhooks/suricata,
 * webhook historique /api/webhooks/suricata, collecteur eve.json) :
 * persiste l'alarme, escalade si besoin, journalise dans la chaîne HMAC.
 * L'audit est écrit APRÈS les écritures métier (jamais dans la même
 * transaction : l'append prend un verrou advisory propre).
 */
export async function ingestSuricataTelemetryEvent(
  evt: TelemetryEve,
  actor = 'webhook:suricata',
): Promise<TelemetryIngestResult> {
  const cls = classifySuricataTelemetry(evt);
  if (!cls.store) {
    return {
      stored: false, alarmId: null, created: false, incidentId: null,
      fipsCompliant: cls.fipsCompliant, severity: cls.severity, category: cls.category,
      reason: 'tls-conforme-sans-alerte',
    };
  }

  const pcapSha256 = sanitizeSha256(evt.pcap_metadata?.sha256 ?? evt.evidence_sha256);
  const alarmId = await recordNetworkAlarm({
    source: cls.source,
    signatureId: cls.signatureId,
    severity: cls.severity,
    category: cls.category,
    srcIp: evt.src_ip,
    srcPort: evt.src_port,
    destIp: evt.dest_ip,
    destPort: evt.dest_port,
    proto: evt.proto,
    tlsVersion: evt.tls?.version,
    tlsCipher: cls.cipher,
    fipsCompliant: cls.fipsCompliant,
    pcapSha256,
    pcapPath: evt.pcap_metadata?.storage_ref,
    rawMetadata: evt,
    observedAt: evt.timestamp,
  });

  let incidentId: string | null = null;
  let created = false;
  try {
    const normalized = normalizeSuricata(evt as unknown as SuricataEve);
    if (normalized) {
      // Chemin historique : déduplication 24 h + trafic local + triage IA.
      if (pcapSha256) normalized.evidenceSha256 = pcapSha256;
      const out = await ingestAlert(normalized);
      incidentId = out.incidentId;
      created = out.created;
    } else if (cls.fipsCompliant === false) {
      // Handshake TLS non-FIPS sans signature d'alerte : escalade directe
      // (contrôle SC.L2-3.13.11), dédupliquée comme les alertes classiques.
      const host = sanitizeIp(evt.dest_ip) ?? sanitizeIp(evt.src_ip);
      const title = `Suricata : TLS non-FIPS (${cls.cipher ?? 'inconnue'})`.slice(0, 200);
      const duplicateId = await findOpenDuplicateIncident(title, host ?? evt.dest_ip ?? null);
      if (duplicateId) {
        incidentId = duplicateId;
        await addEvent(duplicateId, actor, 'evidence',
          `TLS non-FIPS répété (dédupliqué) : ${cls.cipher} ${evt.src_ip ?? '?'} → ${evt.dest_ip ?? '?'}:${evt.dest_port ?? '?'}`);
      } else {
        const incident = await createIncident({
          title,
          severity: 'critical',
          host: host ?? evt.dest_ip ?? null,
          mitre: [],
          summary:
            `CMMC-SC.L2-3.13.11 — suite de chiffrement non conforme FIPS (${cls.cipher ?? 'inconnue'}) ` +
            `sur ${evt.src_ip ?? '?'} → ${evt.dest_ip ?? '?'}:${evt.dest_port ?? '?'} (TLS ${evt.tls?.version ?? 'n/a'}). ` +
            `Preuve pcap SHA-256 : ${pcapSha256 ?? 'non disponible (capture capteur absente)'}.`,
          owner: actor,
        });
        incidentId = incident.id;
        created = true;
      }
    }
  } catch (err) {
    await append({
      actor, action: 'telemetry.ingest.failed', target: alarmId,
      payload: { error: (err as Error).message.slice(0, 300) },
    }).catch(() => undefined);
    throw err;
  }

  if (incidentId) {
    await query('UPDATE network_alarms SET incident_id = $2 WHERE id = $1', [alarmId, incidentId]);
  }
  await append({
    actor,
    action: 'telemetry.alarm.ingested',
    target: incidentId ?? alarmId,
    payload: {
      alarmId, incidentId, created,
      fipsCompliant: cls.fipsCompliant, source: cls.source,
      severity: cls.severity, pcapSha256,
    },
  });
  log.info('télémétrie ingérée', { alarmId, incidentId, created, fipsCompliant: cls.fipsCompliant });
  return {
    stored: true, alarmId, created, incidentId,
    fipsCompliant: cls.fipsCompliant, severity: cls.severity, category: cls.category,
  };
}

/* ------------------------------------------------------------------ */
/* Velociraptor : collecte forensique à la demande (analyste uniquement) */
/* ------------------------------------------------------------------ */

/** Artefacts de lecture seuls autorisés via l'API (liste fermée). */
export const VELOCIRAPTOR_ARTIFACTS = [
  'Windows.System.Pslist',
  'Windows.Network.NetstatEnriched',
  'Windows.Sysinternals.SysmonLog',
] as const;
export type VelociraptorArtifact = (typeof VELOCIRAPTOR_ARTIFACTS)[number];

/** Format canonique d'un client_id Velociraptor : « C. » + 16 caractères hex. */
export function isValidVelociraptorClientId(clientId: string): boolean {
  return /^[Cc]\.[0-9a-fA-F]{16}$/.test(clientId.trim());
}

/** Nettoie un hostname pour les enregistrements forensiques (trim + borne 255). */
export function cleanForensicHostname(hostname: string): string {
  return hostname.trim().slice(0, 255);
}

export interface ForensicCollectionRequest {
  incidentId: string;
  clientId: string;
  hostname: string;
  artifactName: string;
  justification: string;
  requestedById: number;
  requestedByEmail: string;
  dryRun: boolean;
}

export interface ForensicCollectionResult {
  status: 'dry_run' | 'dispatched';
  flowId: string;
  artifactName: string;
  incidentId: string;
}

export interface ForensicArtifact {
  id: string;
  incidentId: string | null;
  clientId: string;
  hostname: string;
  flowId: string;
  artifactName: string;
  status: string;
  requestedBy: number;
  createdAt: string;
}

/**
 * Déclenche une collecte Velociraptor LECTURE sur un incident existant.
 * Garde-fous (dans cet ordre) : justification ≥ 15 caractères, artefact
 * dans la liste fermée, incident existant, dry-run par défaut (DEPLOY_DRY_RUN
 * ou absence d'armement explicite côté route). En réel, la passerelle doit
 * être configurée sinon 503 explicite — jamais d'appel deviné.
 */
export async function triggerVelociraptorCollection(
  params: ForensicCollectionRequest,
): Promise<ForensicCollectionResult> {
  if (params.justification.trim().length < 15) {
    throw Object.assign(
      new Error('justification trop courte (15 caractères minimum) — exigence d’audit'),
      { statusCode: 422 },
    );
  }
  const cleanClientId: string = params.clientId.trim();
  if (!isValidVelociraptorClientId(cleanClientId)) {
    throw Object.assign(
      new Error('clientId Velociraptor invalide (format attendu : C.<16 hex>)'),
      { statusCode: 422 },
    );
  }
  const cleanHostname: string = cleanForensicHostname(params.hostname);
  if (!cleanHostname) {
    throw Object.assign(new Error('hostname requis pour la collecte forensique'), { statusCode: 422 });
  }
  if (!(VELOCIRAPTOR_ARTIFACTS as readonly string[]).includes(params.artifactName)) {
    throw Object.assign(
      new Error(`artefact non autorisé : ${params.artifactName} (liste fermée : ${VELOCIRAPTOR_ARTIFACTS.join(', ')})`),
      { statusCode: 422 },
    );
  }
  const incident = await query<{ id: string }>('SELECT id FROM incidents WHERE id = $1', [params.incidentId]);
  if (!incident.rows[0]) {
    throw Object.assign(new Error(`incident inconnu : ${params.incidentId}`), { statusCode: 404 });
  }

  const justificationSha = sha256Hex(params.justification).slice(0, 16);

  if (params.dryRun) {
    const flowId = `dryrun-vr-${randomUUID()}`;
    await query(
      `INSERT INTO forensic_artifacts
         (incident_id, client_id, hostname, flow_id, artifact_name, status, justification, requested_by)
       VALUES ($1,$2,$3,$4,$5,'dry_run',$6,$7)`,
      [params.incidentId, cleanClientId, cleanHostname, flowId, params.artifactName, params.justification, params.requestedById],
    );
    await append({
      actor: params.requestedByEmail,
      action: 'velociraptor.collect.dry_run',
      target: params.incidentId,
      payload: { flowId, clientId: cleanClientId, hostname: cleanHostname, artifactName: params.artifactName, justificationSha },
    });
    return { status: 'dry_run', flowId, artifactName: params.artifactName, incidentId: params.incidentId };
  }

  if (!isVelociraptorConfigured()) {
    await append({
      actor: params.requestedByEmail,
      action: 'velociraptor.collect.failed',
      target: params.incidentId,
      payload: { reason: 'VELOCIRAPTOR_NOT_CONFIGURED', artifactName: params.artifactName, justificationSha },
    }).catch(() => undefined);
    throw Object.assign(
      new Error('Velociraptor non configuré (VELOCIRAPTOR_API_URL/VELOCIRAPTOR_API_TOKEN) : collecte réelle impossible — passez en dry-run ou configurez la passerelle de l’enclave'),
      { statusCode: 503, code: 'VELOCIRAPTOR_NOT_CONFIGURED' },
    );
  }

  let flowId: string;
  try {
    const dispatched = await dispatchCollection({ clientId: cleanClientId, artifactName: params.artifactName });
    flowId = dispatched.flowId;
  } catch (err) {
    await append({
      actor: params.requestedByEmail,
      action: 'velociraptor.collect.failed',
      target: params.incidentId,
      payload: { error: (err as Error).message.slice(0, 300), artifactName: params.artifactName, justificationSha },
    }).catch(() => undefined);
    throw Object.assign(new Error(`Velociraptor injoignable : ${(err as Error).message}`), { statusCode: 502 });
  }

  await query(
    `INSERT INTO forensic_artifacts
       (incident_id, client_id, hostname, flow_id, artifact_name, status, justification, requested_by)
     VALUES ($1,$2,$3,$4,$5,'running',$6,$7)
     ON CONFLICT (flow_id) DO UPDATE SET status = 'running', incident_id = EXCLUDED.incident_id`,
    [params.incidentId, cleanClientId, cleanHostname, flowId, params.artifactName, params.justification, params.requestedById],
  );
  await append({
    actor: params.requestedByEmail,
    action: 'velociraptor.collect.dispatched',
    target: params.incidentId,
    payload: { flowId, clientId: cleanClientId, hostname: cleanHostname, artifactName: params.artifactName, justificationSha },
  });
  return { status: 'dispatched', flowId, artifactName: params.artifactName, incidentId: params.incidentId };
}

export interface ForensicResultInput {
  flowId: string;
  status: 'completed' | 'failed';
  resultSummary?: Record<string, unknown>;
  sha256Digest?: string | null;
  actor?: string;
}

/**
 * Callback de fin de collecte : la passerelle (ou un worker de polling)
 * marque le flow terminé et rattache le résumé + l'empreinte SHA-256 de
 * l'artefact collecté — preuve C3PAO dans forensic_artifacts + chaîne
 * d'audit. Flow inconnu → 404 ; résumé redacté avant stockage.
 */
export async function recordVelociraptorResult(
  input: ForensicResultInput,
): Promise<{ flowId: string; status: 'completed' | 'failed'; incidentId: string | null }> {
  return completeForensicCollection(input.flowId, input.status, input.resultSummary, input.sha256Digest, input.actor);
}

/** Forme courte du callback de fin de collecte (voir recordVelociraptorResult). */
export async function completeForensicCollection(
  flowId: string,
  status: 'completed' | 'failed',
  resultSummary?: Record<string, unknown>,
  sha256Digest?: string | null,
  actor?: string,
): Promise<{ flowId: string; status: 'completed' | 'failed'; incidentId: string | null }> {
  const input: ForensicResultInput = { flowId, status, resultSummary, sha256Digest, actor };
  const cleanFlowId = input.flowId.trim();
  if (!cleanFlowId || cleanFlowId.length > 128 || /[\u0000-\u001f\u007f]/.test(cleanFlowId)) {
    throw Object.assign(new Error('flowId invalide'), { statusCode: 422 });
  }
  if (input.status !== 'completed' && input.status !== 'failed') {
    throw Object.assign(new Error('statut de collecte invalide (completed | failed attendu)'), { statusCode: 422 });
  }
  const cleanSha256 = sanitizeSha256(input.sha256Digest);
  if (input.sha256Digest && !cleanSha256) {
    throw Object.assign(new Error('sha256Digest invalide (64 hex attendus)'), { statusCode: 422 });
  }
  const summaryJson = redactPii(JSON.stringify(input.resultSummary ?? {})).slice(0, 20_000);
  const res = await query<{ incident_id: string | null }>(
    `UPDATE forensic_artifacts
        SET status = $2, result_summary = $3, sha256_digest = COALESCE($4, sha256_digest), completed_at = now()
      WHERE flow_id = $1
      RETURNING incident_id`,
    [cleanFlowId, input.status, summaryJson, cleanSha256],
  );
  const row = res.rows[0];
  if (!row) {
    throw Object.assign(new Error(`collecte forensique inconnue (flow_id ${cleanFlowId})`), { statusCode: 404 });
  }
  await append({
    actor: input.actor ?? 'webhook:velociraptor',
    action: 'velociraptor.collect.result',
    target: row.incident_id ?? undefined,
    payload: { flowId: cleanFlowId, status: input.status, sha256Digest: cleanSha256 },
  });
  return { flowId: cleanFlowId, status: input.status, incidentId: row.incident_id };
}

/**
 * Polling à la demande : interroge la passerelle Velociraptor pour un flow
 * suivi en base et, si le flow est terminé/échoué, persiste le résultat
 * (même chemin que le callback explicite). Flow encore en cours → état
 * courant renvoyé sans écriture.
 */
export async function refreshForensicFlowStatus(
  clientId: string,
  flowId: string,
): Promise<{ flowId: string; state: string; recorded: boolean }> {
  const flow = await fetchFlowStatus(clientId, flowId);
  if (flow.state === 'running') {
    return { flowId: flow.flowId, state: flow.state, recorded: false };
  }
  await completeForensicCollection(
    flow.flowId,
    flow.state,
    { totalCollectedRows: flow.totalCollectedRows ?? null, source: 'poll' },
    flow.artifactSha256 ?? null,
    'system:velociraptor-poll',
  );
  return { flowId: flow.flowId, state: flow.state, recorded: true };
}

/** Historique des collectes (vue Cas / forensics), plus récentes d'abord. */
export async function listForensicArtifacts(incidentId?: string, limit = 100): Promise<ForensicArtifact[]> {
  const values: unknown[] = [];
  let where = '';
  if (incidentId) {
    values.push(incidentId);
    where = 'WHERE incident_id = $1';
  }
  values.push(Math.min(500, Math.max(1, Math.floor(limit))));
  const res = await query<Record<string, unknown>>(
    `SELECT id, incident_id, client_id, hostname, flow_id, artifact_name, status, requested_by, created_at
       FROM forensic_artifacts ${where} ORDER BY created_at DESC LIMIT $${values.length}`,
    values,
  );
  return res.rows.map((r) => ({
    id: String(r['id']),
    incidentId: (r['incident_id'] as string) ?? null,
    clientId: String(r['client_id']),
    hostname: String(r['hostname'] ?? ''),
    flowId: String(r['flow_id']),
    artifactName: String(r['artifact_name']),
    status: String(r['status']),
    requestedBy: Number(r['requested_by']),
    createdAt: new Date(r['created_at'] as string).toISOString(),
  }));
}
