/**
 * Collecteurs « pull » des données capteurs — mêmes ingestions que les
 * webhooks, sans exiger de forward côté capteur :
 *  - Suricata : lecture incrémentale d'eve.json (fichier partagé/monté),
 *  - Wazuh : interrogation périodique de l'indexer (searchAlerts existant).
 *
 * Tout est désactivé par défaut (variables SURICATA_EVE_* /
 * WAZUH_ALERTS_POLL_*). Les curseurs (offset fichier, horodatage Wazuh)
 * sont en mémoire : au redémarrage, une fenêtre courte est relue mais la
 * déduplication d'ingestion (24 h) empêche les doublons d'incidents.
 */
import { readFile } from 'node:fs/promises';
import { loadConfig } from '../../config/index.js';
import { childLogger } from '../../services/logger.js';
import { searchAlerts, type WazuhAlert } from '../../services/wazuh.client.js';
import { ingestAlert, normalizeSuricata, type SuricataEve } from './webhooks.service.js';
import { ingestSuricataTelemetryEvent, type TelemetryEve } from '../traffic/telemetry-ingestion.service.js';
import type { NormalizedAlert } from './webhooks.types.js';

const log = childLogger('collectors');
const cfg = loadConfig();

/** Parse un bloc NDJSON eve.json → alertes normalisées (lignes invalides ignorées). */
export function parseEveLines(text: string): NormalizedAlert[] {
  const alerts: NormalizedAlert[] = [];
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const eve = JSON.parse(trimmed) as SuricataEve;
      if (eve.event_type !== 'alert') continue;
      const alert = normalizeSuricata(eve);
      if (alert) alerts.push(alert);
    } catch {
      // Ligne partielle (écriture en cours) : elle sera relue au prochain passage
      // seulement si l'offset n'a pas avancé — voir pollOnce (offset sur lignes complètes).
    }
  }
  return alerts;
}

type IngestFn = (alert: NormalizedAlert) => Promise<unknown>;

/** Parse un bloc NDJSON eve.json → événements bruts (alert + tls), lignes invalides ignorées. */
export function parseEveRawLines(text: string): TelemetryEve[] {
  const events: TelemetryEve[] = [];
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const eve = JSON.parse(trimmed) as TelemetryEve;
      if (eve.event_type !== 'alert' && eve.event_type !== 'tls') continue;
      events.push(eve);
    } catch {
      // Ligne partielle : relue au prochain passage (offset sur lignes complètes).
    }
  }
  return events;
}

/**
 * Tailer eve.json : ne consomme que les lignes complètes (terminées par \n),
 * garde l'offset en mémoire, repart à zéro si le fichier est tronqué/rotaté.
 * Sans `ingest` personnalisé, chaque événement (alerte OU tls) passe par le
 * service télémétrie (network_alarms + FIPS + escalade) ; un `ingest`
 * personnalisé reçoit les alertes normalisées (comportement historique/test).
 */
export function createEveCollector(path: string, ingest?: IngestFn) {
  let offset = 0;
  return {
    get offset(): number {
      return offset;
    },
    async pollOnce(): Promise<{ read: number; ingested: number }> {
      // Lecture directe (alerte js/file-system-race #52 : aucun stat
      // préalable). Fichier absent/illisible -> rien à ingérer ce cycle,
      // comme avant ; la rotation se détecte sur la longueur lue.
      const handle = await readFile(path).catch(() => null);
      if (!handle) return { read: 0, ingested: 0 };
      if (handle.length < offset) offset = 0; // rotation/compression
      if (handle.length === offset) return { read: 0, ingested: 0 };
      const chunk = handle.subarray(offset).toString('utf8');
      const lastNl = chunk.lastIndexOf('\n');
      if (lastNl === -1) return { read: 0, ingested: 0 }; // aucune ligne complète
      const complete = chunk.slice(0, lastNl + 1);
      offset += Buffer.byteLength(complete, 'utf8');
      if (ingest) {
        const alerts = parseEveLines(complete);
        for (const alert of alerts) await ingest(alert);
        if (alerts.length > 0) log.info('eve.json : alertes collectées', { count: alerts.length, path });
        return { read: alerts.length, ingested: alerts.length };
      }
      const events = parseEveRawLines(complete);
      let ingested = 0;
      for (const eve of events) {
        const out = await ingestSuricataTelemetryEvent(eve, 'collector:suricata');
        if (out.stored) ingested += 1;
      }
      if (ingested > 0) log.info('eve.json : télémétrie collectée', { count: ingested, path });
      return { read: events.length, ingested };
    },
  };
}

/** Alerte Wazuh (client indexer) → forme normalisée commune. */
export function normalizeWazuhClientAlert(a: WazuhAlert): NormalizedAlert {
  const level = a.ruleLevel;
  const severity =
    level >= 12 ? 'critical' : level >= 8 ? 'high' : level >= 4 ? 'medium' : 'low';
  return {
    source: 'wazuh',
    title: `Wazuh : ${a.description}`.slice(0, 200),
    severity: severity as NormalizedAlert['severity'],
    host: a.agentName || null,
    detail: [
      `rule=${a.ruleId}`,
      `niveau=${level}`,
      a.agentIp ? `agent_ip=${a.agentIp}` : null,
      `ts=${a.timestamp}`,
    ]
      .filter(Boolean)
      .join(' · '),
    mitre: a.mitreIds.filter((id) => /^T\d{4}(\.\d{3})?$/.test(id)),
  };
}

let wazuhSince: string | null = null;

/** Un passage de polling Wazuh : alertes ≥ niveau minimal depuis le dernier passage. */
export async function pollWazuhAlertsOnce(
  ingest: IngestFn = (a) => ingestAlert(a),
): Promise<{ read: number; ingested: number }> {
  const from = wazuhSince ?? undefined;
  const { alerts } = await searchAlerts({
    from,
    ruleLevel: cfg.WAZUH_ALERTS_MIN_LEVEL,
    size: 200,
  });
  let ingested = 0;
  for (const raw of alerts) {
    await ingest(normalizeWazuhClientAlert(raw));
    ingested += 1;
    if (!wazuhSince || raw.timestamp > wazuhSince) wazuhSince = raw.timestamp;
  }
  if (ingested > 0) log.info('Wazuh : alertes collectées (polling)', { count: ingested });
  return { read: alerts.length, ingested };
}
