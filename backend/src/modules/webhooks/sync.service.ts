/**
 * Synchronisation sortante à la création d'incident (best-effort,
 * jamais bloquante — chaque résultat est journalisé dans la chaîne) :
 *  - DFIR-IRIS : création du cas miroir (API REST IRIS) ;
 *  - Shuffle : POST vers l'URL de déclenchement du workflow (webhook).
 *
 * Activées uniquement si les URLs/secret sont configurés
 * (IRIS_API_URL/IRIS_API_KEY, SHUFFLE_WEBHOOK_URL). Voir
 * docs/WIRING-REAL-DATA.md pour le branchement côté IRIS/Shuffle.
 */
import { loadConfig } from '../../config/index.js';
import { request } from '../../services/http.js';
import { append } from '../../services/audit-chain.service.js';
import { childLogger } from '../../services/logger.js';
import type { Incident } from '../incidents/incidents.types.js';

const log = childLogger('sync');
const cfg = loadConfig();

/** Charge utile DFIR-IRIS (POST /api/cases) pour un incident de la plateforme. */
export function buildIrisCasePayload(incident: Incident): Record<string, unknown> {
  const severity =
    incident.severity === 'critical' ? 'Critical' : incident.severity === 'high' ? 'High' : incident.severity === 'medium' ? 'Medium' : 'Low';
  return {
    case_name: `${incident.id} — ${incident.title}`.slice(0, 200),
    case_description: incident.summary || incident.title,
    case_severity: severity,
    case_opening_date: incident.detectedAt,
    case_tags: ['defense-ops-platform', incident.severity],
    case_customer: 'SOC interne',
  };
}

export async function syncIncidentToIris(incident: Incident): Promise<{ synced: boolean; remoteId?: string }> {
  if (!cfg.IRIS_API_URL) return { synced: false };
  const base = cfg.IRIS_API_URL.replace(/\/$/, '');
  // DFIR-IRIS accepte la clé en paramètre `api_key` (et en en-tête selon version).
  const url = `${base}/cases?api_key=${encodeURIComponent(cfg.IRIS_API_KEY)}`;
  try {
    const res = await request<{ case_id?: number | string; id?: number | string }>(url, {
      method: 'POST',
      body: buildIrisCasePayload(incident),
      timeoutMs: 8_000,
      headers: cfg.IRIS_API_KEY ? { authorization: `Bearer ${cfg.IRIS_API_KEY}` } : {},
    });
    const remoteId = String(res.data?.case_id ?? res.data?.id ?? '');
    await append({
      actor: 'sync:iris',
      action: 'iris.sync',
      target: incident.id,
      payload: { ok: true, remoteId: remoteId || null },
    });
    return { synced: true, ...(remoteId ? { remoteId } : {}) };
  } catch (err) {
    log.warn('synchro IRIS en échec (non bloquante)', { incidentId: incident.id, error: (err as Error).message });
    await append({
      actor: 'sync:iris',
      action: 'iris.sync.failed',
      target: incident.id,
      payload: { error: (err as Error).message.slice(0, 200) },
    }).catch(() => undefined);
    return { synced: false };
  }
}

export async function fireShuffleWebhook(incident: Incident): Promise<{ fired: boolean }> {
  if (!cfg.SHUFFLE_WEBHOOK_URL) return { fired: false };
  try {
    await request(cfg.SHUFFLE_WEBHOOK_URL, {
      method: 'POST',
      body: {
        event: 'incident.created',
        source: 'defense-ops-platform',
        incident: {
          id: incident.id,
          title: incident.title,
          severity: incident.severity,
          status: incident.status,
          host: incident.host,
          mitre: incident.mitre,
          summary: incident.summary,
          owner: incident.owner,
          detectedAt: incident.detectedAt,
          slaDueAt: incident.slaDueAt,
        },
      },
      timeoutMs: 8_000,
    });
    await append({ actor: 'sync:shuffle', action: 'shuffle.webhook', target: incident.id, payload: { ok: true } });
    return { fired: true };
  } catch (err) {
    log.warn('webhook Shuffle en échec (non bloquant)', { incidentId: incident.id, error: (err as Error).message });
    await append({
      actor: 'sync:shuffle',
      action: 'shuffle.webhook.failed',
      target: incident.id,
      payload: { error: (err as Error).message.slice(0, 200) },
    }).catch(() => undefined);
    return { fired: false };
  }
}

/** Point d'entrée unique appelé après création d'incident (fire-and-forget). */
export function syncIncidentOutbound(incident: Incident): void {
  void syncIncidentToIris(incident);
  void fireShuffleWebhook(incident);
}
