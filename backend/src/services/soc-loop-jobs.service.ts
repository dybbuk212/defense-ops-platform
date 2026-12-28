/**
 * Boucle SOC automatique (jobs ordonnancés dans server.ts) :
 *
 *  1. **Garde de rollback (`checkExpiredQuarantineAlerts`, 60 s)** — quand une
 *     isolation pfSense arrive à échéance et que le chien de garde
 *     (`traffic.expire-isolations`) a roll-back, tout incident encore ouvert
 *     sur le même hôte reçoit une alerte haute priorité + une entrée de
 *     chaîne d'audit : l'hôte compromis est de retour sur le réseau CUI.
 *     Une alerte par jeton (`isolation_tokens.rollback_alerted`, migration
 *     008), isolations dry-run exclues (rien n'a jamais été isolé).
 *     Choix délibéré : on n'avance PAS tout seul le statut de l'incident
 *     (open → contained) — l'analyste confirme la contention ; le job se
 *     contente de ne jamais laisser passer le retour en silence.
 *
 *  2. **Poller Velociraptor (`pollVelociraptorFlows`, 30 s)** — les collectes
 *     `forensic_artifacts` en cours sont interrogées auprès de la passerelle
 *     de l'enclave ; un flow terminé est persisté (résumé + SHA-256) par le
 *     même chemin que le callback explicite (`refreshForensicFlowStatus`),
 *     avec entrée de chaîne d'audit. Passerelle non configurée → cycle vide.
 *
 * Le lien isolation ↔ incident est par IP : `isolation_tokens` ne porte pas
 * d'incident_id ; on joint `incidents.host` (IP ou nom résolvant vers elle).
 */
import { query } from '../config/database.js';
import { append } from './audit-chain.service.js';
import { publish } from './notification.service.js';
import { dispatchEnclaveAlert } from './critical-alerter.service.js';
import { childLogger } from './logger.js';
import { isVelociraptorConfigured } from './velociraptor.client.js';
import { refreshForensicFlowStatus } from '../modules/traffic/telemetry-ingestion.service.js';

const log = childLogger('soc-loop');

interface ExpiredIsolationRow {
  id: string;
  ip: string;
  incident_id: string;
  incident_status: string;
  incident_title: string;
}

export async function checkExpiredQuarantineAlerts(): Promise<number> {
  const rows = await query<ExpiredIsolationRow>(
    `SELECT t.id, host(t.ip) AS ip, i.id AS incident_id, i.status AS incident_status, i.title AS incident_title
       FROM isolation_tokens t
       JOIN incidents i ON (i.host = host(t.ip) OR i.host = t.ip::text)
      WHERE t.rolled_back_at IS NOT NULL
        AND t.rollback_alerted = false
        AND t.dry_run = false
        AND i.status IN ('open', 'investigating', 'contained')
      ORDER BY t.rolled_back_at ASC
      LIMIT 100`,
  );
  for (const r of rows.rows) {
    await query(`UPDATE isolation_tokens SET rollback_alerted = true WHERE id = $1`, [r.id]);
    await append({
      actor: 'scheduler:quarantine-guard',
      action: 'isolation.rollback.unrecovered_host',
      target: r.incident_id,
      payload: { host: r.ip, token: r.id, incidentStatus: r.incident_status },
    });
    await publish({
      severity: 'critical',
      title: `Hôte réintégré après rollback d'isolation : ${r.ip}`,
      body:
        `L'isolation ${r.id} de ${r.ip} a pris fin (échéance) alors que l'incident ` +
        `${r.incident_id} (« ${r.incident_title} ») est toujours ${r.incident_status} : ` +
        `l'hôte est de nouveau joignable sur le réseau CUI. Confirmez la contention ou ré-isolez.`,
      target: r.incident_id,
    });
    // Sortie vers l'on-call SOC (webhook signé / relais SMTP) : la
    // notification interne ci-dessus ne réveille personne hors horaires.
    await dispatchEnclaveAlert({
      level: 'critical',
      code: 'isolation.rollback_unrecovered_host',
      title: `Hôte réintégré après rollback d'isolation : ${r.ip}`,
      summary:
        `L'isolation ${r.id} de ${r.ip} a pris fin alors que l'incident ${r.incident_id} ` +
        `(« ${r.incident_title} ») est toujours ${r.incident_status}. Confirmez la contention ou ré-isolez.`,
      payload: { host: r.ip, token: r.id, incidentId: r.incident_id, incidentStatus: r.incident_status },
    });
    log.warn('hôte réintégré après rollback, incident toujours ouvert', {
      token: r.id,
      incidentId: r.incident_id,
      incidentStatus: r.incident_status,
    });
  }
  return rows.rows.length;
}

/**
 * Un cycle de polling : au plus `limit` collectes en cours, chacune isolée
 * (une passerelle en panne ne bloque pas les suivantes). Retourne le nombre
 * de collectes passées en état terminal pendant ce cycle.
 */
export async function pollVelociraptorFlows(limit = 25): Promise<number> {
  if (!isVelociraptorConfigured()) return 0;
  const rows = await query<{ client_id: string; flow_id: string }>(
    `SELECT client_id, flow_id
       FROM forensic_artifacts
      WHERE status IN ('queued', 'running')
      ORDER BY created_at ASC
      LIMIT $1`,
    [limit],
  );
  let recorded = 0;
  for (const row of rows.rows) {
    try {
      const out = await refreshForensicFlowStatus(row.client_id, row.flow_id);
      if (out.recorded) recorded += 1;
    } catch (err) {
      log.warn('polling Velociraptor en échec pour un flow', {
        flowId: row.flow_id,
        error: (err as Error).message,
      });
    }
  }
  return recorded;
}
