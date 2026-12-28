/** Point d'entrée : démarrage HTTP + ordonnanceur + arrêt propre. */
import { createApp } from './app.js';
import { loadConfig, assertProductionSafety } from './config/index.js';
import { closePool } from './config/database.js';
import { logger } from './services/logger.js';
import * as scheduler from './services/scheduler.service.js';
import { anchor, verify } from './services/audit-chain.service.js';
import { expireDueIsolations } from './modules/traffic/traffic.service.js';
import { createEveCollector, pollWazuhAlertsOnce } from './modules/webhooks/collectors.js';
import { sweepStaleAuditEvidence } from './modules/audit/audit-governance.service.js';
import { checkExpiredQuarantineAlerts, pollVelociraptorFlows } from './services/soc-loop-jobs.service.js';
import { dispatchEnclaveAlert } from './services/critical-alerter.service.js';
import { verifyLatestBackup } from './services/backup-verifier.service.js';
import { sweepExpiringAttestations } from './modules/audit/attestation.service.js';

const cfg = loadConfig();
const log = logger;

async function main(): Promise<void> {
  assertProductionSafety(cfg);

  // Les jobs ne démarrent qu'après un premier contrôle de la chaîne d'audit :
  // inutile d'écrire dans une chaîne déjà rompue.
  const chain = await verify(0).catch((err: Error) => ({ valid: false, count: 0, issues: [err.message] }));
  if (!chain.valid) {
    log.error('chaîne d’audit invalide au démarrage', { issues: chain.issues });
    await dispatchEnclaveAlert({
      level: 'critical',
      code: 'audit.chain_invalid_at_startup',
      title: 'Chaîne d’audit invalide au démarrage',
      summary:
        'La vérification de la chaîne d’audit HMAC a échoué au démarrage : la preuve ' +
        'CA.L2-3.12.3 ne peut pas être garantie. Investiguer avant tout autre traitement.',
      payload: { issues: chain.issues.slice(0, 10) },
    });
  } else {
    log.info('chaîne d’audit vérifiée', { count: chain.count });
  }

  scheduler.registerJob('audit.anchor', 6 * 3600_000, async () => {
    try {
      return await anchor();
    } catch (err) {
      await dispatchEnclaveAlert({
        level: 'critical',
        code: 'audit.chain_anchor_failed',
        title: 'Échec de l’ancre de chaîne d’audit',
        summary:
          'L’ancrage périodique (6 h) de la chaîne d’audit a échoué : soit la base est ' +
          'injoignable, soit la chaîne est rompue. À investiguer immédiatement.',
        payload: { error: err instanceof Error ? err.message : 'erreur inconnue' },
      });
      throw err;
    }
  });
  scheduler.registerJob('traffic.expire-isolations', 60_000, () => expireDueIsolations());
  // Collecteurs « pull » (mêmes ingestions que les webhooks) — opt-in par env.
  // ⚠️ Alertes CodeQL js/clear-text-logging (#50, #51) : ne jamais passer un
  // champ de `cfg` au journal — l'objet contient les secrets et CodeQL fait
  // remonter cette source dans tout champ lu dessus. Message nu uniquement.
  if (cfg.SURICATA_EVE_PATH) {
    const eveCollector = createEveCollector(cfg.SURICATA_EVE_PATH);
    scheduler.registerJob('suricata.eve-collector', cfg.SURICATA_EVE_POLL_MS, () => eveCollector.pollOnce());
    log.info('collecteur eve.json activé');
  }
  if (cfg.WAZUH_ALERTS_POLL_ENABLED) {
    scheduler.registerJob('wazuh.alerts-poll', cfg.WAZUH_ALERTS_POLL_MS, () => pollWazuhAlertsOnce());
    log.info('polling alertes Wazuh activé');
  }
  // Boucle de gouvernance : fraîcheur des preuves (quotidien) et boucle SOC
  // (garde de rollback d'isolation + polling des collectes Velociraptor).
  scheduler.registerJob('audit.staleness-sweep', 24 * 3600_000, () => sweepStaleAuditEvidence());
  scheduler.registerJob('soc.quarantine-rollback-guard', 60_000, () => checkExpiredQuarantineAlerts());
  scheduler.registerJob('soc.velociraptor-poller', 30_000, () => pollVelociraptorFlows());
  // Alerting sortant + preuve de sauvegarde (quotidien) : expiration des
  // attestations sous 30 jours (une alerte par attestation) et vérification
  // SHA-256 de la dernière archive de BACKUP_DIR (si configuré).
  scheduler.registerJob('alerts.attestation-expiry', 24 * 3600_000, () => sweepExpiringAttestations());
  scheduler.registerJob('backup.verify', 24 * 3600_000, () => verifyLatestBackup());
  scheduler.start();

  const app = createApp();
  const server = app.listen(cfg.PORT, '0.0.0.0', () => {
    // Journal de démarrage : uniquement des scalaires issus du processus
    // (port réellement lié lu sur le serveur, NODE_ENV). Jamais un champ de
    // l'objet de configuration — cet objet contient les secrets, et même un
    // champ anodin lu dessus fait remonter la source « configuration » dans
    // l'analyse taint (CodeQL js/clear-text-logging, CWE-359).
    const addr = server.address();
    const port = addr !== null && typeof addr === 'object' ? addr.port : 0;
    log.info('API prête', { port, env: process.env['NODE_ENV'] ?? 'development' });
  });

  const shutdown = async (signal: string): Promise<void> => {
    log.warn('arrêt demandé', { signal });
    scheduler.stop();
    server.close(() => log.info('serveur HTTP fermé'));
    await closePool().catch((err: Error) => log.error('fermeture du pool', { error: err.message }));
    setTimeout(() => process.exit(0), 500);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('unhandledRejection', (reason) => log.error('promesse rejetée non gérée', { reason: String(reason) }));
}

void main().catch((err: Error) => {
  log.error('démarrage impossible', { error: err.message });
  process.exitCode = 1;
});
