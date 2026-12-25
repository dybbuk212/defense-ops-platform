/** Point d'entrée : démarrage HTTP + ordonnanceur + arrêt propre. */
import { createApp } from './app.js';
import { loadConfig, assertProductionSafety } from './config/index.js';
import { closePool } from './config/database.js';
import { logger } from './services/logger.js';
import * as scheduler from './services/scheduler.service.js';
import { anchor, verify } from './services/audit-chain.service.js';
import { expireDueIsolations } from './modules/traffic/traffic.service.js';

const cfg = loadConfig();
const log = logger;

async function main(): Promise<void> {
  assertProductionSafety(cfg);

  // Les jobs ne démarrent qu'après un premier contrôle de la chaîne d'audit :
  // inutile d'écrire dans une chaîne déjà rompue.
  const chain = await verify(0).catch((err: Error) => ({ valid: false, count: 0, issues: [err.message] }));
  if (!chain.valid) {
    log.error('chaîne d’audit invalide au démarrage', { issues: chain.issues });
  } else {
    log.info('chaîne d’audit vérifiée', { count: chain.count });
  }

  scheduler.registerJob('audit.anchor', 6 * 3600_000, () => anchor());
  scheduler.registerJob('traffic.expire-isolations', 60_000, () => expireDueIsolations());
  scheduler.start();

  const app = createApp();
  const server = app.listen(cfg.PORT, '0.0.0.0', () => {
    // Seuls des scalaires non sensibles sont journalisés : jamais l'objet de
    // configuration (qui contient les secrets) ni les valeurs d'origine CORS.
    // Le logger applique en plus un masque sur /password|secret|token|hmac/.
    log.info(`API prête sur http://0.0.0.0:${cfg.PORT}`, {
      env: String(cfg.NODE_ENV),
      dryRun: cfg.DEPLOY_DRY_RUN === true,
      allowedOrigins: cfg.corsOrigins.length,
    });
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
