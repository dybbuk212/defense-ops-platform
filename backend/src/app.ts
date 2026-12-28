/** Application Express — toutes les routes /api. */
import express, { type Express } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { loadConfig } from './config/index.js';
import { healthcheck } from './config/database.js';
import { authenticate } from './middleware/auth.js';
import { authRouter } from './middleware/auth.routes.js';
import { auditTrail, requestId } from './middleware/audit.js';
import { errorHandler, notFound } from './middleware/errorHandler.js';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from './middleware/rateLimit.js';
import { authorize } from './middleware/rbac.js';
import { auditRouter } from './modules/audit/audit.routes.js';
import { adRouter } from './modules/ad/ad.routes.js';
import { agentsRouter } from './modules/agents/agents.routes.js';
import { deployRouter } from './modules/deploy/deploy.routes.js';
import { incidentsRouter } from './modules/incidents/incidents.routes.js';
import { aiRouter } from './modules/ai/ai.routes.js';
import { trafficRouter } from './modules/traffic/traffic.routes.js';
import { telemetryRouter, telemetryWebhookRouter } from './modules/traffic/telemetry.routes.js';
import { otaRouter } from './modules/ota/ota.routes.js';
import { dnsRouter } from './modules/dns/dns.routes.js';
import { reportsRouter } from './modules/reports/reports.routes.js';
import { webhooksRouter } from './modules/webhooks/webhooks.routes.js';
import { socRouter } from './modules/soc/soc.routes.js';
import { requireSameOrigin } from './middleware/origin.js';
import { dashboardRouter } from './modules/dashboard/dashboard.routes.js';
import * as notifications from './services/notification.service.js';
import * as scheduler from './services/scheduler.service.js';
import { verify } from './services/audit-chain.service.js';
import { isFipsCryptoEnabled, productionSafetyIssues } from './config/index.js';

const cfg = loadConfig();

export function createApp(): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'", ...cfg.corsOrigins],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
      hsts: cfg.isProd ? { maxAge: 31_536_000, includeSubDomains: true } : false,
    }),
  );
  app.use(
    cors({
      // Une origine inconnue n'obtient simplement pas les en-têtes CORS : le
      // navigateur ne peut pas lire la réponse. Le refus explicite (403) des
      // écritures est fait par requireSameOrigin, plus bas — jeter une erreur
      // ici produisait un 500 trompeur au lieu d'un refus net.
      origin: (origin, cb) => {
        cb(null, !origin || cfg.corsOrigins.includes(origin));
      },
      credentials: true,
      maxAge: 600,
    }),
  );
  app.use(express.json({ limit: '2mb' }));
  // cookieParser ne sert qu'au cookie refresh_token (httpOnly,
  // SameSite=Strict, Path=/api/auth) lu par /api/auth/refresh|logout : le
  // jeton d'accès reste un Bearer, jamais un cookie. Les méthodes mutantes
  // sont filtrées par requireSameOrigin ci-dessous — alerte
  // js/missing-csrf-middleware (#34), dispositif documenté dans
  // docs/CODE-SCANNING.md §5/§8. Le retirer casserait le rafraîchissement.
  // codeql[js/missing-token-validation]
  app.use(cookieParser()); // codeql[js/missing-csrf-middleware]
  app.use(requestId);
  app.use('/api', rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 600, handler: rateLimitHandler }));
  app.use('/api', auditTrail);
  // Anti-CSRF : origine vérifiée avant tout traitement des méthodes mutantes.
  app.use('/api', requireSameOrigin);

  // Santé : accessible sans authentification, sans détail sensible.
  app.get('/api/health', async (_req, res) => {
    const db = await healthcheck();
    const chain = db.ok ? await verify(0) : { valid: false, count: 0, issues: ['base indisponible'], mode: 'sha256' as const };
    const safety = productionSafetyIssues();
    res.status(db.ok && chain.valid && safety.length === 0 ? 200 : 503).json({
      status: db.ok && chain.valid && safety.length === 0 ? 'ok' : 'degraded',
      version: '2.6.2',
      uptimeSeconds: Math.round(process.uptime()),
      database: db,
      auditChain: { valid: chain.valid, count: chain.count, mode: chain.mode },
      configIssues: safety,
      dryRun: cfg.DEPLOY_DRY_RUN,
      cryptoFips: isFipsCryptoEnabled(),
      fipsRequired: cfg.REQUIRE_FIPS_CRYPTO || cfg.REQUIRE_FIPS,
      at: new Date().toISOString(),
    });
  });

  app.use('/api/auth', authRouter);

  // Tout le reste exige un jeton.
  // Webhooks capteurs (Suricata/Wazuh/Velociraptor/OpenVAS) : authentifiés
  // par secret partagé/HMAC dans leur routeur, montés AVANT le JWT analyste.
  app.use('/api/webhooks', webhooksRouter);

  // Alias télémétrie sous /api/traffic/webhooks (shipper eve HMAC) : même
  // garde HMAC que /api/webhooks, monté avant le JWT analyste lui aussi.
  app.use('/api/traffic/webhooks', telemetryWebhookRouter);

  app.use('/api', authenticate);

  app.use('/api/audit', auditRouter);
  app.use('/api/ad', adRouter);
  app.use('/api/agents', agentsRouter);
  app.use('/api/deploy', deployRouter);
  app.use('/api/incidents', incidentsRouter);
  app.use('/api/ai', aiRouter);
  app.use('/api/traffic', trafficRouter);
  app.use('/api/traffic', telemetryRouter);
  app.use('/api/ota', otaRouter);
  app.use('/api/dns', dnsRouter);
  app.use('/api/reports', reportsRouter);
  app.use('/api/dashboard', dashboardRouter);
  app.use('/api/soc', socRouter);

  app.get('/api/notifications', authorize('audit:read'), async (req, res) => {
    const limit = Number(req.query['limit'] ?? 50);
    res.json({ notifications: await notifications.list(Number.isFinite(limit) ? limit : 50, req.query['unack'] === 'true') });
  });

  app.post('/api/notifications/:id/ack', authorize('audit:write'), async (req, res) => {
    const item = await notifications.acknowledge(Number(req.params['id']), req.user?.email ?? 'system');
    if (!item) {
      res.status(404).json({ error: 'notification inconnue', code: 'NOT_FOUND' });
      return;
    }
    res.json(item);
  });

  app.get('/api/jobs', authorize('audit:read'), (_req, res) => {
    res.json({ jobs: scheduler.status() });
  });

  app.post('/api/jobs/:name/run', authorize('audit:write'), async (req, res) => {
    res.json(await scheduler.runNow(req.params['name'] as string));
  });

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
