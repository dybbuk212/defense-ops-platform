/**
 * Configuration centrale — toutes les valeurs viennent de l'environnement.
 * Aucune valeur secrète n'est écrite en dur : les défauts sont des marqueurs
 * « change-me » que `assertProductionSafety()` refuse en production.
 */
import 'dotenv/config';
import { getFips } from 'node:crypto';
import { z } from 'zod';

const bool = (def: boolean) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === '' ? def : /^(1|true|yes|on)$/i.test(v)));

const Env = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().positive().default(4000),
  LOG_LEVEL: z.enum(['error', 'warn', 'info', 'http', 'debug']).default('info'),
  API_BASE_URL: z.string().default('http://localhost:4000'),
  CORS_ORIGINS: z.string().default('http://localhost:5173'),

  DATABASE_URL: z.string().default('postgres://defense:defense@localhost:5432/defense'),
  PGSSL: bool(false),
  DB_POOL_MAX: z.coerce.number().int().positive().default(10),

  JWT_SECRET: z.string().default('change-me-32-chars-minimum-please-rotate'),
  JWT_EXPIRES_IN: z.string().default('15m'),
  REFRESH_EXPIRES_IN: z.string().default('7d'),
  BCRYPT_ROUNDS: z.coerce.number().int().min(10).max(14).default(12),
  MFA_ISSUER: z.string().default('DefenseCompliance'),

  AUDIT_HMAC_KEY: z.string().default('change-me-audit-chain-key'),
  AUDIT_HMAC_ENABLED: bool(true),
  // Fraîcheur maximale d'une preuve technique (jours) : au-delà, un PASS ne
  // compte plus comme conforme courant (CA.L2-3.12.3) — voir audit-governance.
  AUDIT_STALE_DAYS: z.coerce.number().int().min(1).max(365).default(30),

  // SC.L2-3.13.11 : exiger le mode FIPS du module crypto de Node en
  // production (démarrage refusé sinon). Opt-in : l'hôte doit tourner sur
  // un provider OpenSSL FIPS validé (--enable-fips / OPENSSL_CONF) —
  // voir docs/VERIFICATION.md § FIPS. Défaut false = aucun changement
  // pour les déploiements existants ; /api/health expose cryptoFips.
  REQUIRE_FIPS_CRYPTO: bool(false),
  // Alias accepté (fusionné avec REQUIRE_FIPS_CRYPTO dans les gardes) :
  // certains runbooks/pipelines utilisent le nom court REQUIRE_FIPS.
  REQUIRE_FIPS: bool(false),

  WAZUH_API_URL: z.string().default('https://10.0.0.10:55000'),
  WAZUH_API_USER: z.string().default('wazuh-api'),
  WAZUH_API_PASSWORD: z.string().default('change-me'),
  WAZUH_INDEXER_URL: z.string().default('https://10.0.0.10:9200'),
  WAZUH_INDEXER_USER: z.string().default('admin'),
  WAZUH_INDEXER_PASSWORD: z.string().default('change-me'),
  WAZUH_VERIFY_TLS: bool(false),

  PFSENSE_API_URL: z.string().default('https://10.0.0.1/api/v2'),
  PFSENSE_API_KEY: z.string().default('change-me'),
  PFSENSE_VERIFY_TLS: bool(false),
  PFSENSE_ROLLBACK_SECONDS: z.coerce.number().int().min(60).default(900),

  AD_URL: z.string().default('ldaps://dc01.corp.local:636'),
  AD_BIND_DN: z.string().default('CN=svc-defense,OU=Services,DC=corp,DC=local'),
  AD_BIND_PASSWORD: z.string().default('change-me'),
  AD_BASE_DN: z.string().default('DC=corp,DC=local'),
  AD_USER_OU: z.string().default('OU=Postes,DC=corp,DC=local'),
  AD_VERIFY_TLS: bool(false),

  DEPLOY_DRY_RUN: bool(true),
  WINRM_PORT: z.coerce.number().int().default(5986),
  WINRM_USER: z.string().default('corp\\svc-defense'),
  WINRM_PASSWORD: z.string().default('change-me'),
  WINRM_VERIFY_TLS: bool(false),

  // IA locale auto-hébergée (Ollama, compatible OpenAI) — alternative
  // sans cloud au worker Cloudflare. AI_PROVIDER choisit le fournisseur ;
  // 'local' force le moteur de règles déterministe (aucun appel réseau).
  AI_PROVIDER: z.enum(['cloudflare', 'ollama', 'local']).default('cloudflare'),
  OLLAMA_BASE_URL: z.string().default('http://127.0.0.1:11434'),
  OLLAMA_MODEL: z.string().default('qwen2.5:14b'),
  OLLAMA_API_KEY: z.string().default(''),
  OLLAMA_TIMEOUT_MS: z.coerce.number().int().positive().default(60_000),

  // Récepteurs webhook (Suricata/Wazuh/Velociraptor/OpenVAS/Shuffle) :
  // désactivés par défaut ; secret partagé ou signature HMAC exigés.
  WEBHOOKS_ENABLED: bool(false),
  WEBHOOK_SECRET: z.string().default('change-me-webhook-secret'),

  // Collecteurs « pull » (alternatives aux webhooks, mêmes ingestions) :
  // Suricata eve.json lu en local (fichier partagé depuis le capteur),
  // alertes Wazuh interrogées dans l'indexer. Désactivés par défaut.
  SURICATA_EVE_PATH: z.string().default(''),
  SURICATA_EVE_POLL_MS: z.coerce.number().int().min(1000).default(10_000),
  WAZUH_ALERTS_POLL_ENABLED: bool(false),
  WAZUH_ALERTS_POLL_MS: z.coerce.number().int().min(5000).default(60_000),
  WAZUH_ALERTS_MIN_LEVEL: z.coerce.number().int().min(0).max(15).default(8),

  // Synchronisation sortante : cas DFIR-IRIS + webhook Shuffle (workflow).
  // Vides = désactivés. L'échec n'est jamais bloquant (journal d'audit).
  IRIS_API_URL: z.string().default(''),
  IRIS_API_KEY: z.string().default(''),
  SHUFFLE_WEBHOOK_URL: z.string().default(''),
  // Alerting sortant critique (webhook signé HMAC et/ou SMTP, 2.9.0) :
  // vides = canal désactivé, chaque tentative est journalisée en base
  // (outbound_alerts) avec le canal réellement utilisé — jamais de faux
  // « envoyé ». SMTP via relais interne de l'enclave uniquement.
  ALERT_WEBHOOK_URL: z.string().default(''),
  ALERT_WEBHOOK_SECRET: z.string().default(''),
  SMTP_HOST: z.string().default(''),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(587),
  SMTP_USER: z.string().default(''),
  SMTP_PASS: z.string().default(''),
  SMTP_FROM: z.string().default(''),
  ALERT_EMAIL_TO: z.string().default(''),

  // Sauvegardes : répertoire (monté depuis l'hôte, hors instance) des
  // archives pg_dump à vérifier quotidiennement (job backup.verify).
  // Vide = vérification désactivée. La création/chiffrement des archives
  // reste un cron HÔTE documenté (docs/OPERATIONS-GOVERNANCE.md).
  BACKUP_DIR: z.string().default(''),

  // Velociraptor : déclenchement de collectes forensiques (MFA + dry-run,
  // justification ≥ 15 caractères — voir telemetry-ingestion.service).
  // VELOCIRAPTOR_API_URL doit pointer vers la passerelle API de l'enclave :
  // le gRPC natif Velociraptor (port 8001) n'est pas du HTTP JSON — en
  // l'absence de jeton, seules les simulations dry-run sont possibles et
  // l'appel réel répond 503 (voir docs/TELEMETRY-INGESTION.md).
  VELOCIRAPTOR_API_URL: z.string().default('http://127.0.0.1:8001'),
  VELOCIRAPTOR_API_TOKEN: z.string().default(''),
  VELOCIRAPTOR_VERIFY_TLS: bool(false),

  CF_AI_GATEWAY_URL: z.string().default('https://ai-gateway.example.workers.dev'),
  CF_WAZUH_PROXY_URL: z.string().default('https://wazuh-proxy.example.workers.dev'),
  CF_OTA_URL: z.string().default('https://ota-distributor.example.workers.dev'),
  CF_SERVICE_TOKEN: z.string().default('change-me'),
  CF_ACCOUNT_ID: z.string().default('0'.repeat(32)),
  AI_MODEL: z.string().default('@cf/meta/llama-3-8b-instruct'),

  OTA_SIGNING_KEY_PEM: z.string().default('./keys/ota-signing.pem'),
  OTA_CHANNEL: z.enum(['stable', 'beta', 'canary']).default('stable'),

  REPORTS_DIR: z.string().default('./var/reports'),
  // Racine unique autorisée pour l'import d'artefacts (POST /api/audit/import).
  AUDIT_IMPORT_ROOT: z.string().default('./examples/derived'),
  REPORT_SIGNING_NAME: z.string().default('DEPARTMENT_OF_DEFENSE'),
  REPORT_ORG_NAME: z.string().default('Acme Defense SARL'),
});

export type AppConfig = z.infer<typeof Env> & {
  corsOrigins: string[];
  isProd: boolean;
};

let cached: AppConfig | null = null;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  if (cached) return cached;
  const parsed = Env.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Configuration invalide — ${details}`);
  }
  const e = parsed.data;
  cached = {
    ...e,
    corsOrigins: e.CORS_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean),
    isProd: e.NODE_ENV === 'production',
  };
  return cached;
}

/** Réinitialise le cache (tests). */
export function resetConfigCache(): void {
  cached = null;
}

const PLACEHOLDERS = /change-me|^0{32}$|example\.workers\.dev/;

/**
 * Refuse de démarrer en production avec des secrets de démonstration.
 * Retourne la liste des problèmes (vide = OK) pour permettre un mode
 * « préflight » sans lever d'exception.
 */

/**
 * Vrai si l'URL désigne un hôte interne à l'enclave (loopback, plages
 * privées RFC 1918, noms de services Docker mono-label : `ollama`, `api`…).
 * Utilisé en production pour interdire l'envoi du contexte au modèle IA —
 * même redacté — vers un endpoint public (zéro fuite CUI vers Internet).
 */
export function isInternalServiceUrl(raw: string): boolean {
  try {
    const host = new URL(raw).hostname.toLowerCase();
    return (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '[::1]' ||
      host === 'host.docker.internal' ||
      !host.includes('.') ||
      /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^192\.168\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(host)
    );
  } catch {
    return false;
  }
}

/**
 * Vrai si le module crypto de Node tourne en mode FIPS (OpenSSL provider
 * validé chargé via --enable-fips ou OPENSSL_CONF). `getFipsFn` injectable
 * pour les tests ; toute exception vaut « non-FIPS » (jamais d crash boot).
 */
export function isFipsCryptoEnabled(getFipsFn: () => number = getFips): boolean {
  try {
    return getFipsFn() === 1;
  } catch {
    return false;
  }
}

export function productionSafetyIssues(
  cfg: AppConfig = loadConfig(),
  deps: { fipsEnabled?: boolean } = {},
): string[] {
  if (!(cfg.isProd || cfg.NODE_ENV === 'production')) return [];
  const issues: string[] = [];
  const check = (label: string, value: string) => {
    if (PLACEHOLDERS.test(value)) issues.push(`${label} contient encore une valeur de démonstration`);
  };
  check('AUDIT_HMAC_KEY', cfg.AUDIT_HMAC_KEY);
  check('JWT_SECRET', cfg.JWT_SECRET);
  check('WINRM_PASSWORD', cfg.WINRM_PASSWORD);
  check('AD_BIND_PASSWORD', cfg.AD_BIND_PASSWORD);
  check('PFSENSE_API_KEY', cfg.PFSENSE_API_KEY);
  check('WAZUH_API_PASSWORD', cfg.WAZUH_API_PASSWORD);
  if (cfg.WEBHOOKS_ENABLED) check('WEBHOOK_SECRET', cfg.WEBHOOK_SECRET);
  if (!cfg.AUDIT_HMAC_ENABLED) {
    issues.push('AUDIT_HMAC_ENABLED doit rester actif en production (chaîne de preuve CMMC AU.L2-3.3.8)');
  }
  if (cfg.AI_PROVIDER === 'cloudflare') {
    // Le fournisseur par défaut ne doit jamais démarrer en production avec
    // le gateway/token de démonstration (example.workers.dev / change-me).
    check('CF_SERVICE_TOKEN', cfg.CF_SERVICE_TOKEN);
    check('CF_AI_GATEWAY_URL', cfg.CF_AI_GATEWAY_URL);
    check('CF_ACCOUNT_ID', cfg.CF_ACCOUNT_ID);
  }
  if (cfg.IRIS_API_URL && !isInternalServiceUrl(cfg.IRIS_API_URL)) {
    issues.push('IRIS_API_URL doit pointer vers un hôte interne à l’enclave en production');
  }
  if (cfg.SHUFFLE_WEBHOOK_URL && !isInternalServiceUrl(cfg.SHUFFLE_WEBHOOK_URL)) {
    issues.push('SHUFFLE_WEBHOOK_URL doit pointer vers un hôte interne à l’enclave en production');
  }
  if (
    cfg.ALERT_WEBHOOK_URL &&
    !isInternalServiceUrl(cfg.ALERT_WEBHOOK_URL) &&
    !cfg.ALERT_WEBHOOK_URL.startsWith('https://')
  ) {
    issues.push('ALERT_WEBHOOK_URL doit pointer vers un hôte interne à l’enclave, ou être en HTTPS, en production');
  }
  if (cfg.ALERT_WEBHOOK_SECRET) check('ALERT_WEBHOOK_SECRET', cfg.ALERT_WEBHOOK_SECRET);
  if (cfg.SMTP_HOST && cfg.SMTP_PASS) check('SMTP_PASS', cfg.SMTP_PASS);
  if (cfg.AI_PROVIDER === 'ollama' && !isInternalServiceUrl(cfg.OLLAMA_BASE_URL)) {
    issues.push('OLLAMA_BASE_URL doit pointer vers un hôte interne à l\'enclave en production (aucun contexte IA vers un endpoint public)');
  }
  if (cfg.VELOCIRAPTOR_API_TOKEN) check('VELOCIRAPTOR_API_TOKEN', cfg.VELOCIRAPTOR_API_TOKEN);
  if ((cfg.REQUIRE_FIPS_CRYPTO || cfg.REQUIRE_FIPS) && !(deps.fipsEnabled ?? isFipsCryptoEnabled())) {
    issues.push(
      'REQUIRE_FIPS(_CRYPTO) actif mais le module crypto de Node n’est pas en mode FIPS (SC.L2-3.13.11) : démarrer avec --enable-fips / OPENSSL_CONF vers un provider FIPS validé, ou repasser REQUIRE_FIPS(_CRYPTO)=false',
    );
  }
  if (cfg.JWT_SECRET.length < 32) issues.push('JWT_SECRET doit faire au moins 32 caractères');
  return issues;
}

export function assertProductionSafety(cfg: AppConfig = loadConfig()): void {
  const issues = productionSafetyIssues(cfg);
  if (issues.length > 0) {
    throw new Error(
      `Démarrage refusé : ${issues.length} problème(s) de configuration.\n - ${issues.join('\n - ')}`,
    );
  }
}
