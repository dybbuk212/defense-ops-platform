/**
 * Configuration centrale — toutes les valeurs viennent de l'environnement.
 * Aucune valeur secrète n'est écrite en dur : les défauts sont des marqueurs
 * « change-me » que `assertProductionSafety()` refuse en production.
 */
import 'dotenv/config';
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
export function productionSafetyIssues(cfg: AppConfig = loadConfig()): string[] {
  if (!cfg.isProd) return [];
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
