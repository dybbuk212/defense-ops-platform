/** Constantes et mapping Wazuh (indexer ECS + API manager). */
import { loadConfig } from './index.js';

const cfg = loadConfig();

export const wazuhConfig = {
  apiUrl: cfg.WAZUH_API_URL.replace(/\/$/, ''),
  user: cfg.WAZUH_API_USER,
  password: cfg.WAZUH_API_PASSWORD,
  indexerUrl: cfg.WAZUH_INDEXER_URL.replace(/\/$/, ''),
  indexerUser: cfg.WAZUH_INDEXER_USER,
  indexerPassword: cfg.WAZUH_INDEXER_PASSWORD,
  verifyTls: cfg.WAZUH_VERIFY_TLS,
} as const;

/** Index utilisés par les requêtes de conformité. */
export const WAZUH_INDEXES = {
  alerts: 'wazuh-alerts-*',
  archives: 'wazuh-archives-*',
  vulnerabilities: 'wazuh-states-vulnerabilities-*',
  sca: 'wazuh-states-sca-*',
  fim: 'wazuh-states-fim-*',
} as const;

/** Règles Wazuh rattachées aux familles CMMC (utilisées par le module audit). */
export const WAZUH_RULE_FAMILIES: Record<string, { family: string; description: string }> = {
  '60106': { family: 'AC', description: "Tentative d'accès refusée" },
  '5710': { family: 'AU', description: 'Échec d’authentification SSH' },
  '5501': { family: 'AU', description: 'Connexion réussie (PAM)' },
  '92200': { family: 'SI', description: 'Détection Sysmon — processus suspect' },
  '92650': { family: 'SI', description: 'Détection Sysmon — accès LSA' },
  '87105': { family: 'CM', description: 'Changement de configuration détecté (SCA)' },
  '554': { family: 'CM', description: 'Fichier modifié (FIM)' },
  '23503': { family: 'RA', description: 'Vulnérabilité critique détectée' },
} as const;

/** Sévérités Wazuh → niveau interne. */
export function mapSeverity(level: number): 'info' | 'low' | 'medium' | 'high' | 'critical' {
  if (level >= 13) return 'critical';
  if (level >= 10) return 'high';
  if (level >= 7) return 'medium';
  if (level >= 4) return 'low';
  return 'info';
}
