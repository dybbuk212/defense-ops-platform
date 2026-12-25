/** Constantes pfSense : interfaces, alias d'isolation, endpoints API v2. */
import { loadConfig } from './index.js';

const cfg = loadConfig();

export const pfsenseConfig = {
  apiUrl: cfg.PFSENSE_API_URL.replace(/\/$/, ''),
  apiKey: cfg.PFSENSE_API_KEY,
  verifyTls: cfg.PFSENSE_VERIFY_TLS,
  rollbackSeconds: cfg.PFSENSE_ROLLBACK_SECONDS,
} as const;

export const PFSENSE_ENDPOINTS = {
  systemStatus: '/status/system',
  interfaces: '/interfaces',
  firewallStates: '/firewall/states',
  firewallRules: '/firewall/rules',
  aliases: '/firewall/aliases',
  apply: '/firewall/apply',
  suricataAlerts: '/services/suricata/alerts',
  unboundHostOverrides: '/services/unbound/host_overrides',
  unboundSettings: '/services/unbound/settings',
  authLogin: '/auth/jwt',
} as const;

/**
 * Isoler un poste = créer un alias + une règle de blocage egress sur le LAN.
 * Opération destructive → toujours accompagnée d'un rollback programmé.
 */
export const EGRESS_ISOLATION = {
  aliasNamePrefix: 'ISO_HOST_',
  ruleDescription: 'DefenseCompliance — isolation poste (temporaire)',
  blockPorts: ['any'] as const,
  maxDurationSeconds: 3600,
} as const;
