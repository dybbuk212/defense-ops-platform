/**
 * Client pfSense REST API v2 (paquet `pfrest/pfSense-pkg-RESTAPI`).
 *
 * Deux modes d'authentification sont supportés, dans cet ordre :
 *  1. `Authorization: Bearer <jwt>` obtenu via POST /auth/jwt (Basic user/pass)
 *  2. `Authorization: <api-key>` fourni par la configuration (clé d'API v2)
 *
 * ⚠️ Aucun appel n'a été exécuté contre un pfSense réel. Les chemins sont ceux
 * de la documentation v2 (`/api/v2/firewall/...`, `/api/v2/status/...`).
 * Toute mutation (alias + règle) est journalisée et accompagnée d'un rollback.
 */
import { pfsenseConfig, PFSENSE_ENDPOINTS, EGRESS_ISOLATION } from '../config/pfsense.js';
import { request } from './http.js';
import { childLogger } from './logger.js';

const log = childLogger('pfsense');
let jwtCache: { token: string; expiresAt: number } | null = null;

async function authHeader(): Promise<Record<string, string>> {
  if (pfsenseConfig.apiKey && !/change-me/.test(pfsenseConfig.apiKey)) {
    return { authorization: pfsenseConfig.apiKey };
  }
  if (jwtCache && jwtCache.expiresAt > Date.now() + 30_000) {
    return { authorization: `Bearer ${jwtCache.token}` };
  }
  const basic = Buffer.from(`${process.env['PFSENSE_API_USER'] ?? 'admin'}:${process.env['PFSENSE_API_PASSWORD'] ?? 'pfsense'}`).toString('base64');
  const res = await request<{ data?: { token?: string } }>(`${pfsenseConfig.apiUrl}${PFSENSE_ENDPOINTS.authLogin}`, {
    method: 'POST',
    headers: { authorization: `Basic ${basic}` },
    verifyTls: pfsenseConfig.verifyTls,
  });
  const token = res.data?.data?.token;
  if (!token) throw new Error('pfSense : /auth/jwt n’a pas renvoyé de jeton (clé d’API absente ?)');
  jwtCache = { token, expiresAt: Date.now() + 25 * 60_000 };
  return { authorization: `Bearer ${token}` };
}

async function call<T>(path: string, method: 'GET' | 'POST' | 'PUT' | 'DELETE' = 'GET', body?: unknown): Promise<T> {
  const headers = await authHeader();
  const res = await request<T>(`${pfsenseConfig.apiUrl}${path}`, {
    method,
    headers,
    body,
    verifyTls: pfsenseConfig.verifyTls,
  });
  return res.data;
}

export interface PfState {
  protocol: string;
  source: string;
  destination: string;
  state: string;
  bytesOut: number;
  bytesIn: number;
}

export async function listStates(limit = 200): Promise<PfState[]> {
  const raw = await call<{ data?: Array<Record<string, unknown>> }>(`${PFSENSE_ENDPOINTS.firewallStates}?limit=${limit}`);
  return (raw.data ?? []).map((s) => ({
    protocol: String(s['protocol'] ?? ''),
    source: String(s['src'] ?? ''),
    destination: String(s['dst'] ?? ''),
    state: String(s['state'] ?? ''),
    bytesOut: Number(s['bytes_out'] ?? 0),
    bytesIn: Number(s['bytes_in'] ?? 0),
  }));
}

export async function listAliases(): Promise<Array<{ id: number; name: string; address: string; descr: string }>> {
  const raw = await call<{ data?: Array<Record<string, unknown>> }>(PFSENSE_ENDPOINTS.aliases);
  return (raw.data ?? []).map((a) => ({
    id: Number(a['id'] ?? 0),
    name: String(a['name'] ?? ''),
    address: String(a['address'] ?? ''),
    descr: String(a['descr'] ?? ''),
  }));
}

export interface RollbackToken {
  id: string;
  createdAt: string;
  expiresAt: string;
  undo: string[];
  actions: string[];
}

const rollbacks = new Map<string, RollbackToken>();

/**
 * Isole un poste : alias + règle de blocage egress.
 * Opération réversible ; la durée est bornée par EGRESS_ISOLATION.maxDurationSeconds.
 */
export async function isolateHost(
  ip: string,
  opts: { seconds?: number; dryRun?: boolean; actor: string },
): Promise<RollbackToken & { dryRun: boolean; log: string[] }> {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    throw Object.assign(new Error(`adresse IPv4 invalide : ${ip}`), { statusCode: 400 });
  }
  const seconds = Math.min(opts.seconds ?? pfsenseConfig.rollbackSeconds, EGRESS_ISOLATION.maxDurationSeconds);
  const aliasName = `${EGRESS_ISOLATION.aliasNamePrefix}${ip.replace(/\./g, '_')}`;
  const created = new Date();
  const token: RollbackToken = {
    id: `rb_${created.getTime().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
    createdAt: created.toISOString(),
    expiresAt: new Date(created.getTime() + seconds * 1000).toISOString(),
    undo: [],
    actions: [`alias ${aliasName} → ${ip}`, `règle blocage egress LAN pour ${aliasName}`],
  };
  const steps: string[] = [];
  if (opts.dryRun !== false) {
    steps.push(`[dry-run] créerait l’alias ${aliasName} = ${ip}`);
    steps.push(`[dry-run] créerait la règle « ${EGRESS_ISOLATION.ruleDescription} » (${aliasName}, egress bloqué)`);
    steps.push(`[dry-run] programmation du rollback ${token.id} à ${token.expiresAt}`);
    log.info('isolation simulée', { ip, actor: opts.actor, token: token.id });
    return { ...token, dryRun: true, log: steps };
  }
  const alias = await call<{ data?: { id?: number } }>(PFSENSE_ENDPOINTS.aliases, 'POST', {
    name: aliasName,
    type: 'host',
    address: ip,
    descr: `DefenseCompliance isolation ${opts.actor}`,
  });
  const aliasId = alias.data?.id;
  if (aliasId) token.undo.push(`DELETE ${PFSENSE_ENDPOINTS.aliases}/${aliasId}`);
  steps.push(`alias ${aliasName} créé (id ${aliasId ?? 'inconnu'})`);

  const rule = await call<{ data?: { id?: number } }>(PFSENSE_ENDPOINTS.firewallRules, 'POST', {
    interface: 'lan',
    type: 'block',
    ipprotocol: 'inet',
    source: aliasName,
    destination: 'any',
    descr: EGRESS_ISOLATION.ruleDescription,
  });
  const ruleId = rule.data?.id;
  if (ruleId) token.undo.push(`DELETE ${PFSENSE_ENDPOINTS.firewallRules}/${ruleId}`);
  steps.push(`règle de blocage créée (id ${ruleId ?? 'inconnu'})`);

  await call(PFSENSE_ENDPOINTS.apply, 'POST', {});
  steps.push('configuration appliquée');
  rollbacks.set(token.id, token);
  log.warn('poste isolé', { ip, actor: opts.actor, token: token.id, expiresAt: token.expiresAt });
  return { ...token, dryRun: false, log: steps };
}

/** Annule une isolation. Retourne les étapes réellement exécutées. */
export async function rollback(tokenId: string, actor: string): Promise<{ ok: boolean; steps: string[] }> {
  const token = rollbacks.get(tokenId);
  if (!token) return { ok: false, steps: [`jeton ${tokenId} inconnu ou déjà consommé`] };
  const steps: string[] = [];
  for (const undo of [...token.undo].reverse()) {
    const [method, path] = undo.split(' ') as [string, string];
    try {
      await call(path, method as 'DELETE');
      steps.push(`OK ${undo}`);
    } catch (err) {
      steps.push(`ÉCHEC ${undo} — ${(err as Error).message}`);
    }
  }
  await call(PFSENSE_ENDPOINTS.apply, 'POST', {}).catch((err: Error) => steps.push(`apply: ${err.message}`));
  rollbacks.delete(tokenId);
  log.warn('isolation annulée', { tokenId, actor, steps });
  return { ok: steps.every((s) => s.startsWith('OK') || s.startsWith('apply')), steps };
}

export function pendingRollbacks(): RollbackToken[] {
  return [...rollbacks.values()];
}

export interface SuricataAlert {
  timestamp: string;
  signature: string;
  severity: number;
  srcIp: string;
  destIp: string;
  proto: string;
}

export async function listSuricataAlerts(limit = 100): Promise<SuricataAlert[]> {
  const raw = await call<{ data?: Array<Record<string, unknown>> }>(
    `${PFSENSE_ENDPOINTS.suricataAlerts}?limit=${limit}`,
  );
  return (raw.data ?? []).map((a) => ({
    timestamp: String(a['timestamp'] ?? ''),
    signature: String(a['alert'] ?? a['signature'] ?? ''),
    severity: Number(a['severity'] ?? 0),
    srcIp: String(a['src_ip'] ?? ''),
    destIp: String(a['dest_ip'] ?? ''),
    proto: String(a['proto'] ?? ''),
  }));
}
