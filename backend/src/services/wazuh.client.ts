/**
 * Client Wazuh : authentification JWT sur l'API manager (port 55000) et
 * requêtes de recherche sur l'indexer (OpenSearch, port 9200).
 *
 * ⚠️ Les chemins suivent la documentation officielle Wazuh 4.7/4.9
 * (`GET /security/user/authenticate`, `GET /agents`, `PUT /agents/{id}/restart`).
 * Aucun appel n'a été exécuté contre un manager réel dans cet environnement :
 * le client est donc livré avec un mode `probe()` qui renvoie un diagnostic
 * explicite au lieu de prétendre que la connexion fonctionne.
 */
import { wazuhConfig, WAZUH_INDEXES, mapSeverity } from '../config/wazuh.js';
import { HttpError, request } from './http.js';
import { childLogger } from './logger.js';

const log = childLogger('wazuh');

interface TokenCache {
  token: string;
  expiresAt: number;
}

let tokenCache: TokenCache | null = null;

export interface WazuhAgent {
  id: string;
  name: string;
  ip: string;
  status: 'active' | 'disconnected' | 'pending' | 'never_connected';
  version: string;
  os: { name?: string; version?: string; platform?: string };
  lastKeepAlive: string | null;
  group: string[];
}

export interface WazuhAlert {
  id: string;
  timestamp: string;
  ruleId: string;
  ruleLevel: number;
  severity: ReturnType<typeof mapSeverity>;
  description: string;
  agentName: string;
  agentIp: string;
  mitreIds: string[];
}

async function authenticate(): Promise<string> {
  if (tokenCache && tokenCache.expiresAt > Date.now() + 30_000) return tokenCache.token;
  const basic = Buffer.from(`${wazuhConfig.user}:${wazuhConfig.password}`).toString('base64');
  const res = await request<{ data?: { token?: string }; token?: string }>(
    `${wazuhConfig.apiUrl}/security/user/authenticate?raw=true`,
    {
      method: 'POST',
      headers: { authorization: `Basic ${basic}` },
      verifyTls: wazuhConfig.verifyTls,
      timeoutMs: 10_000,
    },
  );
  const token = typeof res.data === 'string' ? (res.data as unknown as string) : (res.data?.data?.token ?? res.data?.token);
  if (!token) throw new Error('Wazuh : jeton absent de la réponse d’authentification');
  tokenCache = { token, expiresAt: Date.now() + 15 * 60_000 };
  log.debug('jeton Wazuh obtenu');
  return token;
}

async function apiGet<T>(path: string): Promise<T> {
  const token = await authenticate();
  const res = await request<T>(`${wazuhConfig.apiUrl}${path}`, {
    headers: { authorization: `Bearer ${token}` },
    verifyTls: wazuhConfig.verifyTls,
  });
  return res.data;
}

export async function listAgents(limit = 500): Promise<WazuhAgent[]> {
  const raw = await apiGet<{ data?: { affected_items?: Array<Record<string, unknown>> } }>(
    `/agents?limit=${limit}&sort=name`,
  );
  const items = raw.data?.affected_items ?? [];
  return items.map((a) => ({
    id: String(a['id'] ?? ''),
    name: String(a['name'] ?? ''),
    ip: String(a['ip'] ?? ''),
    status: (a['status'] as WazuhAgent['status']) ?? 'disconnected',
    version: String(a['version'] ?? ''),
    os: (a['os'] as WazuhAgent['os']) ?? {},
    lastKeepAlive: (a['lastKeepAlive'] as string) ?? null,
    group: Array.isArray(a['group']) ? (a['group'] as string[]) : [],
  }));
}

export async function restartAgent(agentId: string): Promise<{ requested: boolean; message: string }> {
  const token = await authenticate();
  if (!/^\d{1,4}$/.test(agentId)) {
    throw Object.assign(new Error('identifiant d’agent invalide (numérique attendu)'), { statusCode: 400 });
  }
  try {
    await request(`${wazuhConfig.apiUrl}/agents/${agentId}/restart`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${token}` },
      verifyTls: wazuhConfig.verifyTls,
    });
    return { requested: true, message: `redémarrage demandé pour l’agent ${agentId}` };
  } catch (err) {
    if (err instanceof HttpError) {
      // L'API répond 200 même si l'agent dort dans certains cas ; on remonte le détail.
      return { requested: false, message: `API Wazuh ${err.status} : ${err.body.slice(0, 200)}` };
    }
    throw err;
  }
}

export interface AlertQuery {
  from?: string;
  to?: string;
  ruleLevel?: number;
  agent?: string;
  size?: number;
}

export async function searchAlerts(q: AlertQuery = {}): Promise<{ total: number; alerts: WazuhAlert[] }> {
  const filters: Record<string, unknown>[] = [];
  if (q.ruleLevel) filters.push({ range: { 'rule.level': { gte: q.ruleLevel } } });
  if (q.agent) filters.push({ term: { 'agent.name': q.agent } });
  if (q.from || q.to) {
    filters.push({ range: { '@timestamp': { gte: q.from ?? 'now-24h', lte: q.to ?? 'now' } } });
  }
  const body = {
    size: Math.min(q.size ?? 100, 1000),
    sort: [{ '@timestamp': { order: 'desc' } }],
    query: { bool: { filter: filters } },
  };
  const res = await request<{
    hits?: { total?: { value?: number }; hits?: Array<{ _id: string; _source: Record<string, unknown> }> };
  }>(`${wazuhConfig.indexerUrl}/${WAZUH_INDEXES.alerts}/_search`, {
    method: 'POST',
    headers: {
      authorization: `Basic ${Buffer.from(`${wazuhConfig.indexerUser}:${wazuhConfig.indexerPassword}`).toString('base64')}`,
    },
    body,
    verifyTls: wazuhConfig.verifyTls,
  });
  const hits = res.data.hits;
  const alerts = (hits?.hits ?? []).map((h) => {
    const s = h._source;
    const rule = (s['rule'] as Record<string, unknown>) ?? {};
    const agent = (s['agent'] as Record<string, unknown>) ?? {};
    const mitre = (rule['mitre'] as { id?: string[] }) ?? {};
    return {
      id: h._id,
      timestamp: String(s['@timestamp'] ?? ''),
      ruleId: String(rule['id'] ?? ''),
      ruleLevel: Number(rule['level'] ?? 0),
      severity: mapSeverity(Number(rule['level'] ?? 0)),
      description: String(rule['description'] ?? ''),
      agentName: String(agent['name'] ?? ''),
      agentIp: String(agent['ip'] ?? ''),
      mitreIds: mitre.id ?? [],
    } satisfies WazuhAlert;
  });
  return { total: hits?.total?.value ?? alerts.length, alerts };
}

export interface ProbeResult {
  reachable: boolean;
  authenticated: boolean;
  detail: string;
  checkedAt: string;
}

/** Diagnostic honnête : ne lève pas, décrit ce qui répond (ou pas). */
export async function probe(): Promise<ProbeResult> {
  const checkedAt = new Date().toISOString();
  try {
    await authenticate();
  } catch (err) {
    return { reachable: false, authenticated: false, detail: (err as Error).message, checkedAt };
  }
  try {
    const raw = await apiGet<{ data?: { affected_items?: unknown[] } }>('/manager/info');
    return {
      reachable: true,
      authenticated: true,
      detail: `manager joignable, ${raw.data?.affected_items?.length ?? 0} entrée(s) /manager/info`,
      checkedAt,
    };
  } catch (err) {
    return { reachable: true, authenticated: true, detail: (err as Error).message, checkedAt };
  }
}

export function resetTokenCache(): void {
  tokenCache = null;
}
