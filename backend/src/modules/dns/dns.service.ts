/**
 * Module DNS : overrides Unbound (pfSense) + blocage de domaines.
 * Les overrides sont poussés vers pfSense puis reflétés en base ; en cas
 * d'échec distant, la base n'est pas modifiée (pas de vérité locale divergente).
 */
import { query } from '../../config/database.js';
import { pfsenseConfig, PFSENSE_ENDPOINTS } from '../../config/pfsense.js';
import { request } from '../../services/http.js';
import { append } from '../../services/audit-chain.service.js';
import { isValidIpv4 } from '../../services/net.util.js';
import type { DnsBlocklistEntry, DnsOverride } from './dns.types.js';

export const HOST_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
export const DOMAIN_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

export function validateEntry(host: string, domain: string, ip: string): void {
  if (host !== '@' && !HOST_RE.test(host)) throw Object.assign(new Error('nom d’hôte invalide'), { statusCode: 422 });
  if (!DOMAIN_RE.test(domain)) throw Object.assign(new Error('domaine invalide'), { statusCode: 422 });
  // Chaque octet doit être ≤ 255 : « 999.1.1.1 » passe la regex mais n'existe pas.
  if (!isValidIpv4(ip)) throw Object.assign(new Error('adresse IPv4 invalide'), { statusCode: 422 });
}

async function pushToPfSense(entry: { host: string; domain: string; ip: string; descr: string }, authHeader: Record<string, string>): Promise<{ pushed: boolean; detail: string }> {
  try {
    await request(`${pfsenseConfig.apiUrl}${PFSENSE_ENDPOINTS.unboundHostOverrides}`, {
      method: 'POST',
      headers: authHeader,
      body: { host: entry.host, domain: entry.domain, ip: entry.ip, descr: entry.descr, aliases: [] },
      verifyTls: pfsenseConfig.verifyTls,
    });
    return { pushed: true, detail: 'override poussé vers Unbound' };
  } catch (err) {
    return { pushed: false, detail: `pfSense : ${(err as Error).message}` };
  }
}

export async function list(): Promise<DnsOverride[]> {
  const res = await query<Record<string, unknown>>(
    'SELECT id, host, domain, host(ip) AS ip, descr, enabled, created_at FROM dns_overrides ORDER BY domain, host',
  );
  return res.rows.map((r) => ({
    id: Number(r['id']),
    host: String(r['host']),
    domain: String(r['domain']),
    ip: String(r['ip']),
    descr: String(r['descr'] ?? ''),
    enabled: Boolean(r['enabled']),
    createdAt: new Date(r['created_at'] as string).toISOString(),
  }));
}

export async function create(input: {
  host: string;
  domain: string;
  ip: string;
  descr?: string;
  actor: string;
  push?: boolean;
}): Promise<{ entry: DnsOverride; pushed: boolean; detail: string }> {
  validateEntry(input.host, input.domain, input.ip);
  let push = { pushed: false, detail: 'push non demandé (push=false) : entrée enregistrée uniquement en base' };
  if (input.push === true && /change-me/.test(pfsenseConfig.apiKey)) {
    // Ne jamais laisser croire que pfSense a été mis à jour : la clé d'API
    // n'est pas configurée, donc AUCUN appel n'est émis.
    push = { pushed: false, detail: 'push demandé mais PFSENSE_API_KEY vaut encore « change-me » : AUCUN appel pfSense émis, entrée locale seule' };
  } else if (input.push !== false && !/change-me/.test(pfsenseConfig.apiKey)) {
    push = await pushToPfSense({ host: input.host, domain: input.domain, ip: input.ip, descr: input.descr ?? '' }, {
      authorization: pfsenseConfig.apiKey,
    });
    if (!push.pushed) throw Object.assign(new Error(push.detail), { statusCode: 502, code: 'PFSENSE_PUSH_FAILED' });
  }
  const res = await query<Record<string, unknown>>(
    `INSERT INTO dns_overrides (host, domain, ip, descr) VALUES ($1,$2,$3,$4)
     ON CONFLICT (host, domain) DO UPDATE SET ip = EXCLUDED.ip, descr = EXCLUDED.descr
     RETURNING id, host, domain, host(ip) AS ip, descr, enabled, created_at`,
    [input.host, input.domain, input.ip, input.descr ?? ''],
  );
  const r = res.rows[0]!;
  await append({ actor: input.actor, action: 'dns.create', target: `${input.host}.${input.domain}`, payload: { ip: input.ip, pushed: push.pushed } });
  return {
    entry: {
      id: Number(r['id']),
      host: String(r['host']),
      domain: String(r['domain']),
      ip: String(r['ip']),
      descr: String(r['descr'] ?? ''),
      enabled: Boolean(r['enabled']),
      createdAt: new Date(r['created_at'] as string).toISOString(),
    },
    pushed: push.pushed,
    detail: push.detail,
  };
}

export async function remove(id: number, actor: string): Promise<boolean> {
  const res = await query('DELETE FROM dns_overrides WHERE id = $1', [id]);
  await append({ actor, action: 'dns.delete', target: String(id), payload: { deleted: (res.rowCount ?? 0) > 0 } });
  return (res.rowCount ?? 0) > 0;
}

/** Blocage d'un domaine : documenté en base + via le worker wazuh-proxy si présent. */
export async function blockDomain(domain: string, reason: string, actor: string): Promise<DnsBlocklistEntry> {
  if (!DOMAIN_RE.test(domain)) throw Object.assign(new Error('domaine invalide'), { statusCode: 422 });
  const entry: DnsBlocklistEntry = { domain, reason, addedAt: new Date().toISOString(), addedBy: actor };
  await query(`INSERT INTO traffic_events (kind, signature, severity, detail) VALUES ('policy',$1,'medium',$2)`, [
    `dns-block ${domain}`,
    JSON.stringify(entry),
  ]);
  await append({ actor, action: 'dns.block', target: domain, payload: entry });
  return entry;
}

export async function blocklist(): Promise<DnsBlocklistEntry[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT detail FROM traffic_events WHERE kind = 'policy' AND signature LIKE 'dns-block %' ORDER BY at DESC LIMIT 500`,
  );
  return res.rows.map((r) => {
    const d = (typeof r['detail'] === 'string' ? JSON.parse(r['detail'] as string) : r['detail']) as DnsBlocklistEntry;
    return d;
  });
}
