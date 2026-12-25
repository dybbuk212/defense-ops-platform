/**
 * Module agents : inventaire de flotte.
 *
 * Deux sources :
 *  1. `agents` (cache local alimenté par la synchronisation Wazuh)
 *  2. l'API Wazuh en direct (si joignable)
 * La réponse indique toujours laquelle a servi — jamais un mélange silencieux.
 */
import { query } from '../../config/database.js';
import { listAgents as wazuhAgents, probe, restartAgent } from '../../services/wazuh.client.js';
import { append } from '../../services/audit-chain.service.js';
import { publish } from '../../services/notification.service.js';
import type { AgentFleetSummary, AgentView } from './agents.types.js';

const MIN_WAZUH_VERSION = '4.7.0';

export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map(Number);
  const pb = b.replace(/^v/, '').split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  return 0;
}

export async function syncFromWazuh(actor: string): Promise<{ synced: number; source: 'wazuh' }> {
  const agents = await wazuhAgents(1000);
  for (const a of agents) {
    await query(
      `INSERT INTO agents (id, hostname, ip, os_name, os_version, wazuh_version, status, group_name, last_keepalive, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
       ON CONFLICT (id) DO UPDATE SET
         hostname = EXCLUDED.hostname, ip = EXCLUDED.ip, os_name = EXCLUDED.os_name,
         os_version = EXCLUDED.os_version, wazuh_version = EXCLUDED.wazuh_version,
         status = EXCLUDED.status, group_name = EXCLUDED.group_name,
         last_keepalive = EXCLUDED.last_keepalive, updated_at = now()`,
      [
        a.id,
        a.name,
        a.ip || null,
        a.os.name ?? null,
        a.os.version ?? null,
        a.version || null,
        a.status,
        a.group,
        a.lastKeepAlive ? new Date(a.lastKeepAlive) : null,
      ],
    );
  }
  await append({ actor, action: 'agents.sync', payload: { count: agents.length } });
  return { synced: agents.length, source: 'wazuh' };
}

export async function list(): Promise<{ source: 'db'; agents: AgentView[] }> {
  const res = await query<Record<string, unknown>>(
    `SELECT id, hostname, ip, os_name, os_version, wazuh_version, status, group_name, sysmon, last_keepalive, updated_at
       FROM agents ORDER BY status, hostname`,
  );
  const agents = res.rows.map((r) => ({
    id: String(r['id']),
    hostname: String(r['hostname']),
    ip: r['ip'] ? String(r['ip']) : null,
    osName: (r['os_name'] as string) ?? null,
    osVersion: (r['os_version'] as string) ?? null,
    wazuhVersion: (r['wazuh_version'] as string) ?? null,
    status: (r['status'] as AgentView['status']) ?? 'unknown',
    groups: (r['group_name'] as string[]) ?? [],
    sysmon: Boolean(r['sysmon']),
    lastKeepalive: r['last_keepalive'] ? new Date(r['last_keepalive'] as string).toISOString() : null,
    staleSinceSync: r['updated_at'] ? Date.now() - Date.parse(String(r['updated_at'])) > 86_400_000 : true,
  }));
  return { source: 'db', agents };
}

export async function fleetSummary(): Promise<AgentFleetSummary> {
  const { agents } = await list();
  const probeResult = await probe();
  return {
    total: agents.length,
    active: agents.filter((a) => a.status === 'active').length,
    disconnected: agents.filter((a) => a.status === 'disconnected' || a.status === 'never_connected').length,
    outdated: agents.filter((a) => a.wazuhVersion && compareVersions(a.wazuhVersion, MIN_WAZUH_VERSION) < 0).length,
    sysmonMissing: agents.filter((a) => !a.sysmon).length,
    wazuhReachable: probeResult.reachable && probeResult.authenticated,
    detail: probeResult.detail,
  };
}

export async function restart(agentId: string, actor: string): Promise<{ requested: boolean; message: string }> {
  const result = await restartAgent(agentId);
  await append({ actor, action: 'agents.restart', target: agentId, payload: result });
  if (!result.requested) {
    await publish({
      severity: 'warning',
      title: `Redémarrage de l’agent ${agentId} non confirmé`,
      body: result.message,
      target: agentId,
    });
  }
  return result;
}

/** Marque un agent comme équipé de Sysmon après vérification côté poste. */
export async function setSysmon(agentId: string, installed: boolean, actor: string): Promise<void> {
  await query('UPDATE agents SET sysmon = $2, updated_at = now() WHERE id = $1', [agentId, installed]);
  await append({ actor, action: 'agents.sysmon', target: agentId, payload: { installed } });
}
