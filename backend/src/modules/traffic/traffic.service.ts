/**
 * Module trafic : lecture pfSense, corrélation Suricata, isolation de poste.
 *
 * L'isolation est l'action la plus risquée de toute la plateforme :
 *  - elle exige une justification écrite ;
 *  - elle est dry-run par défaut ;
 *  - elle est bornée dans le temps (rollback automatique par l'ordonnanceur) ;
 *  - elle produit un jeton de rollback consultable et actionnable.
 */
import { query } from '../../config/database.js';
import { pfsenseConfig } from '../../config/pfsense.js';
import { listStates, listSuricataAlerts, isolateHost, rollback, pendingRollbacks, listAliases } from '../../services/pfsense.client.js';
import { append } from '../../services/audit-chain.service.js';
import { publish } from '../../services/notification.service.js';
import { childLogger } from '../../services/logger.js';
import type { IsolationRequest, TrafficSummary } from './traffic.types.js';

const log = childLogger('traffic');

export async function summary(): Promise<TrafficSummary> {
  const generatedAt = new Date().toISOString();
  let states: Awaited<ReturnType<typeof listStates>> = [];
  let alerts: Awaited<ReturnType<typeof listSuricataAlerts>> = [];
  let reachable = false;
  let detail = '';
  try {
    states = await listStates(200);
    alerts = await listSuricataAlerts(200);
    reachable = true;
    detail = `pfSense ${pfsenseConfig.apiUrl} — ${states.length} états, ${alerts.length} alertes Suricata`;
  } catch (err) {
    detail = `pfSense injoignable : ${(err as Error).message}`;
    // Repli sur l'historique local pour ne pas afficher un écran vide.
    const local = await query<Record<string, unknown>>(
      `SELECT at, signature, severity, src_ip FROM traffic_events ORDER BY at DESC LIMIT 200`,
    );
    alerts = local.rows.map((r) => ({
      timestamp: new Date(r['at'] as string).toISOString(),
      signature: String(r['signature'] ?? ''),
      severity: Number(r['severity'] ?? 0),
      srcIp: String(r['src_ip'] ?? ''),
      destIp: '',
      proto: '',
    }));
  }

  const talkers = new Map<string, number>();
  for (const s of states) talkers.set(s.source, (talkers.get(s.source) ?? 0) + s.bytesOut);
  const topTalkers = [...talkers.entries()]
    .map(([ip, bytes]) => ({ ip, bytes }))
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 10);

  const bySig = new Map<string, number>();
  for (const a of alerts) bySig.set(a.signature, (bySig.get(a.signature) ?? 0) + 1);
  const bySignature = [...bySig.entries()]
    .map(([signature, count]) => ({ signature, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  const iso = await query<Record<string, unknown>>(
    `SELECT id, host(ip) AS ip, expires_at, dry_run, requested_by FROM isolation_tokens
      WHERE rolled_back_at IS NULL ORDER BY created_at DESC LIMIT 20`,
  );

  return {
    generatedAt,
    pfReachable: reachable,
    detail,
    states: states.length,
    topTalkers,
    suricata: { total: alerts.length, critical: alerts.filter((a) => a.severity >= 1 && a.severity <= 2).length, bySignature },
    isolations: iso.rows.map((r) => ({
      id: String(r['id']),
      ip: String(r['ip']),
      expiresAt: new Date(r['expires_at'] as string).toISOString(),
      dryRun: Boolean(r['dry_run']),
      requestedBy: String(r['requested_by']),
    })),
  };
}

export async function isolate(req: IsolationRequest, actor: string): Promise<Record<string, unknown>> {
  if (req.justification.trim().length < 15) {
    throw Object.assign(new Error('justification trop courte (15 caractères minimum) — exigence d’audit'), { statusCode: 422 });
  }
  const result = await isolateHost(req.ip, { seconds: req.seconds, dryRun: req.dryRun !== false, actor });
  await query(
    `INSERT INTO isolation_tokens (id, ip, requested_by, expires_at, dry_run, detail)
     VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING`,
    [result.id, req.ip, actor, result.expiresAt, result.dryRun, JSON.stringify({ justification: req.justification, log: result.log })],
  );
  await query(`INSERT INTO traffic_events (kind, src_ip, signature, severity, detail) VALUES ('isolation',$1,$2,'high',$3)`, [
    req.ip,
    `isolation ${result.dryRun ? 'dry-run' : 'réelle'}`,
    JSON.stringify({ token: result.id, justification: req.justification }),
  ]);
  await append({ actor, action: 'traffic.isolate', target: req.ip, payload: { token: result.id, dryRun: result.dryRun } });
  await publish({
    severity: result.dryRun ? 'info' : 'critical',
    title: `${result.dryRun ? 'Simulation d’' : ''}isolation de ${req.ip}`,
    body: `Jeton ${result.id} — rollback automatique à ${result.expiresAt}. Justification : ${req.justification}`,
    target: req.ip,
  });
  return { ...result } as unknown as Record<string, unknown>;
}

export async function undo(tokenId: string, actor: string): Promise<{ ok: boolean; steps: string[] }> {
  const result = await rollback(tokenId, actor);
  if (result.ok) {
    await query('UPDATE isolation_tokens SET rolled_back_at = now() WHERE id = $1', [tokenId]);
  }
  await append({ actor, action: 'traffic.rollback', target: tokenId, payload: result });
  return result;
}

export async function pending(): Promise<Array<Record<string, unknown>>> {
  return pendingRollbacks().map((r) => ({ ...r, source: 'memory' }));
}

/** Chien de garde : annule les isolations arrivées à échéance. */
export async function expireDueIsolations(): Promise<{ expired: number; details: string[] }> {
  const due = pendingRollbacks().filter((r) => Date.parse(r.expiresAt) <= Date.now());
  const details: string[] = [];
  for (const token of due) {
    const res = await undo(token.id, 'scheduler');
    details.push(`${token.id} (${token.actions.join(', ')}) — ${res.ok ? 'annulé' : 'ÉCHEC'}`);
    if (!res.ok) {
      await publish({
        severity: 'critical',
        title: `Rollback d’isolation en échec : ${token.id}`,
        body: res.steps.join('\n'),
      });
    }
  }
  if (due.length > 0) log.warn('isolations expirées traitées', { count: due.length });
  return { expired: due.length, details };
}

export async function aliases(): Promise<Array<{ name: string; address: string }>> {
  const all = await listAliases();
  return all.map((a) => ({ name: a.name, address: a.address }));
}
