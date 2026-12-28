/**
 * Agrégation SOC temps réel depuis les tables existantes
 * (incidents, traffic_events, agents, poam) — aucun stockage parallèle.
 * Les helpers purs (bucketisation/comptage) sont testés unitairement ;
 * la forme du payload épouse celle des widgets des dashboards redesign
 * pour préparer la bascule des vues sur données réelles.
 */
import { query } from '../../config/database.js';
import { overview } from '../audit/audit.service.js';
import { list as listIncidents } from '../incidents/incidents.service.js';
import type { SocCount, SocSummary } from './soc.types.js';

export function countBy<T>(rows: T[], key: (row: T) => string | null | undefined, limit = 10): SocCount[] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const name = key(row)?.trim();
    if (!name) continue;
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value || a.name.localeCompare(b.name))
    .slice(0, limit);
}

/** Regroupe des horodatages par jour UTC sur les N derniers jours (zéro-remplissage). */
export function bucketByDay(
  stamps: Array<string | Date>,
  days = 30,
  now = new Date(),
): Array<{ date: string; count: number }> {
  const buckets = new Map<string, number>();
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(now);
    d.setUTCDate(d.getUTCDate() - i);
    buckets.set(d.toISOString().slice(0, 10), 0);
  }
  for (const s of stamps) {
    const day = new Date(s).toISOString().slice(0, 10);
    if (buckets.has(day)) buckets.set(day, (buckets.get(day) ?? 0) + 1);
  }
  return [...buckets.entries()].map(([date, count]) => ({ date, count }));
}

export async function socSummary(): Promise<SocSummary> {
  const now = new Date();
  const [ov, incidents, traffic, poam] = await Promise.all([
    overview(),
    listIncidents({ limit: 500 }),
    query<Record<string, unknown>>(
      `SELECT at, signature, severity, src_ip FROM traffic_events WHERE at > now() - interval '30 days' ORDER BY at DESC LIMIT 5000`,
    ),
    query<Record<string, unknown>>(
      `SELECT severity, status FROM poam_items WHERE status NOT IN ('Closed','Mitigated')`,
    ),
  ]);

  const incidentDays = bucketByDay(incidents.map((i) => i.detectedAt), 30, now);
  const trafficDays = bucketByDay(traffic.rows.map((r) => String(r['at'])), 30, now);
  const alarmsByDay = incidentDays.map((d, idx) => ({
    date: d.date,
    incidents: d.count,
    traffic: trafficDays[idx]?.count ?? 0,
  }));

  const dayAgo = now.getTime() - 24 * 3600_000;
  const incidents24h = incidents.filter((i) => new Date(i.detectedAt).getTime() >= dayAgo).length;
  const traffic24h = traffic.rows.filter((r) => new Date(String(r['at'])).getTime() >= dayAgo);
  const hosts = countBy(incidents, (i) => i.host, 10);

  return {
    generatedAt: now.toISOString(),
    totals: {
      incidentsOpen: incidents.filter((i) => i.status === 'open' || i.status === 'investigating').length,
      incidents24h,
      trafficEvents24h: traffic24h.length,
      suricataCritical24h: traffic24h.filter((r) => Number(r['severity'] ?? 9) <= 1).length,
      agentsActive: ov.agents.active,
      agentsDisconnected: ov.agents.disconnected,
      poamOpen: ov.poam.open,
      poamOverdue: ov.poam.overdue,
      conformityScore: ov.score.conformityScore,
    },
    alarmsByDay,
    topAlarms: countBy(incidents, (i) => i.title, 10),
    classification: countBy(incidents, (i) => i.severity, 10),
    mitreTechniques: countBy(incidents.flatMap((i) => i.mitre.map((m) => ({ m }))), (r) => r.m, 10),
    originUsers: countBy(incidents, (i) => i.owner, 10),
    originHosts: hosts,
    impactedHosts: hosts,
    topApplications: countBy(traffic.rows, (r) => String(r['signature'] ?? ''), 10),
    logSources: [
      { name: 'Suricata (eve.json)', value: traffic.rows.length },
      { name: 'Wazuh', value: incidents.filter((i) => i.owner === 'webhook:wazuh').length },
      { name: 'Velociraptor', value: incidents.filter((i) => i.owner === 'webhook:velociraptor').length },
      { name: 'API / manuel', value: incidents.filter((i) => !i.owner.startsWith('webhook:')).length },
    ].filter((s) => s.value > 0),
    entities: [...hosts, ...countBy(incidents, (i) => i.owner, 10)],
    riskBySeverity: countBy(poam.rows, (r) => String(r['severity'] ?? ''), 10),
    recentIncidents: incidents.slice(0, 8) as unknown as Array<Record<string, unknown>>,
  };
}
