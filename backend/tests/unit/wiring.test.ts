/**
 * Câblage données réelles : parseur eve.json + collecteur incrémental,
 * agrégats SOC (bucketisation/comptage), charge utile IRIS,
 * normalisation des alertes Wazuh (client indexer).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, appendFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createEveCollector, normalizeWazuhClientAlert, parseEveLines } from '../../src/modules/webhooks/collectors.js';
import { buildIrisCasePayload } from '../../src/modules/webhooks/sync.service.js';
import { bucketByDay, countBy } from '../../src/modules/soc/soc.service.js';
import type { Incident } from '../../src/modules/incidents/incidents.types.js';

const eveAlert = JSON.stringify({
  timestamp: '2026-12-28T10:00:00.000Z', event_type: 'alert', src_ip: '10.0.0.5', dest_ip: '10.0.0.9', proto: 'TCP',
  alert: { signature: 'ET C2 Beacon', severity: 1, category: 'C2' },
});
const eveFlow = JSON.stringify({ timestamp: '2026-12-28T10:00:01.000Z', event_type: 'flow', src_ip: '10.0.0.5' });

test('parseEveLines : seules les alertes valides sont retenues', () => {
  const alerts = parseEveLines(`${eveAlert}\n${eveFlow}\n{ligne tronquée\n\n`);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0]!.severity, 'critical');
  assert.equal(alerts[0]!.host, '10.0.0.9');
});

test('collecteur eve.json : offset incrémental, lignes partielles ignorées puis relues', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'eve-'));
  const path = join(dir, 'eve.json');
  await writeFile(path, `${eveAlert}\n{"event_type":"alert","alert":{"sign`);
  const seen: string[] = [];
  const collector = createEveCollector(path, async (a) => { seen.push(a.title); });
  const first = await collector.pollOnce();
  assert.equal(first.ingested, 1);
  const second = await collector.pollOnce();
  assert.equal(second.ingested, 0); // rien de nouveau, pas de doublon
  await appendFile(path, `ature":"Suite","severity":2}}\n`);
  const third = await collector.pollOnce();
  assert.equal(third.ingested, 1);
  assert.equal(seen.length, 2);
  assert.match(seen[1]!, /Suite/);
});

test('bucketByDay : fenêtre 30 jours à zéro, comptage par jour UTC', () => {
  const now = new Date('2026-12-28T12:00:00Z');
  const buckets = bucketByDay(['2026-12-28T01:00:00Z', '2026-12-28T23:00:00Z', '2026-12-01T00:00:00Z', '2025-01-01T00:00:00Z'], 30, now);
  assert.equal(buckets.length, 30);
  assert.equal(buckets[29]!.date, '2026-12-28');
  assert.equal(buckets[29]!.count, 2);
  assert.equal(buckets[2]!.date, '2026-12-01');
  assert.equal(buckets[2]!.count, 1);
  assert.equal(buckets.reduce((n, b) => n + b.count, 0), 3); // 2025 hors fenêtre
});

test('countBy : tri décroissant, valeurs nulles ignorées, limite appliquée', () => {
  const rows = [{ h: 'a' }, { h: 'b' }, { h: 'a' }, { h: null }, { h: 'a' }, { h: 'b' }, { h: 'c' }];
  assert.deepEqual(countBy(rows, (r) => r.h, 2), [
    { name: 'a', value: 3 },
    { name: 'b', value: 2 },
  ]);
});

test('charge utile IRIS : sévérité capitalisée, nom de cas horodaté par id', () => {
  const incident = {
    id: 'INC-2026-0042', title: 'Suricata : ET C2 Beacon', severity: 'critical', status: 'open', phase: 'detection',
    host: '10.0.0.9', mitre: [], detectedAt: '2026-12-28T10:00:00.000Z', closedAt: null,
    owner: 'webhook:suricata', summary: 'signature=ET C2 Beacon', playbookId: null, slaDueAt: null,
  } as Incident;
  const payload = buildIrisCasePayload(incident);
  assert.equal(payload['case_severity'], 'Critical');
  assert.match(String(payload['case_name']), /^INC-2026-0042/);
  assert.equal(payload['case_opening_date'], '2026-12-28T10:00:00.000Z');
});

test('wazuh client : mapping niveau→sévérité et MITRE filtré', () => {
  const a = normalizeWazuhClientAlert({
    id: '1', timestamp: '2026-12-28T10:00:00.000Z', ruleId: '1002', ruleLevel: 9,
    severity: 'high', description: 'SSH brute force', agentName: 'POSTE-01', agentIp: '10.0.0.21',
    mitreIds: ['T1110.001', 'invalide'],
  } as never);
  assert.equal(a.severity, 'high');
  assert.deepEqual(a.mitre, ['T1110.001']);
  assert.match(a.title, /SSH brute force/);
});
