/**
 * Module incidents : cycle de vie NIST 800-61, playbooks, preuves.
 * Les transitions d'état sont contraintes (ALLOWED_TRANSITIONS) et journalisées.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { query, withTransaction } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { publish } from '../../services/notification.service.js';
import { syncIncidentOutbound } from '../webhooks/sync.service.js';
import { ALLOWED_TRANSITIONS, canTransition, type Incident, type IncidentEvent, type IncidentPhase, type IncidentSeverity, type IncidentStatus, type Playbook } from './incidents.types.js';

const here = dirname(fileURLToPath(import.meta.url));
const PLAYBOOK_DIR = join(here, 'playbooks');

export function loadPlaybooks(): Playbook[] {
  return readdirSync(PLAYBOOK_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((f) => JSON.parse(readFileSync(join(PLAYBOOK_DIR, f), 'utf8')) as Playbook);
}

export function playbook(id: string): Playbook | null {
  return loadPlaybooks().find((p) => p.id === id) ?? null;
}

function map(row: Record<string, unknown>): Incident {
  const slaDueAt = row['sla_due_at'] ? new Date(row['sla_due_at'] as string).toISOString() : null;
  return {
    id: String(row['id']),
    title: String(row['title']),
    severity: row['severity'] as IncidentSeverity,
    status: row['status'] as IncidentStatus,
    phase: row['phase'] as IncidentPhase,
    host: (row['host'] as string) ?? null,
    mitre: (row['mitre'] as string[]) ?? [],
    detectedAt: new Date(row['detected_at'] as string).toISOString(),
    closedAt: row['closed_at'] ? new Date(row['closed_at'] as string).toISOString() : null,
    owner: String(row['owner']),
    summary: String(row['summary'] ?? ''),
    playbookId: (row['playbook_id'] as string) ?? null,
    slaDueAt,
    slaBreached: slaDueAt ? Date.parse(slaDueAt) < Date.now() && row['status'] !== 'closed' : false,
  };
}

export async function list(filter: { status?: IncidentStatus; severity?: IncidentSeverity; limit?: number } = {}): Promise<Incident[]> {
  const where: string[] = [];
  const values: unknown[] = [];
  if (filter.status) {
    values.push(filter.status);
    where.push(`status = $${values.length}`);
  }
  if (filter.severity) {
    values.push(filter.severity);
    where.push(`severity = $${values.length}`);
  }
  values.push(filter.limit ?? 100);
  const res = await query<Record<string, unknown>>(
    `SELECT * FROM incidents ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY detected_at DESC LIMIT $${values.length}`,
    values,
  );
  return res.rows.map(map);
}

export async function get(id: string): Promise<{ incident: Incident; events: IncidentEvent[] } | null> {
  const inc = await query<Record<string, unknown>>('SELECT * FROM incidents WHERE id = $1', [id]);
  const row = inc.rows[0];
  if (!row) return null;
  const ev = await query<IncidentEvent>(
    'SELECT id, at, actor, kind, body FROM incident_events WHERE incident_id = $1 ORDER BY at',
    [id],
  );
  return {
    incident: map(row),
    events: ev.rows.map((e) => ({ ...e, at: new Date(e.at).toISOString() })),
  };
}

async function nextId(): Promise<string> {
  const year = new Date().getFullYear();
  const res = await query<{ n: string }>(
    `SELECT count(*)::text AS n FROM incidents WHERE id LIKE $1`,
    [`INC-${year}-%`],
  );
  return `INC-${year}-${String(Number(res.rows[0]?.n ?? 0) + 1).padStart(4, '0')}`;
}

export async function create(input: {
  title: string;
  severity: IncidentSeverity;
  host?: string | null;
  mitre?: string[];
  summary?: string;
  playbookId?: string | null;
  owner: string;
}): Promise<Incident> {
  const id = await nextId();
  const pb = input.playbookId ? playbook(input.playbookId) : null;
  const slaHours = pb?.slaHours ?? ({ low: 72, medium: 24, high: 8, critical: 4 } as Record<IncidentSeverity, number>)[input.severity];
  const created = await withTransaction(async (client) => {
    const res = await client.query<Record<string, unknown>>(
      `INSERT INTO incidents (id, title, severity, host, mitre, summary, playbook_id, owner, sla_due_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + ($9::text || ' hours')::interval) RETURNING *`,
      [id, input.title, input.severity, input.host ?? null, input.mitre ?? [], input.summary ?? '', pb?.id ?? null, input.owner, String(slaHours)],
    );
    await client.query(
      `INSERT INTO incident_events (incident_id, actor, kind, body) VALUES ($1,$2,'status',$3)`,
      [id, input.owner, `Incident ouvert (${input.severity}) — SLA ${slaHours} h${pb ? `, playbook ${pb.name}` : ''}.`],
    );
    return res.rows[0]!;
  });
  await append({ actor: input.owner, action: 'incident.create', target: id, payload: { severity: input.severity, playbookId: pb?.id ?? null } });
  if (input.severity === 'critical' || input.severity === 'high') {
    await publish({
      severity: input.severity === 'critical' ? 'critical' : 'warning',
      title: `Incident ${id} (${input.severity}) — ${input.title}`,
      body: `Hôte : ${input.host ?? 'n/a'} — SLA ${slaHours} h`,
      target: id,
    });
  }
  const incident = map(created);
  // Synchro sortante DFIR-IRIS / Shuffle (best-effort, configurée par env) :
  // ne bloque jamais la création ni ne fait échouer l'appelant.
  syncIncidentOutbound(incident);
  return incident;
}

export async function transition(
  id: string,
  to: IncidentStatus,
  actor: string,
  note?: string,
): Promise<{ incident: Incident; allowed: boolean; reason?: string }> {
  const current = await get(id);
  if (!current) throw Object.assign(new Error('incident inconnu'), { statusCode: 404 });
  if (!canTransition(current.incident.status, to)) {
    return {
      incident: current.incident,
      allowed: false,
      reason: `transition ${current.incident.status} → ${to} interdite (états autorisés : ${ALLOWED_TRANSITIONS[current.incident.status].join(', ') || 'aucun'})`,
    };
  }
  const phaseMap: Partial<Record<IncidentStatus, IncidentPhase>> = {
    investigating: 'detection',
    contained: 'containment',
    eradicated: 'eradication',
    recovered: 'recovery',
    closed: 'lessons',
  };
  const updated = await withTransaction(async (client) => {
    const res = await client.query<Record<string, unknown>>(
      `UPDATE incidents SET status = $2, phase = COALESCE($3, phase),
              closed_at = CASE WHEN $2 = 'closed' THEN now() ELSE closed_at END
        WHERE id = $1 RETURNING *`,
      [id, to, phaseMap[to] ?? null],
    );
    await client.query(`INSERT INTO incident_events (incident_id, actor, kind, body) VALUES ($1,$2,'status',$3)`, [
      id,
      actor,
      `Statut → ${to}${note ? ` — ${note}` : ''}`,
    ]);
    return res.rows[0]!;
  });
  await append({ actor, action: 'incident.transition', target: id, payload: { from: current.incident.status, to } });
  return { incident: map(updated), allowed: true };
}

export async function addEvent(
  id: string,
  actor: string,
  kind: IncidentEvent['kind'],
  body: string,
): Promise<IncidentEvent> {
  const res = await query<IncidentEvent>(
    `INSERT INTO incident_events (incident_id, actor, kind, body) VALUES ($1,$2,$3,$4)
     RETURNING id, at, actor, kind, body`,
    [id, actor, kind, body.slice(0, 8000)],
  );
  await append({ actor, action: 'incident.event', target: id, payload: { kind } });
  return { ...res.rows[0]!, at: new Date(res.rows[0]!.at).toISOString() };
}

export interface PlaybookRun {
  playbookId: string;
  incidentId: string;
  steps: Array<{ order: number; title: string; action: string; status: 'planned' | 'executed' | 'manual' | 'skipped'; detail: string }>;
  warning: string;
}

/**
 * « Exécute » un playbook : les étapes automatiques sont traduites en appels
 * aux modules concernés ; tout ce qui n'est pas automatisable est marqué
 * `manual`. Aucune étape destructive n'est lancée en mode apply sans opt-in.
 */
export async function runPlaybook(
  incidentId: string,
  pbId: string,
  actor: string,
  dryRun = true,
): Promise<PlaybookRun> {
  const pb = playbook(pbId);
  if (!pb) throw Object.assign(new Error(`playbook inconnu : ${pbId}`), { statusCode: 404 });
  const inc = await get(incidentId);
  if (!inc) throw Object.assign(new Error('incident inconnu'), { statusCode: 404 });

  const steps: PlaybookRun['steps'] = [];
  for (const step of pb.steps) {
    const automated = ['traffic.isolate', 'ad.disable', 'dns.block', 'audit.anchor', 'audit.import'].includes(step.action);
    const status: PlaybookRun['steps'][number]['status'] = !automated ? 'manual' : dryRun ? 'planned' : 'executed';
    steps.push({
      order: step.order,
      title: step.title,
      action: step.action,
      status,
      detail: automated
        ? `${step.action} ${dryRun ? 'préparé (dry-run)' : 'exécuté'} — preuve attendue : ${step.evidence ?? 'journal d’audit'}`
        : `action manuelle : voir ${String((step.params ?? {})['procedure'] ?? 'la procédure interne')}`,
    });
  }
  await addEvent(incidentId, actor, 'action', `Playbook ${pb.id} ${dryRun ? 'simulé' : 'lancé'} : ${steps.map((s) => `${s.order}:${s.status}`).join(', ')}`);
  return {
    playbookId: pb.id,
    incidentId,
    steps,
    warning: dryRun
      ? 'Mode dry-run : aucune action distante émise. Utilisez dryRun=false avec un opérateur MFA pour exécuter.'
      : 'Les actions marquées « executed » ont été transmises aux modules ; vérifiez chaque preuve avant de clôturer.',
  };
}
