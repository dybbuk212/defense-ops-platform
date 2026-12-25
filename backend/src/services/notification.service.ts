/** Notifications internes (table `notifications`) + webhook optionnel. */
import { query } from '../config/database.js';
import { childLogger } from './logger.js';
import { request } from './http.js';

const log = childLogger('notify');

export type Severity = 'info' | 'warning' | 'critical';

export interface Notification {
  id: number;
  at: string;
  severity: Severity;
  title: string;
  body: string;
  target: string | null;
  acknowledged: boolean;
}

export async function publish(n: {
  severity: Severity;
  title: string;
  body?: string;
  target?: string | null;
}): Promise<Notification> {
  const res = await query<Notification>(
    `INSERT INTO notifications (severity, title, body, target)
     VALUES ($1,$2,$3,$4)
     RETURNING id, at, severity, title, body, target, acknowledged`,
    [n.severity, n.title, n.body ?? '', n.target ?? null],
  );
  const created = res.rows[0]!;
  const hook = process.env['NOTIFY_WEBHOOK_URL'];
  if (hook) {
    // Meilleur effort : un webhook indisponible ne bloque pas l'appelant.
    request(hook, { method: 'POST', body: created, timeoutMs: 5_000 }).catch((err: Error) =>
      log.warn('webhook en échec', { error: err.message }),
    );
  }
  return created;
}

export async function list(limit = 50, onlyUnacknowledged = false): Promise<Notification[]> {
  const res = await query<Notification>(
    `SELECT id, at, severity, title, body, target, acknowledged
       FROM notifications ${onlyUnacknowledged ? 'WHERE acknowledged = false' : ''}
      ORDER BY at DESC LIMIT $1`,
    [limit],
  );
  return res.rows;
}

export async function acknowledge(id: number, actor: string): Promise<Notification | null> {
  const res = await query<Notification>(
    `UPDATE notifications SET acknowledged = true, acknowledged_by = $2, acknowledged_at = now()
      WHERE id = $1
      RETURNING id, at, severity, title, body, target, acknowledged`,
    [id, actor],
  );
  return res.rows[0] ?? null;
}
