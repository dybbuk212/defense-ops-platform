/** Pool PostgreSQL partagé + helpers transactionnels. */
import pg from 'pg';
import { loadConfig } from './index.js';

const cfg = loadConfig();

export const pool = new pg.Pool({
  connectionString: cfg.DATABASE_URL,
  max: cfg.DB_POOL_MAX,
  ssl: cfg.PGSSL ? { rejectUnauthorized: true } : undefined,
  application_name: 'defensecompliance-api',
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

pool.on('error', (err) => {
  // Un client inactif qui meurt ne doit pas tuer le process.
  // eslint-disable-next-line no-console
  console.error('[pg] erreur sur un client inactif:', err.message);
});

export type Queryable = Pick<pg.PoolClient, 'query'>;

export async function query<T extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: unknown[] = [],
): Promise<pg.QueryResult<T>> {
  return pool.query<T>(text, params as never[]);
}

/** Exécute fn dans une transaction, rollback automatique en cas d'erreur. */
export async function withTransaction<T>(fn: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

export async function healthcheck(): Promise<{ ok: boolean; latencyMs: number; error?: string }> {
  const start = process.hrtime.bigint();
  try {
    await pool.query('SELECT 1');
    return { ok: true, latencyMs: Number(process.hrtime.bigint() - start) / 1e6 };
  } catch (err) {
    return { ok: false, latencyMs: -1, error: (err as Error).message };
  }
}

export async function closePool(): Promise<void> {
  await pool.end();
}
