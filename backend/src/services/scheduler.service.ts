/**
 * Ordonnanceur interne minimal (pas de dépendance) utilisé pour :
 *  - le chien de garde des rollbacks pfSense (isolation non annulée)
 *  - la vérification périodique de la chaîne d'audit (ancre)
 *  - les fenêtres de déploiement OTA
 *
 * Chaque exécution est tracée dans `job_runs`, ce qui rend l'ordonnanceur
 * observable sans Prometheus.
 */
import { query } from '../config/database.js';
import { childLogger } from './logger.js';

const log = childLogger('scheduler');

export interface Job {
  name: string;
  everyMs: number;
  run: () => Promise<unknown>;
  running: boolean;
  timer: NodeJS.Timeout | null;
  lastRunAt: string | null;
  lastError: string | null;
}

const jobs = new Map<string, Job>();

export function registerJob(name: string, everyMs: number, run: () => Promise<unknown>): Job {
  const job: Job = { name, everyMs, run, running: false, timer: null, lastRunAt: null, lastError: null };
  jobs.set(name, job);
  return job;
}

async function execute(job: Job): Promise<void> {
  if (job.running) {
    log.warn('job déjà en cours, on saute ce tour', { job: job.name });
    return;
  }
  job.running = true;
  const started = Date.now();
  try {
    const result = await job.run();
    job.lastError = null;
    await query(
      `INSERT INTO job_runs (job_name, started_at, duration_ms, status, detail)
       VALUES ($1, to_timestamp($2/1000.0), $3, 'ok', $4)`,
      [job.name, started, Date.now() - started, JSON.stringify(result ?? {})],
    ).catch(() => undefined);
  } catch (err) {
    job.lastError = (err as Error).message;
    log.error('job en échec', { job: job.name, error: job.lastError });
    await query(
      `INSERT INTO job_runs (job_name, started_at, duration_ms, status, detail)
       VALUES ($1, to_timestamp($2/1000.0), $3, 'error', $4)`,
      [job.name, started, Date.now() - started, JSON.stringify({ error: job.lastError })],
    ).catch(() => undefined);
  } finally {
    job.running = false;
    job.lastRunAt = new Date().toISOString();
  }
}

export function start(): void {
  for (const job of jobs.values()) {
    if (job.timer) continue;
    job.timer = setInterval(() => void execute(job), job.everyMs);
    job.timer.unref();
    log.info('job planifié', { job: job.name, everyMs: job.everyMs });
  }
}

export function stop(): void {
  for (const job of jobs.values()) {
    if (job.timer) clearInterval(job.timer);
    job.timer = null;
  }
}

export async function runNow(name: string): Promise<{ job: string; ok: boolean; error?: string }> {
  const job = jobs.get(name);
  if (!job) return { job: name, ok: false, error: 'job inconnu' };
  await execute(job);
  return { job: name, ok: job.lastError === null, ...(job.lastError ? { error: job.lastError } : {}) };
}

export function status(): Array<Pick<Job, 'name' | 'everyMs' | 'lastRunAt' | 'lastError' | 'running'>> {
  return [...jobs.values()].map(({ name, everyMs, lastRunAt, lastError, running }) => ({
    name,
    everyMs,
    lastRunAt,
    lastError,
    running,
  }));
}
