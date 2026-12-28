/**
 * Migrateur maison (aucune dépendance) :
 *   node dist/database/migrate.js up|down|seed|status
 *
 * - `up`    applique les migrations non encore appliquées, dans l'ordre
 * - `down`  annule la dernière migration (les fichiers SQL fournissent un bloc DOWN)
 * - `seed`  charge seeds/*.sql puis crée l'admin initial depuis ADMIN_EMAIL/ADMIN_PASSWORD
 * - `status` affiche l'état sans rien modifier
 */
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import bcrypt from 'bcryptjs';
import { pool, query } from '../config/database.js';
import { loadConfig } from '../config/index.js';

const here = dirname(fileURLToPath(import.meta.url));
// En dev (tsx) comme en build (dist), les .sql restent à côté du code compilé.
const MIGRATIONS_DIR = join(here, 'migrations');
const SEEDS_DIR = join(here, 'seeds');

const cfg = loadConfig();

function checksum(text: string): string {
  return createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function migrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();
}

async function ensureTable(): Promise<void> {
  await query(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), checksum text NOT NULL)`);
}

async function applied(): Promise<Map<string, string>> {
  const res = await query<{ version: string; checksum: string }>('SELECT version, checksum FROM schema_migrations');
  return new Map(res.rows.map((r) => [r.version, r.checksum]));
}

/** Extrait le bloc `-- DOWN` d'un fichier de migration (s'il existe). */
function downBlock(sql: string): string | null {
  const idx = sql.indexOf('-- DOWN');
  return idx === -1 ? null : sql.slice(idx);
}

export async function up(): Promise<string[]> {
  await ensureTable();
  const done = await applied();
  const log: string[] = [];
  for (const file of migrationFiles()) {
    if (done.has(file)) continue;
    const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
    // `up` n'exécute que la partie avant le marqueur `-- DOWN` (le bloc
    // d'annulation ne doit pas être appliqué immédiatement après la création).
    const downIdx = sql.indexOf('-- DOWN');
    const executable = downIdx === -1 ? sql : sql.slice(0, downIdx);
    process.stdout.write(`→ ${file} … `);
    await query(executable);
    await query('INSERT INTO schema_migrations (version, checksum) VALUES ($1,$2)', [file, checksum(sql)]);
    log.push(file);
    process.stdout.write('OK\n');
  }
  if (log.length === 0) process.stdout.write('Rien à appliquer.\n');
  return log;
}

export async function down(): Promise<string | null> {
  await ensureTable();
  const done = await applied();
  const last = [...done.keys()].sort().at(-1);
  if (!last) {
    process.stdout.write('Aucune migration appliquée.\n');
    return null;
  }
  const sql = readFileSync(join(MIGRATIONS_DIR, last), 'utf8');
  const block = downBlock(sql);
  if (!block) {
    throw new Error(`${last} ne contient pas de bloc « -- DOWN » : annulation manuelle requise.`);
  }
  process.stdout.write(`↓ ${last} … `);
  await query(block.replace('-- DOWN', ''));
  await query('DELETE FROM schema_migrations WHERE version = $1', [last]);
  process.stdout.write('OK\n');
  return last;
}

async function createAdminIfNeeded(): Promise<string | null> {
  const email = process.env['ADMIN_EMAIL'];
  const password = process.env['ADMIN_PASSWORD'];
  if (!email || !password) {
    process.stdout.write('ADMIN_EMAIL/ADMIN_PASSWORD absents : aucun administrateur créé.\n');
    return null;
  }
  if (password.length < 12) throw new Error('ADMIN_PASSWORD doit faire au moins 12 caractères');
  const exists = await query<{ id: number }>('SELECT id FROM users WHERE email = $1', [email]);
  if (exists.rowCount && exists.rowCount > 0) {
    process.stdout.write(`Administrateur ${email} déjà présent.\n`);
    return null;
  }
  const hash = await bcrypt.hash(password, cfg.BCRYPT_ROUNDS);
  await query(
    `INSERT INTO users (email, display_name, role, password_hash) VALUES ($1,$2,'admin',$3)`,
    [email, process.env['ADMIN_NAME'] ?? 'Administrateur', hash],
  );
  process.stdout.write(`Administrateur ${email} créé (MFA non activé — à activer à la 1re connexion).\n`);
  return email;
}

export async function seed(): Promise<void> {
  await ensureTable();
  const files = readdirSync(SEEDS_DIR).filter((f) => f.endsWith('.sql')).sort();
  for (const file of files) {
    process.stdout.write(`→ seed ${file} … `);
    await query(readFileSync(join(SEEDS_DIR, file), 'utf8'));
    process.stdout.write('OK\n');
  }
  await createAdminIfNeeded();
}

async function status(): Promise<void> {
  await ensureTable();
  const done = await applied();
  for (const file of migrationFiles()) {
    const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
    const state = done.has(file) ? `appliquée (${done.get(file)})` : 'en attente';
    const drift = done.has(file) && done.get(file) !== checksum(sql) ? ' ⚠ CHECKSUM DIFFÉRENT' : '';
    process.stdout.write(`${file.padEnd(24)} ${state}${drift}\n`);
  }
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? 'up';
  try {
    if (cmd === 'up') await up();
    else if (cmd === 'down') await down();
    else if (cmd === 'seed') await seed();
    else if (cmd === 'status') await status();
    else {
      process.stdout.write('usage: migrate.ts up|down|seed|status\n');
      process.exitCode = 2;
    }
  } finally {
    await pool.end();
  }
}

// N'exécute main() que si le fichier est lancé directement.
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/^.*?(src|dist)/, '$1'))) {
  void main().catch((err: Error) => {
    process.stderr.write(`ÉCHEC : ${err.message}\n`);
    process.exitCode = 1;
  });
}
