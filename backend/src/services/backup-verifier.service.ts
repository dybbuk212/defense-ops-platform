/**
 * Vérification quotidienne des sauvegardes PostgreSQL (CP.L2-3.9 / DNSSI
 * contingence, 2.9.0).
 *
 * Périmètre assumé et documenté (docs/OPERATIONS-GOVERNANCE.md) : la
 * CRÉATION des archives reste un cron HÔTE (`pg_dump -Fc` + chiffrement
 * `gpg` + copie hors instance), car l'image API n'embarque pas `pg_dump`.
 * Ce job est la PREUVE côté plateforme : il trouve l'archive la plus
 * récente de `BACKUP_DIR`, la hashe en streaming (SHA-256 sans charger
 * l'archive en mémoire), contrôle taille + en-tête selon le format, et
 * inscrit le résultat — avec la pointe courante de la chaîne d'audit —
 * dans `backup_verifications`, plus un événement de chaîne d'audit.
 * Échec ⇒ alerte critique sortante (critical-alerter). `BACKUP_DIR` vide
 * ⇒ job désactivé proprement (`skipped`), rien n'est simulé.
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, readdir, stat } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { loadConfig } from '../config/index.js';
import { query } from '../config/database.js';
import { append, GENESIS } from './audit-chain.service.js';
import { childLogger } from './logger.js';
import { dispatchEnclaveAlert } from './critical-alerter.service.js';

const log = childLogger('backup-verifier');

/** Taille plancher d'une archive crédible (une base vide compressée dépasse déjà ce seuil, une erreur de dump non). */
export const MIN_BACKUP_BYTES = 1024;

const ARCHIVE_SUFFIXES = ['.dump', '.backup', '.sql', '.sql.gz', '.dump.enc', '.sql.enc', '.gpg', '.tar.gz', '.tgz'];

export interface BackupCandidate {
  name: string;
  sizeBytes: number;
  mtimeMs: number;
}

/** Une archive de sauvegarde recevable par extension (pg_dump custom/plain, gzip, chiffrée). */
export function isBackupArchiveName(name: string): boolean {
  const lower = name.toLowerCase();
  return ARCHIVE_SUFFIXES.some((s) => lower.endsWith(s));
}

/** Archive la plus récente et non vide ; `null` si aucune candidate. */
export function pickLatestBackup(candidates: BackupCandidate[]): BackupCandidate | null {
  const valid = candidates.filter((c) => isBackupArchiveName(c.name) && c.sizeBytes > 0);
  if (!valid.length) return null;
  return [...valid].sort((a, b) => b.mtimeMs - a.mtimeMs)[0] ?? null;
}

/**
 * Contrôle d'en-tête selon le format déclaré par l'extension :
 * `PGDMP` pour pg_dump custom, magic gzip 1f 8b, texte SQL reconnaissable
 * pour le plain dump ; les formats chiffrés (`.enc`/`.gpg`) sont opaques —
 * on valide alors seulement la présence de contenu (le déchiffrement est
 * la responsabilité du cron hôte, pas de l'API).
 */
export function validateBackupHeader(fileName: string, head: Buffer): { ok: boolean; detail: string } {
  const lower = fileName.toLowerCase();
  if (head.length === 0) return { ok: false, detail: 'archive vide' };
  if (lower.endsWith('.gpg') || lower.endsWith('.enc')) {
    return { ok: true, detail: 'archive chiffrée (en-tête opaque, contenu présent)' };
  }
  if (lower.endsWith('.dump') || lower.endsWith('.backup')) {
    const magic = head.subarray(0, 5).toString('latin1');
    return magic === 'PGDMP'
      ? { ok: true, detail: 'en-tête pg_dump custom (PGDMP)' }
      : { ok: false, detail: `en-tête pg_dump custom inattendu (${JSON.stringify(magic)})` };
  }
  if (lower.endsWith('.gz') || lower.endsWith('.tgz')) {
    return head[0] === 0x1f && head[1] === 0x8b
      ? { ok: true, detail: 'magic gzip' }
      : { ok: false, detail: 'magic gzip absent' };
  }
  if (lower.endsWith('.sql')) {
    const text = head.toString('latin1');
    const looksSql = text.includes('--') || /^\s*(SET\s|CREATE\s|INSERT\s|COPY\s)/.test(text) || text.includes('PostgreSQL dump');
    return looksSql
      ? { ok: true, detail: 'en-tête SQL reconnaissable' }
      : { ok: false, detail: 'aucun marqueur SQL dans les 512 premiers octets' };
  }
  return { ok: false, detail: 'extension non reconnue' };
}

/** SHA-256 en streaming (les archives peuvent dépasser la RAM disponible). */
export async function hashFileSha256(path: string): Promise<string> {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk as Buffer);
  }
  return hash.digest('hex');
}

async function chainTip(): Promise<string> {
  try {
    const res = await query<{ hash: string }>('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1');
    return res.rows[0]?.hash ?? GENESIS;
  } catch {
    return GENESIS;
  }
}

async function record(row: {
  archivePath: string;
  sha256: string;
  sizeBytes: number;
  tip: string;
  ok: boolean;
  detail: string;
}): Promise<void> {
  try {
    await query(
      `INSERT INTO backup_verifications (archive_path, archive_sha256, size_bytes, audit_chain_tip, verified_ok, detail)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [row.archivePath, row.sha256, row.sizeBytes, row.tip, row.ok, row.detail],
    );
  } catch {
    /* base indisponible : le retour du job reste la source de vérité immédiate */
  }
}

export interface BackupVerifyResult {
  skipped?: boolean;
  verifiedOk: boolean;
  archive?: string;
  sha256?: string;
  sizeBytes?: number;
  detail: string;
}

/**
 * Un cycle de vérification (job quotidien `backup.verify`). Ne lève
 * jamais : tout échec est enregistré, journalisé et alerté.
 */
export async function verifyLatestBackup(actor = 'system:backup-verifier'): Promise<BackupVerifyResult> {
  const dir = loadConfig().BACKUP_DIR.trim();
  if (!dir) {
    return { skipped: true, verifiedOk: false, detail: 'BACKUP_DIR non configuré : vérification désactivée (rien de simulé)' };
  }
  const tip = await chainTip();
  try {
    const names = await readdir(dir);
    const candidates: BackupCandidate[] = [];
    for (const name of names) {
      try {
        const st = await stat(join(dir, name));
        if (st.isFile()) candidates.push({ name, sizeBytes: st.size, mtimeMs: st.mtimeMs });
      } catch {
        /* entrée disparue entre readdir et stat : ignorée */
      }
    }
    const latest = pickLatestBackup(candidates);
    if (!latest) {
      const detail = `aucune archive de sauvegarde dans ${basename(dir)}/`;
      await record({ archivePath: dir, sha256: GENESIS, sizeBytes: 0, tip, ok: false, detail });
      await append({ actor, action: 'backup.verification_failed', target: 'backup', payload: { detail } }).catch(() => undefined);
      await dispatchEnclaveAlert({
        level: 'critical',
        code: 'backup.verification_failed',
        title: 'Aucune sauvegarde vérifiable',
        summary: `Le répertoire de sauvegarde ne contient aucune archive pg_dump : ${detail}. La preuve de contingence CP.L2-3.9 est absente — vérifier le cron pg_dump de l'hôte.`,
        payload: { backupDir: basename(dir) },
      });
      return { verifiedOk: false, detail };
    }

    const path = join(dir, latest.name);
    const handle = await open(path, 'r');
    let head: Buffer;
    try {
      head = Buffer.alloc(512);
      const { bytesRead } = await handle.read(head, 0, 512, 0);
      head = head.subarray(0, bytesRead);
    } finally {
      await handle.close();
    }
    const header = validateBackupHeader(latest.name, head);
    const sizeOk = latest.sizeBytes >= MIN_BACKUP_BYTES;
    const ok = header.ok && sizeOk;
    const detail = sizeOk ? header.detail : `archive trop petite (${latest.sizeBytes} octets < ${MIN_BACKUP_BYTES})`;
    const sha256 = await hashFileSha256(path);
    await record({ archivePath: path, sha256, sizeBytes: latest.sizeBytes, tip, ok, detail });
    await append({
      actor,
      action: ok ? 'backup.verified' : 'backup.verification_failed',
      target: latest.name,
      payload: { sha256: sha256.slice(0, 16), sizeBytes: latest.sizeBytes, detail },
    }).catch(() => undefined);
    if (!ok) {
      await dispatchEnclaveAlert({
        level: 'critical',
        code: 'backup.verification_failed',
        title: 'Sauvegarde non vérifiable',
        summary: `La dernière archive « ${latest.name} » (${latest.sizeBytes} octets) a échoué la vérification : ${detail}.`,
        payload: { archive: latest.name, sizeBytes: latest.sizeBytes, sha256Prefix: sha256.slice(0, 16) },
      });
    }
    log.info('vérification de sauvegarde terminée', { archive: latest.name, verifiedOk: ok });
    return { verifiedOk: ok, archive: latest.name, sha256, sizeBytes: latest.sizeBytes, detail };
  } catch (err) {
    const detail = `erreur de vérification : ${err instanceof Error ? err.message : 'erreur inconnue'}`;
    await record({ archivePath: dir, sha256: GENESIS, sizeBytes: 0, tip, ok: false, detail });
    await dispatchEnclaveAlert({
      level: 'critical',
      code: 'backup.verification_failed',
      title: 'Erreur de vérification de sauvegarde',
      summary: detail,
      payload: { backupDir: basename(dir) },
    });
    return { verifiedOk: false, detail };
  }
}
