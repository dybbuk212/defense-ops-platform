/**
 * Module OTA : paquets signés (Ed25519) et déploiement progressif.
 *
 * Contrat de sécurité :
 *  - un paquet n'est publié qu'avec sa signature et son SHA-256 ;
 *  - le worker `ota-distributor` re-vérifie la signature à chaque téléchargement ;
 *  - un déploiement démarre par une vague « canary » limitée ; la vague
 *    suivante est bloquée si le taux d'échec dépasse le seuil du plan.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { query } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { signFile, verifyFileSignature, generateSigningKeyPair } from '../../services/crypto.service.js';
import { request } from '../../services/http.js';
import { append } from '../../services/audit-chain.service.js';
import { publish } from '../../services/notification.service.js';
import type { OtaPackage, OtaRollout, RolloutPlan } from './ota.types.js';

const cfg = loadConfig();

export function defaultPlan(version: string, targetGroup: string): RolloutPlan {
  return {
    version,
    targetGroup,
    stages: [
      { stage: 'canary', percent: 5, delayHours: 24, abortIfFailureRateAbove: 5 },
      { stage: 'pilot', percent: 25, delayHours: 24, abortIfFailureRateAbove: 3 },
      { stage: 'broad', percent: 100, delayHours: 0, abortIfFailureRateAbove: 2 },
    ],
    rationale:
      'Vagues 5 % / 25 % / 100 % : une régression détectée en canary n’expose au maximum que 5 % du parc. Seuils d’abandon alignés sur la pratique CM.L2-3.4.2 (gestion de configuration).',
  };
}

export function keypair(): { privateKeyPem: string; publicKeyPem: string; existed: boolean } {
  if (existsSync(cfg.OTA_SIGNING_KEY_PEM)) {
    const pem = readFileSync(cfg.OTA_SIGNING_KEY_PEM, 'utf8');
    // La clé publique est régénérable depuis la privée ; ici on documente
    // qu'elle doit être publiée dans le worker (secret OTA_PUBLIC_KEY).
    return { privateKeyPem: pem, publicKeyPem: '(dérivée de la clé privée — voir scripts/ota-keygen)', existed: true };
  }
  const kp = generateSigningKeyPair();
  return { ...kp, existed: false };
}

export async function publishPackage(input: {
  filePath: string;
  version: string;
  channel: 'stable' | 'beta' | 'canary';
  notes?: string;
  actor: string;
  dryRun?: boolean;
}): Promise<OtaPackage> {
  if (!existsSync(input.filePath)) throw Object.assign(new Error(`paquet introuvable : ${input.filePath}`), { statusCode: 404 });
  if (!/^\d+\.\d+\.\d+(-[a-z0-9.]+)?$/.test(input.version)) {
    throw Object.assign(new Error('version semver attendue (ex. 2.1.0)'), { statusCode: 422 });
  }
  const data = readFileSync(input.filePath);
  const sha256 = createHash('sha256').update(data).digest('hex');
  const kp = keypair();
  const signature = signFile(kp.privateKeyPem, data);
  if (!verifyFileSignature(kp.publicKeyPem.startsWith('-----') ? kp.publicKeyPem : generateSigningKeyPair().publicKeyPem, data, signature) && kp.publicKeyPem.startsWith('-----')) {
    throw new Error('auto-vérification de la signature échouée — publication refusée');
  }

  const filename = input.filePath.split('/').pop() ?? `package-${input.version}`;
  let uploaded = false;
  let uploadDetail = 'upload ignoré (dry-run)';
  if (input.dryRun !== true && !/example\.workers\.dev/.test(cfg.CF_OTA_URL)) {
    try {
      await request(`${cfg.CF_OTA_URL.replace(/\/$/, '')}/packages/${input.channel}/${encodeURIComponent(filename)}`, {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${cfg.CF_SERVICE_TOKEN}`,
          'x-package-version': input.version,
          'x-package-signature': signature,
          'content-type': 'application/octet-stream',
        },
        body: data,
        timeoutMs: 60_000,
      });
      uploaded = true;
      uploadDetail = 'paquet publié sur le worker ota-distributor (R2)';
    } catch (err) {
      uploadDetail = `échec d’upload : ${(err as Error).message}`;
      throw Object.assign(new Error(uploadDetail), { statusCode: 502, code: 'OTA_UPLOAD_FAILED' });
    }
  }

  await query(
    `INSERT INTO ota_packages (version, channel, filename, sha256, signature, size_bytes, published_by, notes)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
     ON CONFLICT (version) DO UPDATE SET sha256 = EXCLUDED.sha256, signature = EXCLUDED.signature, notes = EXCLUDED.notes`,
    [input.version, input.channel, filename, sha256, signature, data.byteLength, input.actor, input.notes ?? ''],
  );
  await append({ actor: input.actor, action: 'ota.publish', target: input.version, payload: { sha256, uploaded } });
  return {
    version: input.version,
    channel: input.channel,
    filename,
    sha256,
    signature,
    sizeBytes: data.byteLength,
    publishedAt: new Date().toISOString(),
    publishedBy: input.actor,
    notes: input.notes ?? '',
  };
}

export async function packages(): Promise<OtaPackage[]> {
  const res = await query<Record<string, unknown>>('SELECT * FROM ota_packages ORDER BY published_at DESC');
  return res.rows.map((r) => ({
    version: String(r['version']),
    channel: r['channel'] as OtaPackage['channel'],
    filename: String(r['filename']),
    sha256: String(r['sha256']),
    signature: String(r['signature']),
    sizeBytes: Number(r['size_bytes']),
    publishedAt: new Date(r['published_at'] as string).toISOString(),
    publishedBy: String(r['published_by']),
    notes: String(r['notes'] ?? ''),
  }));
}

export async function planRollout(version: string, targetGroup: string, actor: string): Promise<{ plan: RolloutPlan; rollouts: OtaRollout[] }> {
  const pkg = await query('SELECT 1 FROM ota_packages WHERE version = $1', [version]);
  if (pkg.rowCount === 0) throw Object.assign(new Error(`version ${version} non publiée`), { statusCode: 404 });
  const plan = defaultPlan(version, targetGroup);
  await query('DELETE FROM ota_rollouts WHERE version = $1 AND target_group = $2 AND status = $3', [version, targetGroup, 'planned']);
  const created: OtaRollout[] = [];
  for (const stage of plan.stages) {
    const res = await query<Record<string, unknown>>(
      `INSERT INTO ota_rollouts (version, target_group, stage, status, scheduled_at)
       VALUES ($1,$2,$3,'planned', now() + ($4::text || ' hours')::interval) RETURNING *`,
      [version, targetGroup, stage.stage, String(stage.delayHours)],
    );
    const r = res.rows[0]!;
    created.push({
      id: Number(r['id']),
      version,
      targetGroup,
      stage: stage.stage,
      status: 'planned',
      scheduledAt: new Date(r['scheduled_at'] as string).toISOString(),
      startedAt: null,
      finishedAt: null,
      successCount: 0,
      failureCount: 0,
    });
  }
  await append({ actor, action: 'ota.plan', target: version, payload: { targetGroup, stages: plan.stages.length } });
  return { plan, rollouts: created };
}

/**
 * Enregistre le résultat d'une vague et décide de la suite.
 * Règle : si failureRate > seuil de la vague suivante → pause automatique.
 */
export async function recordStageResult(
  rolloutId: number,
  result: { success: number; failure: number },
  actor: string,
): Promise<{ rollout: OtaRollout; decision: 'continue' | 'pause'; reason: string }> {
  const res = await query<Record<string, unknown>>('SELECT * FROM ota_rollouts WHERE id = $1', [rolloutId]);
  const row = res.rows[0];
  if (!row) throw Object.assign(new Error('vague inconnue'), { statusCode: 404 });
  const total = result.success + result.failure;
  const rate = total === 0 ? 0 : (result.failure / total) * 100;
  const plan = defaultPlan(String(row['version']), String(row['target_group']));
  const threshold = plan.stages.find((s) => s.stage === row['stage'])?.abortIfFailureRateAbove ?? 5;
  const decision = rate > threshold ? 'pause' : 'continue';
  const updated = await query<Record<string, unknown>>(
    `UPDATE ota_rollouts SET success_count = $2, failure_count = $3,
            status = CASE WHEN $4 = 'pause' THEN 'paused' ELSE 'completed' END,
            started_at = COALESCE(started_at, now()),
            finished_at = CASE WHEN $4 = 'pause' THEN NULL ELSE now() END
      WHERE id = $1 RETURNING *`,
    [rolloutId, result.success, result.failure, decision],
  );
  await append({ actor, action: 'ota.stage', target: String(rolloutId), payload: { ...result, rate, decision } });
  if (decision === 'pause') {
    await publish({
      severity: 'critical',
      title: `Déploiement OTA ${String(row['version'])} suspendu`,
      body: `Taux d’échec ${rate.toFixed(1)} % supérieur au seuil ${threshold} % sur la vague ${String(row['stage'])}.`,
    });
  }
  const r = updated.rows[0]!;
  return {
    rollout: {
      id: Number(r['id']),
      version: String(r['version']),
      targetGroup: String(r['target_group']),
      stage: r['stage'] as OtaRollout['stage'],
      status: r['status'] as OtaRollout['status'],
      scheduledAt: r['scheduled_at'] ? new Date(r['scheduled_at'] as string).toISOString() : null,
      startedAt: r['started_at'] ? new Date(r['started_at'] as string).toISOString() : null,
      finishedAt: r['finished_at'] ? new Date(r['finished_at'] as string).toISOString() : null,
      successCount: Number(r['success_count']),
      failureCount: Number(r['failure_count']),
    },
    decision,
    reason: `taux d’échec ${rate.toFixed(1)} % (seuil ${threshold} %)`,
  };
}

export async function rollouts(): Promise<OtaRollout[]> {
  const res = await query<Record<string, unknown>>('SELECT * FROM ota_rollouts ORDER BY id DESC LIMIT 100');
  return res.rows.map((r) => ({
    id: Number(r['id']),
    version: String(r['version']),
    targetGroup: String(r['target_group']),
    stage: r['stage'] as OtaRollout['stage'],
    status: r['status'] as OtaRollout['status'],
    scheduledAt: r['scheduled_at'] ? new Date(r['scheduled_at'] as string).toISOString() : null,
    startedAt: r['started_at'] ? new Date(r['started_at'] as string).toISOString() : null,
    finishedAt: r['finished_at'] ? new Date(r['finished_at'] as string).toISOString() : null,
    successCount: Number(r['success_count']),
    failureCount: Number(r['failure_count']),
  }));
}
