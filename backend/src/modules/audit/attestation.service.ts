/**
 * Attestations de preuves pour les pratiques NON scriptées (le différentiel
 * ~66 pratiques sur les 110 CMMC L2 : PE, PS, MP, AT… — voir SSP §7).
 *
 * Modèle repris de la télémétrie : le document (PDF de politique, registre
 * visiteurs, relevé de formation) reste dans le coffre de l'enclave ; on ne
 * stocke que son **SHA-256**, une référence de stockage opaque, des notes de
 * revue et une **date d'expiration** (revue annuelle, ≤ 365 jours — jamais
 * d'approbation perpétuelle). Chaque opération est journalisée dans la
 * chaîne d'audit HMAC. La correspondance DNSSI (migration 007) se lit en
 * `/readiness` et `/crosswalk` ; ses identifiants sont provisoires (à valider
 * contre le référentiel officiel DGSSI).
 */
import { query } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { computeEffectiveCompliance } from './audit-governance.service.js';
import { dispatchEnclaveAlert } from '../../services/critical-alerter.service.js';

export const ATTESTATION_TYPES = [
  'policy_sop',
  'training_record',
  'physical_log',
  'vendor_agreement',
  'risk_assessment',
] as const;
export type AttestationType = (typeof ATTESTATION_TYPES)[number];

const DAY_MS = 86_400_000;
const PRACTICE_SHAPE = /^[A-Z]{2,3}\.L2-3\.\d{1,2}\.\d{1,3}$/;
const SHA256_SHAPE = /^[a-f0-9]{64}$/;

export interface AttestationInput {
  practiceId: string;
  artifactTitle: string;
  artifactType: string;
  artifactSha256: string;
  storageRef: string;
  reviewNotes: string;
  validDays?: number;
}

export interface NormalizedAttestation {
  practiceId: string;
  artifactTitle: string;
  artifactType: AttestationType;
  artifactSha256: string;
  storageRef: string;
  reviewNotes: string;
  validDays: number;
  expiresAt: string;
}

/** Validation/normalisation pure (testable sans base). Lève 422 explicites. */
export function normalizeAttestationInput(input: AttestationInput, nowMs: number = Date.now()): NormalizedAttestation {
  const practiceId = input.practiceId.trim().toUpperCase();
  if (!PRACTICE_SHAPE.test(practiceId)) {
    throw Object.assign(new Error(`practiceId invalide (format attendu : PE.L2-3.10.1) : ${input.practiceId}`), {
      statusCode: 422,
    });
  }
  const sha256 = input.artifactSha256.trim().toLowerCase();
  if (!SHA256_SHAPE.test(sha256)) {
    throw Object.assign(new Error('Empreinte SHA-256 invalide (64 caractères hex requis)'), { statusCode: 422 });
  }
  const reviewNotes = input.reviewNotes.trim();
  if (reviewNotes.length < 15) {
    throw Object.assign(new Error('Notes de revue trop courtes (15 caractères minimum)'), { statusCode: 422 });
  }
  const artifactTitle = input.artifactTitle.trim();
  if (!artifactTitle || artifactTitle.length > 255) {
    throw Object.assign(new Error('artifactTitle requis (255 caractères maximum)'), { statusCode: 422 });
  }
  const storageRef = input.storageRef.trim();
  if (!storageRef || storageRef.length > 500 || storageRef.includes('\0')) {
    throw Object.assign(new Error('storageRef invalide (référence de coffre requise, 500 caractères maximum)'), {
      statusCode: 422,
    });
  }
  if (!(ATTESTATION_TYPES as readonly string[]).includes(input.artifactType)) {
    throw Object.assign(new Error(`artifactType non autorisé : ${input.artifactType}`), { statusCode: 422 });
  }
  const validDays = Math.min(365, Math.max(1, Math.floor(input.validDays ?? 365) || 365));
  return {
    practiceId,
    artifactTitle,
    artifactType: input.artifactType as AttestationType,
    artifactSha256: sha256,
    storageRef,
    reviewNotes,
    validDays,
    expiresAt: new Date(nowMs + validDays * DAY_MS).toISOString(),
  };
}

export async function recordPracticeAttestation(
  input: AttestationInput & { attestedBy: string },
): Promise<{ id: string; practiceId: string; artifactSha256: string; expiresAt: string; approvalStatus: 'pending_approval' }> {
  const norm = normalizeAttestationInput(input);
  const res = await query<{ id: string }>(
    `INSERT INTO practice_attestations
       (practice_id, artifact_title, artifact_type, artifact_sha256, storage_ref, review_notes, attested_by, expires_at, approval_status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending_approval')
     RETURNING id`,
    [
      norm.practiceId,
      norm.artifactTitle,
      norm.artifactType,
      norm.artifactSha256,
      norm.storageRef,
      norm.reviewNotes,
      input.attestedBy,
      norm.expiresAt,
    ],
  );
  const id = res.rows[0]!.id;
  await append({
    actor: input.attestedBy,
    action: 'attestation.recorded',
    target: id,
    payload: {
      practiceId: norm.practiceId,
      artifactSha256: norm.artifactSha256,
      expiresAt: norm.expiresAt,
      notesSha: sha256Hex(norm.reviewNotes).slice(0, 16),
    },
  });
  return { id, practiceId: norm.practiceId, artifactSha256: norm.artifactSha256, expiresAt: norm.expiresAt, approvalStatus: 'pending_approval' as const };
}

export interface AttestationRow {
  id: string;
  practiceId: string;
  artifactTitle: string;
  artifactType: string;
  artifactSha256: string;
  storageRef: string;
  attestedBy: string;
  attestedAt: string;
  expiresAt: string;
  revokedAt: string | null;
  /** 'pending_approval' | 'approved' | 'rejected' (migration 009). */
  approvalStatus: string;
  approvedBy: string | null;
  approvedAt: string | null;
  active: boolean;
}

export async function listPracticeAttestations(practiceId?: string): Promise<AttestationRow[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT id, practice_id, artifact_title, artifact_type, artifact_sha256, storage_ref,
            attested_by, attested_at, expires_at, revoked_at,
            approval_status, approved_by, approved_at
       FROM practice_attestations
      ${practiceId ? 'WHERE practice_id = $1' : ''}
      ORDER BY attested_at DESC
      LIMIT 200`,
    practiceId ? [practiceId.trim().toUpperCase()] : [],
  );
  const now = Date.now();
  return res.rows.map((r) => {
    const expiresAt = new Date(r['expires_at'] as string).toISOString();
    const revokedAt = r['revoked_at'] ? new Date(r['revoked_at'] as string).toISOString() : null;
    return {
      id: String(r['id']),
      practiceId: String(r['practice_id']),
      artifactTitle: String(r['artifact_title']),
      artifactType: String(r['artifact_type']),
      artifactSha256: String(r['artifact_sha256']),
      storageRef: String(r['storage_ref']),
      attestedBy: String(r['attested_by']),
      attestedAt: new Date(r['attested_at'] as string).toISOString(),
      expiresAt,
      revokedAt,
      approvalStatus: String(r['approval_status'] ?? 'approved'),
      approvedBy: (r['approved_by'] as string) ?? null,
      approvedAt: r['approved_at'] ? new Date(r['approved_at'] as string).toISOString() : null,
      // « active » = porteuse de couverture : non révoquée, non expirée ET
      // approuvée par un second opérateur (four-eyes, migration 009).
      active: !revokedAt && Date.parse(expiresAt) > now && String(r['approval_status'] ?? 'approved') === 'approved',
    };
  });
}

export async function revokePracticeAttestation(
  id: string,
  reason: string,
  actor: string,
): Promise<{ id: string; revoked: true }> {
  const cleanReason = reason.trim();
  if (cleanReason.length < 15) {
    throw Object.assign(new Error('motif de révocation trop court (15 caractères minimum)'), { statusCode: 422 });
  }
  const res = await query<{ id: string }>(
    `UPDATE practice_attestations
        SET revoked_at = NOW(), revoked_reason = $2
      WHERE id = $1 AND revoked_at IS NULL
      RETURNING id`,
    [id, cleanReason],
  );
  if (!res.rows[0]) {
    throw Object.assign(new Error('attestation introuvable ou déjà révoquée'), { statusCode: 404 });
  }
  await append({
    actor,
    action: 'attestation.revoked',
    target: id,
    payload: { reasonSha: sha256Hex(cleanReason).slice(0, 16) },
  });
  return { id, revoked: true };
}

export interface CrosswalkRow {
  cmmcPracticeId: string;
  targetControlId: string;
  targetControlTitle: string;
  equivalenceLevel: string;
}

export async function listCrosswalk(framework = 'DNSSI-V2'): Promise<CrosswalkRow[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT cmmc_practice_id, target_control_id, target_control_title, equivalence_level
       FROM framework_crosswalk
      WHERE target_framework = $1
      ORDER BY target_control_id`,
    [framework],
  );
  return res.rows.map((r) => ({
    cmmcPracticeId: String(r['cmmc_practice_id']),
    targetControlId: String(r['target_control_id']),
    targetControlTitle: String(r['target_control_title']),
    equivalenceLevel: String(r['equivalence_level']),
  }));
}

/**
 * Lecture unifiée CMMC ↔ DNSSI : pratiques couvertes par attestation active,
 * expirations proches (bandeau UI 30 jours), score technique effectif
 * (fraîcheur incluse) et volume de correspondance.
 */
export async function getUnifiedReadiness() {
  const [totalPractices, attested, expiring] = await Promise.all([
    query<{ count: number }>(`SELECT COUNT(*)::int AS count FROM practices`),
    query<{ count: number }>(
      `SELECT COUNT(DISTINCT practice_id)::int AS count FROM practice_attestations
        WHERE revoked_at IS NULL AND expires_at > NOW() AND approval_status = 'approved'`,
    ),
    query<{ practice_id: string; artifact_title: string; expires_at: string }>(
      `SELECT practice_id, artifact_title, expires_at FROM practice_attestations
        WHERE revoked_at IS NULL AND expires_at > NOW() AND expires_at <= NOW() + INTERVAL '30 days'
        ORDER BY expires_at ASC LIMIT 50`,
    ),
  ]);
  const [technical, crosswalk] = await Promise.all([computeEffectiveCompliance(), listCrosswalk()]);
  return {
    cmmc: {
      totalPractices: totalPractices.rows[0]?.count ?? 0,
      attestedActivePractices: attested.rows[0]?.count ?? 0,
      technicalControls: technical,
      expiringSoon: expiring.rows.map((r) => ({
        practiceId: r.practice_id,
        artifactTitle: r.artifact_title,
        expiresAt: new Date(r.expires_at).toISOString(),
      })),
    },
    dnssi: {
      crosswalkMappings: crosswalk.length,
      caveat:
        'Identifiants DNSSI provisoires (revue externe) — à valider contre le référentiel officiel DGSSI avant homologation.',
    },
  };
}


/**
 * Alerte les attestations approuvées qui expirent sous 30 jours, une seule
 * fois chacune (`expiry_alerted_at`, migration 009) : dispatcher externe
 * (webhook/SMTP, voir critical-alerter) + trace dans le registre
 * `outbound_alerts`. Job quotidien `alerts.attestation-expiry`.
 */
export async function sweepExpiringAttestations(): Promise<number> {
  const res = await query<{
    id: string;
    practice_id: string;
    artifact_title: string;
    expires_at: string;
  }>(
    `SELECT id, practice_id, artifact_title, expires_at
       FROM practice_attestations
      WHERE revoked_at IS NULL
        AND approval_status = 'approved'
        AND expiry_alerted_at IS NULL
        AND expires_at > NOW()
        AND expires_at <= NOW() + INTERVAL '30 days'
      ORDER BY expires_at ASC
      LIMIT 50`,
  );
  for (const r of res.rows) {
    const expiresAt = new Date(r.expires_at).toISOString();
    await dispatchEnclaveAlert({
      level: 'warning',
      code: 'attestation.expiring',
      title: `Attestation proche de l'expiration : ${r.practice_id}`,
      summary:
        `L'attestation « ${r.artifact_title} » (${r.practice_id}) expire le ${expiresAt} ` +
        `(moins de 30 jours). Prévoyez la revue annuelle et une nouvelle preuve hashée.`,
      payload: { attestationId: r.id, practiceId: r.practice_id, artifactTitle: r.artifact_title, expiresAt },
    });
    await query(`UPDATE practice_attestations SET expiry_alerted_at = NOW() WHERE id = $1`, [r.id]);
  }
  return res.rows.length;
}
