/**
 * Gouvernance d'audit en boucle fermée (CA.L2-3.12.2 / CA.L2-3.12.3) :
 *
 *  1. **Gate de clôture POA&M** — un item ne passe en `Closed` que s'il existe
 *     un résultat technique `PASS` postérieur à son ouverture (et encore
 *     frais), ou une acceptation de risque explicite justifiée (≥ 20 car.,
 *     route déjà protégée MFA via `audit:write`). Sans preuve, refus 409
 *     `POAM_RETEST_REQUIRED` journalisé — fini les « fermetures papier ».
 *  2. **Décroissance de fraîcheur (30 jours par défaut)** — un PASS plus vieux
 *     que `AUDIT_STALE_DAYS` ne compte plus comme conforme courant dans le
 *     score effectif, et un job quotidien journalise l'alerte de dérive une
 *     seule fois par contrôle et par fenêtre.
 *
 * Les décisions sont des fonctions pures (`decidePoamClosure`,
 * `classifyControlEvidence`) testées sans base ; seuls les wrappers
 * `closePoamWithVerification` / `computeEffectiveCompliance` /
 * `sweepStaleAuditEvidence` parlent SQL. Schéma réel adapté : table
 * `poam_items`, résultats `assessment_results.result`, instant de vérification
 * `assessments.generated_at` (migration 006).
 */
import { query } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { childLogger } from '../../services/logger.js';
import { normalizeActor, SEPARATION_CODE, PROPOSAL_REQUIRED_CODE } from './four-eyes.policy.js';

const log = childLogger('audit-governance');

const DAY_MS = 86_400_000;

/* ------------------------------------------------------------------ */
/* Décisions pures                                                     */
/* ------------------------------------------------------------------ */

export interface LatestPass {
  resultId: number;
  checkedAtMs: number;
}

export type ClosureDecision =
  | { allowed: true; closureType: 'technical_retest'; verifiedByResultId: number; cutoffMs: number }
  | { allowed: true; closureType: 'risk_acceptance'; verifiedByResultId: null; cutoffMs: number }
  | { allowed: false; alreadyClosed: boolean; cutoffMs: number };

/**
 * Gate de clôture : PASS frais postérieur à l'ouverture, sinon justification
 * ≥ 20 caractères. Le seuil de fraîcheur s'applique aussi au PASS : un vieux
 * PASS antérieur à la fenêtre ne rouvre pas la clôture.
 */
export function decidePoamClosure(input: {
  status: string;
  openedAtMs: number;
  latestPass: LatestPass | null;
  justification: string;
  staleDays: number;
  nowMs: number;
}): ClosureDecision {
  const cutoffMs = Math.max(input.openedAtMs, input.nowMs - input.staleDays * DAY_MS);
  if (input.status === 'Closed') return { allowed: false, alreadyClosed: true, cutoffMs };
  if (input.latestPass && input.latestPass.checkedAtMs >= cutoffMs) {
    return {
      allowed: true,
      closureType: 'technical_retest',
      verifiedByResultId: input.latestPass.resultId,
      cutoffMs,
    };
  }
  if (input.justification.trim().length >= 20) {
    return { allowed: true, closureType: 'risk_acceptance', verifiedByResultId: null, cutoffMs };
  }
  return { allowed: false, alreadyClosed: false, cutoffMs };
}

export interface ControlEvidence {
  controlId: string;
  latestResult: string | null;
  latestCheckedAtMs: number | null;
}

export interface StaleControl {
  controlId: string;
  lastCheckedAt: string;
  daysOld: number;
}

export interface EffectiveComplianceSummary {
  totalControls: number;
  freshPass: number;
  stalePass: number;
  /** Évalués non-PASS (FAILED, WOULD_CHANGE, APPLIED) — même numérateur que computeConformity. */
  fail: number;
  notEvaluated: number;
  /** Score strict : seuls les PASS frais comptent (CA.L2-3.12.3). */
  effectiveScorePercent: number;
  staleThresholdDays: number;
  staleControls: StaleControl[];
}

export function classifyControlEvidence(
  rows: ControlEvidence[],
  staleDays: number,
  nowMs: number,
): EffectiveComplianceSummary {
  let freshPass = 0;
  let stalePass = 0;
  let fail = 0;
  let notEvaluated = 0;
  const staleControls: StaleControl[] = [];
  const maxAgeMs = staleDays * DAY_MS;

  for (const row of rows) {
    if (!row.latestResult || row.latestResult === 'SKIPPED' || row.latestCheckedAtMs === null) {
      notEvaluated += 1;
      continue;
    }
    if (row.latestResult !== 'PASS') {
      fail += 1;
      continue;
    }
    const ageMs = nowMs - row.latestCheckedAtMs;
    if (ageMs > maxAgeMs) {
      stalePass += 1;
      staleControls.push({
        controlId: row.controlId,
        lastCheckedAt: new Date(row.latestCheckedAtMs).toISOString(),
        daysOld: Math.floor(ageMs / DAY_MS),
      });
    } else {
      freshPass += 1;
    }
  }

  const evaluated = freshPass + stalePass + fail;
  return {
    totalControls: rows.length,
    freshPass,
    stalePass,
    fail,
    notEvaluated,
    effectiveScorePercent: evaluated > 0 ? Math.round((freshPass / evaluated) * 1000) / 10 : 0,
    staleThresholdDays: staleDays,
    staleControls,
  };
}

/* ------------------------------------------------------------------ */
/* Accès base                                                          */
/* ------------------------------------------------------------------ */

export interface ClosePoamInput {
  poamId: string;
  actorEmail: string;
  justification?: string;
}

export interface ClosePoamResult {
  poamId: string;
  controlId: string | null;
  status: 'Closed';
  closureType: 'technical_retest' | 'risk_acceptance';
  verifiedByResultId: number | null;
  closedAt: string;
}

export async function closePoamWithVerification(input: ClosePoamInput): Promise<ClosePoamResult> {
  const staleDays = loadConfig().AUDIT_STALE_DAYS;
  const poamRes = await query<{
    id: string;
    control_id: string | null;
    status: string;
    opened_at: string;
    proposed_by: string | null;
    proposed_justification: string | null;
  }>(
    `SELECT id, control_id, status, opened_at, proposed_by, proposed_justification
       FROM poam_items WHERE id = $1`,
    [input.poamId],
  );
  const poam = poamRes.rows[0];
  if (!poam) {
    throw Object.assign(new Error(`POA&M introuvable : ${input.poamId}`), {
      statusCode: 404,
      code: 'POAM_NOT_FOUND',
    });
  }

  let latestPass: LatestPass | null = null;
  if (poam.control_id) {
    const passRes = await query<{ id: number; checked_at: string }>(
      `SELECT ar.id, a.generated_at AS checked_at
         FROM assessment_results ar
         JOIN assessments a ON a.run_id = ar.run_id
        WHERE ar.control_id = $1 AND ar.result = 'PASS'
        ORDER BY a.generated_at DESC
        LIMIT 1`,
      [poam.control_id],
    );
    const row = passRes.rows[0];
    if (row) latestPass = { resultId: Number(row.id), checkedAtMs: Date.parse(row.checked_at) };
  }

  const justification = input.justification?.trim() ?? '';
  const decision = decidePoamClosure({
    status: poam.status,
    openedAtMs: Date.parse(poam.opened_at),
    latestPass,
    justification,
    staleDays,
    nowMs: Date.now(),
  });

  if (!decision.allowed) {
    if (decision.alreadyClosed) {
      throw Object.assign(new Error(`POA&M déjà clôturé : ${input.poamId}`), {
        statusCode: 409,
        code: 'POAM_ALREADY_CLOSED',
      });
    }
    await append({
      actor: input.actorEmail,
      action: 'poam.close.rejected',
      target: poam.id,
      payload: {
        controlId: poam.control_id,
        reason: 'MISSING_POST_REMEDIATION_PASS',
        requiredAfter: new Date(decision.cutoffMs).toISOString(),
      },
    }).catch(() => undefined);
    throw Object.assign(
      new Error(
        `Clôture POA&M refusée (${poam.control_id ?? 'sans contrôle lié'}) : aucun résultat technique PASS ` +
          `postérieur au ${new Date(decision.cutoffMs).toISOString()}. Ré-exécutez MeraglimFSO/Wazuh SCA, ` +
          `ou fournissez une acceptation de risque justifiée (≥ 20 caractères).`,
      ),
      { statusCode: 409, code: 'POAM_RETEST_REQUIRED' },
    );
  }

  // Four-eyes (2.9.0, AC.L2-3.1.4) : une acceptation de risque n'est plus
  // une décision solitaire. Elle exige une proposition préalable
  // (POST /poam/:id/propose-acceptance) approuvée par un SECOND opérateur ;
  // la justification retenue est celle du proposant. La voie technique
  // (PASS frais) reste ouverte à un seul opérateur : preuve automatisée,
  // pas jugement humain.
  let effectiveJustification = justification;
  if (decision.closureType === 'risk_acceptance') {
    if (!poam.proposed_by) {
      await append({
        actor: input.actorEmail,
        action: 'poam.close.rejected',
        target: poam.id,
        payload: { controlId: poam.control_id, reason: PROPOSAL_REQUIRED_CODE },
      }).catch(() => undefined);
      throw Object.assign(
        new Error(
          `Acceptation de risque refusée pour ${poam.id} : aucune proposition enregistrée. ` +
            `Un opérateur propose d'abord l'acceptation (POST /api/audit/poam/${poam.id}/propose-acceptance, ` +
            `justification ≥ 20 caractères), un second opérateur distinct l'approuve ` +
            `(POST /api/audit/poam/${poam.id}/approve-acceptance) — séparation des tâches AC.L2-3.1.4.`,
        ),
        { statusCode: 409, code: PROPOSAL_REQUIRED_CODE },
      );
    }
    if (normalizeActor(poam.proposed_by) === normalizeActor(input.actorEmail)) {
      await append({
        actor: input.actorEmail,
        action: 'poam.risk_acceptance.self_approval_blocked',
        target: poam.id,
        payload: { controlId: poam.control_id, proposedBy: poam.proposed_by },
      }).catch(() => undefined);
      throw Object.assign(
        new Error(
          `Violation de la séparation des tâches (AC.L2-3.1.4) : ${poam.proposed_by} a proposé ` +
            `cette acceptation de risque et ne peut pas l'approuver. Un second opérateur doit intervenir.`,
        ),
        { statusCode: 403, code: SEPARATION_CODE },
      );
    }
    effectiveJustification = (poam.proposed_justification ?? '').trim();
  }

  const closedAt = new Date().toISOString();
  const updated = await query<{ id: string }>(
    `UPDATE poam_items
        SET status = 'Closed',
            closed_at = $2::date,
            verified_by_assessment_result_id = $3,
            closure_type = $4,
            closure_justification = $5,
            closed_by = $6,
            closure_verified_at = $7
      WHERE id = $1 AND status <> 'Closed'
      RETURNING id`,
    [
      poam.id,
      closedAt.slice(0, 10),
      decision.verifiedByResultId,
      decision.closureType,
      effectiveJustification ||
        `Vérifié automatiquement par résultat d'audit PASS (assessment_result ${decision.verifiedByResultId})`,
      input.actorEmail,
      closedAt,
    ],
  );
  if (!updated.rows[0]) {
    throw Object.assign(new Error(`POA&M déjà clôturé : ${input.poamId}`), {
      statusCode: 409,
      code: 'POAM_ALREADY_CLOSED',
    });
  }

  await append({
    actor: input.actorEmail,
    action: 'poam.closed.verified',
    target: poam.id,
    payload: {
      controlId: poam.control_id,
      closureType: decision.closureType,
      proposedBy: poam.proposed_by,
      verifiedByResultId: decision.verifiedByResultId,
      justificationSha256: effectiveJustification ? sha256Hex(effectiveJustification).slice(0, 16) : null,
    },
  });

  return {
    poamId: poam.id,
    controlId: poam.control_id,
    status: 'Closed',
    closureType: decision.closureType,
    verifiedByResultId: decision.verifiedByResultId,
    closedAt,
  };
}

export async function computeEffectiveCompliance(
  staleDays: number = loadConfig().AUDIT_STALE_DAYS,
): Promise<EffectiveComplianceSummary> {
  const rowsRes = await query<{
    control_id: string;
    latest_result: string | null;
    latest_checked_at: string | null;
  }>(
    `SELECT c.control_id,
            r.result AS latest_result,
            r.checked_at AS latest_checked_at
       FROM controls c
       LEFT JOIN LATERAL (
         SELECT ar.result, a.generated_at AS checked_at
           FROM assessment_results ar
           JOIN assessments a ON a.run_id = ar.run_id
          WHERE ar.control_id = c.control_id
          ORDER BY a.generated_at DESC
          LIMIT 1
       ) r ON true
      ORDER BY c.control_id`,
  );
  const rows: ControlEvidence[] = rowsRes.rows.map((r) => ({
    controlId: r.control_id,
    latestResult: r.latest_result,
    latestCheckedAtMs: r.latest_checked_at ? Date.parse(r.latest_checked_at) : null,
  }));
  return classifyControlEvidence(rows, staleDays, Date.now());
}

/**
 * Job quotidien `audit.staleness-sweep` : une alerte de dérive par contrôle
 * et par fenêtre de fraîcheur (dédup via `controls.stale_alerted_at`).
 */
export async function sweepStaleAuditEvidence(
  staleDays: number = loadConfig().AUDIT_STALE_DAYS,
): Promise<{ newlyStaleCount: number }> {
  const summary = await computeEffectiveCompliance(staleDays);
  if (summary.staleControls.length === 0) return { newlyStaleCount: 0 };

  const staleIds = summary.staleControls.map((c) => c.controlId);
  const unalertedRes = await query<{ control_id: string }>(
    `UPDATE controls
        SET stale_alerted_at = NOW()
      WHERE control_id = ANY($1::text[])
        AND (stale_alerted_at IS NULL OR stale_alerted_at < NOW() - ($2 || ' days')::interval)
      RETURNING control_id`,
    [staleIds, String(staleDays)],
  );

  if (unalertedRes.rows.length > 0) {
    const newlyStale = unalertedRes.rows.map((r) => r.control_id);
    await append({
      actor: 'scheduler:audit-staleness',
      action: 'audit.evidence.stale_detected',
      target: 'controls',
      payload: {
        staleThresholdDays: staleDays,
        newlyStaleControls: newlyStale,
        effectiveScorePercent: summary.effectiveScorePercent,
      },
    });
    log.warn('contrôles expirés détectés (> seuil de fraîcheur)', {
      count: newlyStale.length,
      staleDays,
    });
  }
  return { newlyStaleCount: unalertedRes.rows.length };
}
