/**
 * Séparation des tâches (four-eyes) — AC.L2-3.1.4.
 *
 * Deux gestes humains ne peuvent jamais être auto-approuvés :
 *  1. **Acceptation de risque POA&M** — un opérateur PROPOSE (justification
 *     ≥ 20 car., migration 009 `proposed_*`), un SECOND opérateur APPROUVE ;
 *     l'approbation délègue à `closePoamWithVerification` qui ré-applique
 *     le gate (PASS frais prioritaire, sinon risque avec proposition +
 *     approbateur distinct — double garde, service ET gouvernance).
 *  2. **Attestation de preuve** — l'auteur enregistre en
 *     `pending_approval` ; un second opérateur approuve/rejette. Tant
 *     qu'elle n'est pas approuvée, elle ne compte pas dans la couverture
 *     (`getUnifiedReadiness`).
 *
 * Les clôtures techniques par PASS frais restent mono-opérateur : c'est une
 * preuve automatisée (MeraglimFSO/Wazuh SCA re-importé), pas un jugement.
 * Toutes les tentatives (y compris bloquées) sont journalisées HMAC.
 */
import { query } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { closePoamWithVerification } from './audit-governance.service.js';
import {
  assertSeparateDuty,
  assertValidRejectReason,
  assertValidRiskJustification,
  normalizeRemediationFlag,
  PROPOSAL_REQUIRED_CODE,
  SEPARATION_CODE,
} from './four-eyes.policy.js';

const notFound = (what: string) =>
  Object.assign(new Error(`${what} introuvable`), { statusCode: 404, code: 'NOT_FOUND' });

/* ------------------------------------------------------------------ */
/* POA&M — proposition / approbation / rejet d'acceptation de risque   */
/* ------------------------------------------------------------------ */

export interface ProposeInput {
  poamId: string;
  proposerEmail: string;
  justification: string;
  /** Optionnel : flag MeraglimFSO annoté (validé au plan de remédiation). */
  remediationFlag?: string;
}

export async function proposePoamRiskAcceptance(
  input: ProposeInput,
): Promise<{ poamId: string; status: 'pending_second_approver'; proposedBy: string; remediationFlag: string | null }> {
  const justification = assertValidRiskJustification(input.justification);
  const flag = input.remediationFlag ? normalizeRemediationFlag(input.remediationFlag) : null;
  const res = await query<{ id: string; control_id: string | null; remediation_flag: string | null }>(
    `UPDATE poam_items
        SET proposed_by = $2, proposed_at = NOW(), proposed_justification = $3,
            remediation_flag = COALESCE($4, remediation_flag)
      WHERE id = $1 AND status <> 'Closed'
      RETURNING id, control_id, remediation_flag`,
    [input.poamId, input.proposerEmail, justification, flag],
  );
  const row = res.rows[0];
  if (!row) {
    throw notFound(`POA&M ${input.poamId} (ou déjà clôturé)`);
  }
  await append({
    actor: input.proposerEmail,
    action: 'poam.risk_acceptance.proposed',
    target: row.id,
    payload: {
      controlId: row.control_id,
      justificationSha256: sha256Hex(justification).slice(0, 16),
      remediationFlag: row.remediation_flag,
    },
  });
  return { poamId: row.id, status: 'pending_second_approver', proposedBy: input.proposerEmail, remediationFlag: row.remediation_flag };
}

export async function approvePoamRiskAcceptance(input: {
  poamId: string;
  approverEmail: string;
}): Promise<{ poamId: string; status: 'Closed'; closureType: string; proposedBy: string; closedBy: string }> {
  const res = await query<{ id: string; control_id: string | null; proposed_by: string | null; proposed_justification: string | null }>(
    `SELECT id, control_id, proposed_by, proposed_justification FROM poam_items WHERE id = $1`,
    [input.poamId],
  );
  const row = res.rows[0];
  if (!row) throw notFound(`POA&M ${input.poamId}`);
  if (!row.proposed_by || !row.proposed_justification) {
    throw Object.assign(
      new Error(
        `Aucune acceptation de risque en attente pour ${row.id} : un opérateur doit d'abord la proposer ` +
          `(POST /api/audit/poam/${row.id}/propose-acceptance).`,
      ),
      { statusCode: 409, code: PROPOSAL_REQUIRED_CODE },
    );
  }
  try {
    assertSeparateDuty(row.proposed_by, input.approverEmail, 'une acceptation de risque POA&M');
  } catch (err) {
    await append({
      actor: input.approverEmail,
      action: 'poam.risk_acceptance.self_approval_blocked',
      target: row.id,
      payload: { controlId: row.control_id, proposedBy: row.proposed_by },
    }).catch(() => undefined);
    throw err;
  }
  // Délègue au gate 2.7.0 : s'il existe un PASS frais, la clôture part en
  // technique (preuve automatisée) ; sinon risque, avec la justification du
  // proposant et la garde four-eyes ré-appliquée côté gouvernance.
  const closed = await closePoamWithVerification({
    poamId: row.id,
    actorEmail: input.approverEmail,
    justification: row.proposed_justification,
  });
  await append({
    actor: input.approverEmail,
    action: 'poam.risk_acceptance.approved_4eyes',
    target: row.id,
    payload: {
      controlId: row.control_id,
      closureType: closed.closureType,
      proposedBy: row.proposed_by,
      approvedBy: input.approverEmail,
    },
  });
  return {
    poamId: row.id,
    status: 'Closed',
    closureType: closed.closureType,
    proposedBy: row.proposed_by,
    closedBy: input.approverEmail,
  };
}

export async function rejectPoamRiskAcceptance(input: {
  poamId: string;
  actorEmail: string;
  reason: string;
}): Promise<{ poamId: string; proposalRejected: true; rejectedBy: string }> {
  const reason = assertValidRejectReason(input.reason);
  const res = await query<{ id: string; control_id: string | null; proposed_by: string | null }>(
    `SELECT id, control_id, proposed_by FROM poam_items WHERE id = $1`,
    [input.poamId],
  );
  const row = res.rows[0];
  if (!row) throw notFound(`POA&M ${input.poamId}`);
  if (!row.proposed_by) {
    throw Object.assign(new Error(`Aucune proposition en attente pour ${row.id}`), {
      statusCode: 409,
      code: PROPOSAL_REQUIRED_CODE,
    });
  }
  assertSeparateDuty(row.proposed_by, input.actorEmail, 'le rejet d’une proposition');
  await query(
    `UPDATE poam_items
        SET proposed_by = NULL, proposed_at = NULL, proposed_justification = NULL
      WHERE id = $1 AND status <> 'Closed'`,
    [row.id],
  );
  await append({
    actor: input.actorEmail,
    action: 'poam.risk_acceptance.rejected',
    target: row.id,
    payload: { controlId: row.control_id, proposedBy: row.proposed_by, reasonSha256: sha256Hex(reason).slice(0, 16) },
  });
  return { poamId: row.id, proposalRejected: true, rejectedBy: input.actorEmail };
}

/* ------------------------------------------------------------------ */
/* Attestations — approbation / rejet par un second opérateur          */
/* ------------------------------------------------------------------ */

async function loadAttestation(id: string) {
  const res = await query<{
    id: string;
    practice_id: string;
    attested_by: string;
    approval_status: string;
    revoked_at: string | null;
  }>(
    `SELECT id, practice_id, attested_by, approval_status, revoked_at
       FROM practice_attestations WHERE id = $1`,
    [id],
  );
  const row = res.rows[0];
  if (!row) throw notFound(`attestation ${id}`);
  if (row.revoked_at) {
    throw Object.assign(new Error('attestation révoquée : approbation impossible'), { statusCode: 409 });
  }
  if (row.approval_status !== 'pending_approval') {
    throw Object.assign(new Error(`attestation déjà ${row.approval_status} : décision impossible`), {
      statusCode: 409,
    });
  }
  return row;
}

export async function approvePracticeAttestation(input: {
  attestationId: string;
  approverEmail: string;
  notes?: string;
}): Promise<{ attestationId: string; approvalStatus: 'approved'; approvedBy: string }> {
  const att = await loadAttestation(input.attestationId);
  try {
    assertSeparateDuty(att.attested_by, input.approverEmail, 'une attestation de preuve');
  } catch (err) {
    await append({
      actor: input.approverEmail,
      action: 'attestation.self_approval_blocked',
      target: att.id,
      payload: { practiceId: att.practice_id, attestedBy: att.attested_by },
    }).catch(() => undefined);
    throw err;
  }
  await query(
    `UPDATE practice_attestations
        SET approval_status = 'approved', approved_by = $2, approved_at = NOW(), approval_notes = $3
      WHERE id = $1 AND approval_status = 'pending_approval'`,
    [att.id, input.approverEmail, (input.notes ?? '').trim() || null],
  );
  await append({
    actor: input.approverEmail,
    action: 'attestation.approved_4eyes',
    target: att.id,
    payload: { practiceId: att.practice_id, attestedBy: att.attested_by, approvedBy: input.approverEmail },
  });
  return { attestationId: att.id, approvalStatus: 'approved', approvedBy: input.approverEmail };
}

export async function rejectPracticeAttestation(input: {
  attestationId: string;
  actorEmail: string;
  reason: string;
}): Promise<{ attestationId: string; approvalStatus: 'rejected'; rejectedBy: string }> {
  const reason = assertValidRejectReason(input.reason);
  const att = await loadAttestation(input.attestationId);
  assertSeparateDuty(att.attested_by, input.actorEmail, 'le rejet d’une attestation');
  await query(
    `UPDATE practice_attestations
        SET approval_status = 'rejected', approved_by = $2, approved_at = NOW(), approval_notes = $3
      WHERE id = $1 AND approval_status = 'pending_approval'`,
    [att.id, input.actorEmail, reason],
  );
  await append({
    actor: input.actorEmail,
    action: 'attestation.rejected',
    target: att.id,
    payload: {
      practiceId: att.practice_id,
      attestedBy: att.attested_by,
      reasonSha256: sha256Hex(reason).slice(0, 16),
    },
  });
  return { attestationId: att.id, approvalStatus: 'rejected', rejectedBy: input.actorEmail };
}

export { SEPARATION_CODE };
