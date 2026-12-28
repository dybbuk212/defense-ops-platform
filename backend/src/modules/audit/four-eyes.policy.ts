/**
 * Politique pure de séparation des tâches (four-eyes, AC.L2-3.1.4).
 *
 * Aucune E/S ici : le service (`four-eyes.service.ts`) et le gate de clôture
 * (`audit-governance.service.ts`) partagent ces règles, et les tests
 * unitaires les exercent sans base. Une clôture POA&M par acceptation de
 * risque ou une approbation d'attestation exige DEUX opérateurs distincts ;
 * la clôture technique par PASS frais (preuve automatisée) n'est pas un
 * jugement humain et reste possible par un seul opérateur.
 */

export const SEPARATION_CODE = 'SEPARATION_OF_DUTIES_VIOLATION';
export const PROPOSAL_REQUIRED_CODE = 'POAM_PROPOSAL_REQUIRED';
export const RISK_JUSTIFICATION_MIN = 20;
export const REJECT_REASON_MIN = 15;

/** Normalise un acteur (email) pour comparaison insensible à la casse/espaces. */
export function normalizeActor(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * Lève 403 SEPARATION_OF_DUTIES_VIOLATION si les deux acteurs sont le même
 * (comparaison normalisée). `action` nomme le geste pour le message.
 */
export function assertSeparateDuty(proposer: string, approver: string, action: string): void {
  const a = normalizeActor(proposer);
  const b = normalizeActor(approver);
  if (a && a === b) {
    throw Object.assign(
      new Error(
        `Violation de la séparation des tâches (AC.L2-3.1.4) : ${action} ne peut pas être ` +
          `approuvé par son auteur (${proposer}). Un second opérateur doit intervenir.`,
      ),
      { statusCode: 403, code: SEPARATION_CODE },
    );
  }
}

/** Justification d'acceptation de risque : ≥ 20 caractères (même seuil que le gate 2.7.0). */
export function assertValidRiskJustification(justification: string): string {
  const clean = justification.trim();
  if (clean.length < RISK_JUSTIFICATION_MIN) {
    throw Object.assign(
      new Error(`justification d'acceptation de risque trop courte (${RISK_JUSTIFICATION_MIN} caractères minimum)`),
      { statusCode: 422 },
    );
  }
  return clean;
}

/** Motif de rejet (proposition ou attestation) : ≥ 15 caractères. */
export function assertValidRejectReason(reason: string): string {
  const clean = reason.trim();
  if (clean.length < REJECT_REASON_MIN) {
    throw Object.assign(
      new Error(`motif de rejet trop court (${REJECT_REASON_MIN} caractères minimum)`),
      { statusCode: 422 },
    );
  }
  return clean;
}

/**
 * Statut d'approbation d'une attestation. `undefined`/`null` valent
 * « approved » par compatibilité ascendante : les lignes antérieures à la
 * migration 009 sont backfillées 'approved' en base, et les objets mémoire
 * construits par d'anciens tests ne portent pas le champ. En base,
 * post-migration, la colonne est toujours présente et NOT NULL.
 */
export function isAttestationApproved(status: string | null | undefined): boolean {
  return status === undefined || status === null || status === 'approved';
}

const FLAG_SHAPE = /^[A-Za-z][A-Za-z0-9]{0,63}$/;

/**
 * Normalise un flag de remédiation MeraglimFSO annoté sur un POA&M
 * (`-DisableRdp` ou `DisableRdp` → `DisableRdp`). Forme stricte uniquement :
 * la valeur est ensuite validée contre les vrais paramètres du script
 * (voir poam-remediation.service) — jamais exécutée telle quelle.
 */
export function normalizeRemediationFlag(flag: string): string {
  const clean = flag.trim().replace(/^-+/, '');
  if (!FLAG_SHAPE.test(clean)) {
    throw Object.assign(
      new Error(`flag de remédiation invalide (forme attendue : nom de paramètre, ex. DisableRdp) : ${flag}`),
      { statusCode: 422 },
    );
  }
  return clean;
}
