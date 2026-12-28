/**
 * Politique four-eyes pure (2.9.0) : séparation des tâches AC.L2-3.1.4,
 * seuils de justification/rejet et normalisation du flag de remédiation.
 * La persistance (propositions POA&M, approbations d'attestations) est
 * vérifiée en intégration PostgreSQL ; ici, les règles de décision.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  assertSeparateDuty,
  assertValidRejectReason,
  assertValidRiskJustification,
  isAttestationApproved,
  normalizeActor,
  normalizeRemediationFlag,
  SEPARATION_CODE,
} from '../../src/modules/audit/four-eyes.policy.js';

const hasCode = (code: string, statusCode: number) => (err: unknown) =>
  err instanceof Error &&
  (err as { code?: string }).code === code &&
  (err as { statusCode?: number }).statusCode === statusCode;

test('normalizeActor trime et passe en minuscules', () => {
  assert.equal(normalizeActor('  Alice@Enclave.Local '), 'alice@enclave.local');
});

test('assertSeparateDuty autorise deux opérateurs distincts', () => {
  assert.doesNotThrow(() => assertSeparateDuty('alice@enclave.local', 'bob@enclave.local', 'une acceptation de risque'));
});

test('assertSeparateDuty bloque l’auto-approbation (403 SEPARATION_OF_DUTIES_VIOLATION)', () => {
  assert.throws(
    () => assertSeparateDuty('Alice@enclave.local', ' alice@enclave.local ', 'une acceptation de risque'),
    hasCode(SEPARATION_CODE, 403),
  );
});

test('justification d’acceptation de risque : seuil de 20 caractères', () => {
  assert.throws(
    () => assertValidRiskJustification('trop court ici'),
    (e: unknown) => e instanceof Error && (e as { statusCode?: number }).statusCode === 422,
  );
  assert.equal(assertValidRiskJustification(`  ${'x'.repeat(20)}  `), 'x'.repeat(20));
});

test('motif de rejet : seuil de 15 caractères', () => {
  assert.throws(
    () => assertValidRejectReason('x'.repeat(14)),
    (e: unknown) => e instanceof Error && (e as { statusCode?: number }).statusCode === 422,
  );
  assert.equal(assertValidRejectReason('y'.repeat(15)), 'y'.repeat(15));
});

test('isAttestationApproved : legacy sans champ = approuvée, statuts explicites respectés', () => {
  assert.equal(isAttestationApproved(undefined), true);
  assert.equal(isAttestationApproved(null), true);
  assert.equal(isAttestationApproved('approved'), true);
  assert.equal(isAttestationApproved('pending_approval'), false);
  assert.equal(isAttestationApproved('rejected'), false);
});

test('normalizeRemediationFlag retire les tirets et rejette les formes dangereuses', () => {
  assert.equal(normalizeRemediationFlag('-DisableRdp'), 'DisableRdp');
  assert.equal(normalizeRemediationFlag('  InstallSysmon '), 'InstallSysmon');
  assert.equal(normalizeRemediationFlag('--Force'), 'Force');
  for (const bad of ['', '   ', '-DisableRdp; rm -rf', 'Disable Rdp', '-1abc', 'x'.repeat(65)]) {
    assert.throws(
      () => normalizeRemediationFlag(bad),
      (e: unknown) => e instanceof Error && (e as { statusCode?: number }).statusCode === 422,
      `devrait rejeter : ${JSON.stringify(bad)}`,
    );
  }
});
