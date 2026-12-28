/**
 * Gouvernance métier 2.7.0 : gate de re-test POA&M, décroissance de fraîcheur
 * 30 jours, validation des attestations. Fonctions pures uniquement — la
 * couche SQL (closePoamWithVerification, sweep, pollers) est couverte par les
 * smokes d'API et la revue, comme les autres services DB du dépôt.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  decidePoamClosure,
  classifyControlEvidence,
  type ControlEvidence,
} from '../../src/modules/audit/audit-governance.service.js';
import { normalizeAttestationInput } from '../../src/modules/audit/attestation.service.js';

const DAY = 86_400_000;
const NOW = Date.parse('2026-12-28T12:00:00Z');

test('gate POA&M : refus sans PASS post-remédiation ni justification (409 côté service)', () => {
  const d = decidePoamClosure({
    status: 'Open',
    openedAtMs: NOW - 2 * DAY,
    latestPass: null,
    justification: '',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(d.allowed, false);
  if (!d.allowed) assert.equal(d.alreadyClosed, false);
});

test('gate POA&M : PASS frais postérieur à l’ouverture -> technical_retest', () => {
  const d = decidePoamClosure({
    status: 'InProgress',
    openedAtMs: NOW - 5 * DAY,
    latestPass: { resultId: 42, checkedAtMs: NOW - 3600_000 },
    justification: '',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(d.allowed, true);
  if (d.allowed) {
    assert.equal(d.closureType, 'technical_retest');
    assert.equal(d.verifiedByResultId, 42);
  }
});

test('gate POA&M : PASS antérieur à l’ouverture ou périmé -> refus sans justification', () => {
  const beforeOpen = decidePoamClosure({
    status: 'Open',
    openedAtMs: NOW - 2 * DAY,
    latestPass: { resultId: 7, checkedAtMs: NOW - 10 * DAY },
    justification: '',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(beforeOpen.allowed, false);
  const stalePass = decidePoamClosure({
    status: 'Open',
    openedAtMs: NOW - 90 * DAY,
    latestPass: { resultId: 9, checkedAtMs: NOW - 35 * DAY },
    justification: '',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(stalePass.allowed, false);
});

test('gate POA&M : acceptation de risque seulement si justification ≥ 20 caractères', () => {
  const ok = decidePoamClosure({
    status: 'Open',
    openedAtMs: NOW - 10 * DAY,
    latestPass: null,
    justification: 'Compensating physical media destruction log signed by FSO.',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(ok.allowed, true);
  if (ok.allowed) assert.equal(ok.closureType, 'risk_acceptance');
  const short = decidePoamClosure({
    status: 'Open',
    openedAtMs: NOW - 10 * DAY,
    latestPass: null,
    justification: 'trop court',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(short.allowed, false);
});

test('gate POA&M : déjà Closed -> refus déjà-clôturé même avec PASS frais', () => {
  const d = decidePoamClosure({
    status: 'Closed',
    openedAtMs: NOW - 5 * DAY,
    latestPass: { resultId: 1, checkedAtMs: NOW },
    justification: 'raison suffisante mais déjà clos',
    staleDays: 30,
    nowMs: NOW,
  });
  assert.equal(d.allowed, false);
  if (!d.allowed) assert.equal(d.alreadyClosed, true);
});

test('fraîcheur : PASS > 30 j décroît en stalePass et sort du score effectif', () => {
  const rows: ControlEvidence[] = [
    { controlId: 'AC.L2-3.1.1', latestResult: 'PASS', latestCheckedAtMs: NOW - 5 * DAY },
    { controlId: 'AC.L2-3.1.2', latestResult: 'PASS', latestCheckedAtMs: NOW - 35 * DAY },
    { controlId: 'AU.L2-3.3.1', latestResult: 'FAILED', latestCheckedAtMs: NOW - 5 * DAY },
    { controlId: 'PE.L2-3.10.1', latestResult: null, latestCheckedAtMs: null },
  ];
  const s = classifyControlEvidence(rows, 30, NOW);
  assert.equal(s.totalControls, 4);
  assert.equal(s.freshPass, 1);
  assert.equal(s.stalePass, 1);
  assert.equal(s.fail, 1);
  assert.equal(s.notEvaluated, 1);
  assert.equal(s.effectiveScorePercent, 33.3);
  assert.equal(s.staleControls.length, 1);
  assert.equal(s.staleControls[0]!.controlId, 'AC.L2-3.1.2');
  assert.equal(s.staleControls[0]!.daysOld, 35);
});

test('fraîcheur : SKIPPED = non évalué ; WOULD_CHANGE/APPLIED = évalués non-PASS (comme computeConformity)', () => {
  const rows: ControlEvidence[] = [
    { controlId: 'A', latestResult: 'SKIPPED', latestCheckedAtMs: NOW },
    { controlId: 'B', latestResult: 'WOULD_CHANGE', latestCheckedAtMs: NOW },
    { controlId: 'C', latestResult: 'APPLIED', latestCheckedAtMs: NOW },
  ];
  const s = classifyControlEvidence(rows, 30, NOW);
  assert.equal(s.notEvaluated, 1);
  assert.equal(s.fail, 2);
  assert.equal(s.effectiveScorePercent, 0);
});

const validAttestation = {
  practiceId: 'pe.l2-3.10.1',
  artifactTitle: 'Plan de sécurité physique 2026',
  artifactType: 'policy_sop',
  artifactSha256: 'A'.repeat(64),
  storageRef: 'vault/enclave/pe-plan-2026.pdf',
  reviewNotes: 'Revue annuelle signée par le RSSI le 20/12/2026.',
};

test('attestation : normalisation (majuscules, SHA minuscule, expiration +365 j par défaut)', () => {
  const n = normalizeAttestationInput(validAttestation, NOW);
  assert.equal(n.practiceId, 'PE.L2-3.10.1');
  assert.equal(n.artifactSha256, 'a'.repeat(64));
  assert.equal(n.expiresAt, new Date(NOW + 365 * DAY).toISOString());
});

test('attestation : refus SHA non-hex, notes courtes, pratique mal formée, type inconnu', () => {
  assert.throws(() => normalizeAttestationInput({ ...validAttestation, artifactSha256: 'xyz' }, NOW), /SHA-256/);
  assert.throws(() => normalizeAttestationInput({ ...validAttestation, reviewNotes: 'court' }, NOW), /15 caractères/);
  assert.throws(() => normalizeAttestationInput({ ...validAttestation, practiceId: 'XX-1' }, NOW), /practiceId invalide/);
  assert.throws(() => normalizeAttestationInput({ ...validAttestation, artifactType: 'autre' }, NOW), /artifactType/);
});

test('attestation : validDays borné à [1, 365] — jamais d’approbation perpétuelle', () => {
  assert.equal(normalizeAttestationInput({ ...validAttestation, validDays: 9999 }, NOW).validDays, 365);
  assert.equal(normalizeAttestationInput({ ...validAttestation, validDays: 0 }, NOW).validDays, 365);
  assert.equal(normalizeAttestationInput({ ...validAttestation, validDays: 90 }, NOW).expiresAt, new Date(NOW + 90 * DAY).toISOString());
});
