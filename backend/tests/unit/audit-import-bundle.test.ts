/**
 * Import de bundle JSON direct (2.8.0) : normalisation MeraglimFSO
 * FAIL → FAILED, validation pure du bundle et schéma HTTP de
 * POST /api/audit/import-bundle (utilisé par le smoke test Windows, qui
 * n'a pas accès au système de fichiers de l'API). La couche SQL transactionnelle
 * est couverte par les tests d'intégration PostgreSQL du mainteneur.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeDerivedResult,
  validateDerivedBundle,
  type DerivedBundle,
} from '../../src/modules/audit/audit.service.js';
import { schemas } from '../../src/modules/audit/audit.controller.js';

function minimalBundle(): DerivedBundle {
  return {
    controls: {
      runId: 'abc12345',
      host: 'POSTE-TEST',
      controls: [
        {
          ControlId: 'Lsa_RestrictAnonymous',
          Phase: 'Identite',
          Title: 'Restriction anonyme',
          Severity: 'High',
          Result: 'FAIL',
          Previous: '',
          Current: '0',
          Detail: 'Échec constaté sur le poste de test.',
          Nist800171: '3.1.1',
          Cmmc: 'AC.L2-3.1.1',
        },
        {
          ControlId: 'AutoPlay_Disabled',
          Phase: 'Surface',
          Title: 'AutoPlay désactivé',
          Severity: 'Medium',
          Result: 'PASS',
          Previous: '1',
          Current: '0',
          Detail: 'Déjà conforme.',
          Nist800171: '3.1.1',
          Cmmc: 'AC.L2-3.1.1',
        },
      ],
    },
    practices: { practices: [] },
    runs: {
      runs: [
        {
          runId: 'abc12345',
          host: 'POSTE-TEST',
          mode: 'Audit',
          profile: 'DefenseStandard',
          scriptVersion: '4.3.0-DEFENSE',
          generatedAt: '2026-12-28T08:00:00.000Z',
          score: { ControlsEvaluated: 2, Pass: 1, Failed: 1 },
        },
      ],
    },
    poam: { items: [] },
  };
}

test('normalizeDerivedResult : FAIL (MeraglimFSO) devient FAILED (schéma), casse tolérée', () => {
  assert.equal(normalizeDerivedResult('FAIL'), 'FAILED');
  assert.equal(normalizeDerivedResult(' fail '), 'FAILED');
  assert.equal(normalizeDerivedResult('PASS'), 'PASS');
  assert.equal(normalizeDerivedResult(undefined), '');
});

test('validateDerivedBundle : accepte un bundle minimal de poste (FAIL inclus)', () => {
  assert.doesNotThrow(() => validateDerivedBundle(minimalBundle()));
});

test('validateDerivedBundle : refuse résultat inconnu, ControlId absent et run non daté', () => {
  const unknown = minimalBundle();
  (unknown.controls.controls[0] as Record<string, unknown>)['Result'] = 'BROKEN';
  assert.throws(() => validateDerivedBundle(unknown), /résultat inconnu/);

  const noId = minimalBundle();
  delete (noId.controls.controls[0] as Record<string, unknown>)['ControlId'];
  assert.throws(() => validateDerivedBundle(noId), /sans ControlId/);

  const noDate = minimalBundle();
  (noDate.runs.runs[0] as Record<string, unknown>)['generatedAt'] = 'pas-une-date';
  assert.throws(() => validateDerivedBundle(noDate), /generatedAt invalide/);
});

test('schéma importBundleBody : defaults practices/poam, rejette un bundle sans contrôles', () => {
  const parsed = schemas.importBundleBody.safeParse({
    controls: { runId: 'abc12345', host: 'POSTE-TEST', controls: [{ ControlId: 'X1', Result: 'PASS' }] },
    runs: {
      runs: [
        {
          runId: 'abc12345',
          host: 'POSTE-TEST',
          mode: 'Audit',
          profile: 'DefenseStandard',
          generatedAt: '2026-12-28T08:00:00.000Z',
        },
      ],
    },
  });
  assert.equal(parsed.success, true);
  if (parsed.success) {
    assert.deepEqual(parsed.data.practices, { practices: [] });
    assert.deepEqual(parsed.data.poam, { items: [] });
  }

  const rejected = schemas.importBundleBody.safeParse({
    controls: { runId: 'abc12345', host: 'POSTE-TEST', controls: [] },
    runs: { runs: [] },
  });
  assert.equal(rejected.success, false);
});
