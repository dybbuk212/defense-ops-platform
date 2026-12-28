/**
 * Blind spots audit v2.5.0 :
 *  - garde FIPS crypto (SC.L2-3.13.11) opt-in dans productionSafetyIssues ;
 *  - comptabilité de couverture 44 contrôles → pratiques du référentiel
 *    (techniques / organisationnelles / restantes, sans double comptage) ;
 *  - props de couverture dans le SSP OSCAL (validité catalogue préservée).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isFipsCryptoEnabled, loadConfig, productionSafetyIssues } from '../../src/config/index.js';
import { summarizePracticeCoverage } from '../../src/modules/reports/org-gaps.js';
import { buildOscalSsp } from '../../src/modules/reports/oscal.js';
import type { AssessmentResult, Control } from '../../src/modules/audit/audit.types.js';

test('isFipsCryptoEnabled : 1 = FIPS, 0 ou exception = non-FIPS (jamais de crash)', () => {
  assert.equal(isFipsCryptoEnabled(() => 1), true);
  assert.equal(isFipsCryptoEnabled(() => 0), false);
  assert.equal(
    isFipsCryptoEnabled(() => {
      throw new Error('provider absent');
    }),
    false,
  );
});

test('productionSafetyIssues : REQUIRE_FIPS_CRYPTO bloque sans mode FIPS, laisse passer avec', () => {
  const base = loadConfig();
  const prod = {
    ...base,
    isProd: true,
    JWT_SECRET: 'x'.repeat(40),
    AUDIT_HMAC_KEY: 'cle-audit-interne-de-test-1234',
    WINRM_PASSWORD: 'valeur-test-interne',
    AD_BIND_PASSWORD: 'valeur-test-interne',
    PFSENSE_API_KEY: 'valeur-test-interne',
    WAZUH_API_PASSWORD: 'valeur-test-interne',
  };
  const requiredNoFips = productionSafetyIssues(
    { ...prod, REQUIRE_FIPS_CRYPTO: true },
    { fipsEnabled: false },
  );
  assert.equal(requiredNoFips.some((i) => i.includes('SC.L2-3.13.11')), true);

  const requiredWithFips = productionSafetyIssues(
    { ...prod, REQUIRE_FIPS_CRYPTO: true },
    { fipsEnabled: true },
  );
  assert.equal(requiredWithFips.some((i) => i.includes('FIPS')), false);

  const optionalNoFips = productionSafetyIssues(
    { ...prod, REQUIRE_FIPS_CRYPTO: false },
    { fipsEnabled: false },
  );
  assert.equal(optionalNoFips.some((i) => i.includes('FIPS')), false);
});

test('couverture des pratiques : union sans double comptage, restantes listées explicitement', () => {
  const practices = [
    { practiceId: 'CM.L2-3.4.1', controls: ['CM-01'] },
    { practiceId: 'SI.L2-3.14.6', controls: ['SI-14-06'] },
    { practiceId: 'AT.L2-3.2.1', controls: [] },
    { practiceId: 'IR.L2-3.6.3', controls: [] },
    { practiceId: 'PE.L2-3.10.1', controls: [] },
  ];
  const gaps = [{ practice: 'AT.L2-3.2.1' }, { practice: 'IR.L2-3.6.3' }, { practice: 'HORS-REFERENTIEL' }];
  const summary = summarizePracticeCoverage(practices, gaps);
  assert.equal(summary.total, 5);
  assert.equal(summary.technical, 2);
  assert.equal(summary.organizational, 2); // HORS-REFERENTIEL ignoré (pas au référentiel)
  assert.equal(summary.accounted, 4);
  assert.equal(summary.unaccounted, 1);
  assert.deepEqual(summary.unaccountedIds, ['PE.L2-3.10.1']);

  // Recouvrement : une pratique à la fois technique et organisationnelle compte une fois.
  const overlap = summarizePracticeCoverage(
    [{ practiceId: 'MA.L2-3.7.1', controls: ['MA-01'] }],
    [{ practice: 'MA.L2-3.7.1' }],
  );
  assert.equal(overlap.accounted, 1);
  assert.equal(overlap.unaccounted, 0);
});

const controls: Array<Control & { result?: AssessmentResult['result'] }> = [
  {
    controlId: 'CMMC-01', phase: 'P1', title: 'Inventaire des logiciels', severity: 'Medium',
    cis: null, nist: null, nist800171: 'CM.L2-3.4.1', cmmc: ['CM.L2-3.4.1'], result: 'PASS',
  },
  {
    controlId: 'SI-14-06', phase: 'P2', title: 'Surveillance du trafic sortant', severity: 'High',
    cis: null, nist: null, nist800171: 'SI.L2-3.14.6', cmmc: ['SI.L2-3.14.6', 'SC.L2-3.13.1'], result: 'FAILED',
  },
];

test('oscal SSP : props de couverture + pratiques organisationnelles avec preuve attendue', () => {
  const doc = buildOscalSsp({
    orgName: 'Acme',
    generatedAt: '2026-12-28T00:00:00Z',
    runId: 'run-1',
    controls,
    practicesTotal: 110,
    organizationalPractices: [
      { practice: 'AT.L2-3.2.1', family: 'AT', intitule: 'Sensibilisation du personnel', preuveAttendue: 'Registre de formation annuel signé' },
    ],
  });
  const ssp = doc['system-security-plan'] as Record<string, any>;
  const props = ssp['metadata']['props'] as Array<Record<string, string>>;
  assert.equal(props.some((p) => p['name'] === 'practices-total' && p['value'] === '110'), true);
  assert.equal(props.some((p) => p['name'] === 'practices-technical-coverage' && p['value'] === '3'), true);
  const org = props.find((p) => p['name'] === 'organizational-practice');
  assert.equal(org?.['value'], 'AT.L2-3.2.1');
  assert.match(org?.['remarks'] ?? '', /Registre de formation/);
  // Les implémentations restent celles du catalogue (2 contrôles) : validité préservée.
  assert.equal(ssp['control-implementations'].length, 2);
});

test('oscal SSP rétro-compatible : sans pratiques organisationnelles, aucune prop fantôme', () => {
  const doc = buildOscalSsp({ orgName: 'Acme', generatedAt: '2026-12-28T00:00:00Z', runId: 'run-1', controls });
  const ssp = doc['system-security-plan'] as Record<string, any>;
  const props = ssp['metadata']['props'] as Array<Record<string, string>>;
  assert.equal(props.some((p) => p['name'] === 'organizational-practice'), false);
  assert.equal(props.some((p) => p['name'] === 'practices-total'), false);
  assert.equal(props.some((p) => p['name'] === 'run-id' && p['value'] === 'run-1'), true);
});
