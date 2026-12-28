/**
 * OSCAL : documents SSP / POA&M / assessment-results structurellement
 * valides, déterministes (UUID stables), dérivés des données en base.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildOscalAssessmentResults,
  buildOscalPoam,
  buildOscalSsp,
  deterministicUuid,
} from '../../src/modules/reports/oscal.js';
import type { AssessmentResult, Control, PoamItem } from '../../src/modules/audit/audit.types.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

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

test('uuid déterministes : stables et bien formés', () => {
  assert.equal(deterministicUuid('ssp:test'), deterministicUuid('ssp:test'));
  assert.match(deterministicUuid('ssp:test'), UUID_RE);
  assert.notEqual(deterministicUuid('a'), deterministicUuid('b'));
});

test('SSP : control-implementations alignés sur les contrôles, pratiques en minuscules', () => {
  const doc = buildOscalSsp({ orgName: 'Acme', generatedAt: '2026-12-28T00:00:00Z', runId: 'run-1', controls });
  const ssp = doc['system-security-plan'] as Record<string, any>;
  assert.ok(ssp);
  assert.match(ssp['uuid'] as string, UUID_RE);
  assert.equal(ssp['metadata']['oscal-version'], '1.1.3');
  assert.equal(ssp['control-implementations'].length, 2);
  const si = ssp['control-implementations'].find((c: any) => c['control-id'] === 'si-14-06');
  assert.equal(si['implemented-requirements'].length, 2);
  assert.equal(si['implemented-requirements'][0]['control-id'], 'si.l2-3.14.6');
  assert.ok(ssp['import-profile']['include-controls'][0]['with-ids'].includes('si-14-06'));
});

test('POA&M OSCAL : sévérité en props, date d\'échéance portée, jalons présents', () => {
  const items: PoamItem[] = [{
    id: 'POAM-1', weakness: 'TLS 1.0 encore accepté', controlId: 'SC-08', practiceId: 'SC.L2-3.13.8',
    title: 'TLS obsolète', severity: 'High', currentState: 'Migration planifiée', owner: 'ISSO',
    status: 'Open', openedAt: '2026-12-01', dueDate: '2027-03-01', closedAt: null, milestonePct: 25, notes: '',
  }];
  const doc = buildOscalPoam({ orgName: 'Acme', generatedAt: '2026-12-28T00:00:00Z', items });
  const poams = (doc['plan-of-action-and-milestones'] as any).poams;
  assert.equal(poams.length, 1);
  const item = poams[0].item;
  assert.equal(item['scheduled-completion-date'], '2027-03-01');
  assert.ok(item.props.some((p: any) => p.name === 'severity' && p.value === 'High'));
  assert.ok(item.props.some((p: any) => p.name === 'cmmc-practice' && p.value === 'SC.L2-3.13.8'));
  assert.equal(item.milestones.length, 1);
});

test('assessment-results : une observation par résultat, run traçable', () => {
  const results: AssessmentResult[] = [
    { controlId: 'CMMC-01', result: 'PASS', previous: 'PASS', current: 'PASS', detail: '', severity: 'Medium' },
    { controlId: 'SI-14-06', result: 'FAILED', previous: 'PASS', current: 'FAIL', detail: 'TLS non-FIPS détecté', severity: 'High' },
  ];
  const doc = buildOscalAssessmentResults({ orgName: 'Acme', generatedAt: '2026-12-28T00:00:00Z', runId: 'run-1', host: 'POSTE-01', mode: 'Audit', results });
  const ar = doc['assessment-results'] as any;
  assert.equal(ar.results[0].observations.length, 2);
  assert.equal(ar.metadata.props.find((p: any) => p.name === 'run-id').value, 'run-1');
  assert.equal(ar.results[0].observations[1].props.find((p: any) => p.name === 'result').value, 'FAILED');
});
