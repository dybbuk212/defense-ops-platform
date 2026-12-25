/**
 * POA&M : la section « pratiques non adressables » doit exister, être dérivée
 * du fichier de configuration, et ne jamais inventer propriétaire ni échéance.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { existsSync } from 'node:fs';
import { organizationalGaps, organizationalGapRows } from '../../src/modules/reports/org-gaps.js';
import { renderTemplate } from '../../src/modules/reports/reports.service.js';

test('le fichier de pratiques non adressables est présent et structuré', () => {
  const gaps = organizationalGaps();
  assert.ok(gaps.length >= 18, `seulement ${gaps.length} pratiques`);
  for (const g of gaps) {
    assert.match(g.practice, /^[A-Z]{2}\.L2-3\.\d+\.\d+$/, g.practice);
    assert.ok(g.intitule.length > 5, g.practice);
    assert.ok(g.preuveAttendue.length > 5, g.practice);
    // Aucun de ces champs ne doit exister : ils relèvent de l'organisation.
    for (const forbidden of ['dueDate', 'owner', 'status', 'severity', 'completionDate']) {
      assert.equal(forbidden in (g as unknown as Record<string, unknown>), false, `${g.practice} contient ${forbidden}`);
    }
  }
});

test('les familles organisationnelles attendues sont couvertes', () => {
  const families = new Set(organizationalGaps().map((g) => g.family));
  for (const expected of ['AT', 'IR', 'MA', 'PS', 'PE', 'RA', 'CA']) {
    assert.ok(families.has(expected), `famille ${expected} absente`);
  }
});

test('les lignes de tableau laissent propriétaire et échéance à renseigner', () => {
  const rows = organizationalGapRows().split('\n');
  assert.equal(rows.length, organizationalGaps().length);
  for (const row of rows) {
    assert.ok(row.endsWith('| ____ | ____ |'), `ligne sans champs à renseigner : ${row}`);
  }
});

test('le gabarit POA&M rend la section sans variable non résolue', () => {
  const md = renderTemplate('poam', {
    org: 'Test SARL',
    generatedAt: '2026-12-25 00:00:00',
    runId: 'run-test',
    poamRows: '| POAM-1 | test | AC.L2-3.1.1 | High | RSSI | Open | 2027-01-31 | 30 % |',
    overdueList: '_Aucun élément en retard._',
    orgGapTable: `| Pratique | Exigence | Preuve attendue | Propriétaire | Échéance |\n|---|---|---|---|---|\n${organizationalGapRows()}`,
    orgGapCount: String(organizationalGaps().length),
  });
  assert.equal(/\{\{\w+\}\}/.test(md), false, 'variable de gabarit non résolue');
  assert.match(md, /Pratiques non adressables par l'outillage \(\d+\)/);
  assert.match(md, /AT\.L2-3\.2\.1/);
  assert.match(md, /\| ____ \| ____ \|/);
});

test("le fichier de configuration est bien celui du dépôt, pas une copie", () => {
  assert.equal(existsSync('../../scripts/meraglim/config/practices-non-adressables.json') || existsSync('../scripts/meraglim/config/practices-non-adressables.json'), true);
});
