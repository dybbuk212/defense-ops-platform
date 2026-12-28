/**
 * Import vulnérabilités scanner (2.9.0) : bandes CVSS, sévérité dérivée,
 * parseurs OpenVAS JSON (alias d'export) et Nuclei JSONL, seuil d'ouverture
 * automatique de POA&M. Persistance transactionnelle couverte en
 * intégration PostgreSQL.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeFinding,
  parseNucleiFindings,
  parseOpenVasFindings,
  severityForCvss,
  shouldAutoOpenPoam,
} from '../../src/modules/audit/vuln-importer.service.js';

const is422 = (e: unknown): boolean =>
  e instanceof Error && (e as { statusCode?: number }).statusCode === 422;

test('severityForCvss : bandes aux bornes', () => {
  assert.equal(severityForCvss(10), 'critical');
  assert.equal(severityForCvss(9.0), 'critical');
  assert.equal(severityForCvss(8.9), 'high');
  assert.equal(severityForCvss(7.0), 'high');
  assert.equal(severityForCvss(6.9), 'medium');
  assert.equal(severityForCvss(4.0), 'medium');
  assert.equal(severityForCvss(3.9), 'low');
  assert.equal(severityForCvss(0), 'low');
});

test('shouldAutoOpenPoam : critique/élevé ou CVSS ≥ 7 uniquement', () => {
  assert.equal(shouldAutoOpenPoam({ severity: 'critical', cvss: null }), true);
  assert.equal(shouldAutoOpenPoam({ severity: 'high', cvss: null }), true);
  assert.equal(shouldAutoOpenPoam({ severity: 'medium', cvss: 7.5 }), true);
  assert.equal(shouldAutoOpenPoam({ severity: 'medium', cvss: 6.9 }), false);
  assert.equal(shouldAutoOpenPoam({ severity: 'low', cvss: null }), false);
});

test('normalizeFinding : alias export, casse CVE, sévérité dérivée du CVSS', () => {
  const f = normalizeFinding(
    { CVE: 'cve-2021-44228', hostname: 'srv-log', port: '8080', cvss_score: '9.8', nvt: { name: 'Log4Shell RCE' } },
    'openvas',
  );
  assert.equal(f.cveId, 'CVE-2021-44228');
  assert.equal(f.host, 'srv-log');
  assert.equal(f.port, 8080);
  assert.equal(f.cvss, 9.8);
  assert.equal(f.severity, 'critical');
  assert.equal(f.title, 'Log4Shell RCE');
  assert.equal(f.scanner, 'openvas');
});

test('normalizeFinding : rejette CVSS hors plage, hôte manquant, sévérité inconnue', () => {
  assert.throws(() => normalizeFinding({ cveId: 'CVE-2024-0001', host: 'h', cvss: 11 }, 'openvas'), is422);
  assert.throws(() => normalizeFinding({ cveId: 'CVE-2024-0001', cvss: 5 }, 'openvas'), is422);
  assert.throws(() => normalizeFinding({ cveId: 'CVE-2024-0001', host: 'h', severity: 'catastrophique' }, 'openvas'), is422);
  assert.throws(() => normalizeFinding({ cveId: 'CVE-24-1', host: 'h' }, 'openvas'), is422);
});

test('normalizeFinding est idempotente (forme canonique ré-normalisable)', () => {
  const once = normalizeFinding({ cveId: 'CVE-2023-12345', host: 'db1', port: 5432, cvss: 7.5, title: 'X' }, 'wazuh-vuln');
  const twice = normalizeFinding(once as unknown as Record<string, unknown>, once.scanner);
  assert.deepEqual(twice, once);
});

test('parseOpenVasFindings : conteneur results[] et tableau brut', () => {
  const fromResults = parseOpenVasFindings({
    results: [{ CVE: 'CVE-2022-22965', ip: '10.0.0.9', port: 443, cvss: 9.8, name: 'Spring4Shell' }],
  });
  assert.equal(fromResults.length, 1);
  assert.equal(fromResults[0]?.host, '10.0.0.9');
  assert.equal(fromResults[0]?.severity, 'critical');

  const fromArray = parseOpenVasFindings([{ cveId: 'CVE-2020-9999', host: 'nas', title: 'T', severity: 'Low' }]);
  assert.equal(fromArray[0]?.severity, 'low');

  assert.throws(() => parseOpenVasFindings({ nope: true }), is422);
});

test('parseNucleiFindings : CVE des tags, port d’URL, repli template, CVSS absent préservé', () => {
  const jsonl = [
    JSON.stringify({
      templateID: 'cve-2021-44228',
      info: {
        name: 'Log4Shell',
        severity: 'critical',
        tags: 'cve,cve-2021-44228,log4j',
        classification: { 'cvss-score': 10 },
      },
      host: 'https://srv.example:8443/',
    }),
    '',
    JSON.stringify({
      templateID: 'exposed-panels',
      info: { name: 'Panneau exposé', severity: 'info', tags: '' },
      url: 'http://10.0.0.5/admin',
    }),
  ].join('\n');

  const findings = parseNucleiFindings(jsonl);
  assert.equal(findings.length, 2);
  assert.equal(findings[0]?.cveId, 'CVE-2021-44228');
  assert.equal(findings[0]?.host, 'srv.example');
  assert.equal(findings[0]?.port, 8443);
  assert.equal(findings[0]?.cvss, 10);
  assert.equal(findings[0]?.scanner, 'nuclei');
  assert.equal(findings[1]?.cveId, 'NUCLEI-EXPOSED-PANELS');
  assert.equal(findings[1]?.severity, 'low');
  assert.equal(findings[1]?.cvss, null);
});

test('parseNucleiFindings : ligne malformée rejetée avec son numéro', () => {
  const bad = `${JSON.stringify({ templateID: 'x', info: { name: 'a', severity: 'low' }, host: 'h1' })}\n{pas du json}\n`;
  assert.throws(() => parseNucleiFindings(bad), /ligne 2/);
});
