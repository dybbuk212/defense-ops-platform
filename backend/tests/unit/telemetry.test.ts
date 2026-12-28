/**
 * Télémétrie réseau : classification FIPS des suites TLS, escalade
 * Suricata (sévérité 1 / non-FIPS), parsing eve brut (alert + tls),
 * charge utile Velociraptor, garde production OLLAMA interne, bundle OSCAL.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  classifySuricataTelemetry,
  isFipsCompliantCipher,
  normalizeCipherName,
  telemetrySeverityToIncident,
} from '../../src/modules/traffic/telemetry-ingestion.service.js';
import { parseEveRawLines } from '../../src/modules/webhooks/collectors.js';
import { buildCollectPayload, isVelociraptorConfigured } from '../../src/services/velociraptor.client.js';
import { isInternalServiceUrl, loadConfig, productionSafetyIssues } from '../../src/config/index.js';
import { buildOscalBundle, OSCAL_FILENAMES } from '../../src/modules/reports/oscal.js';

test('FIPS : les 6 suites approuvées passent, les suites faibles/non validées échouent', () => {
  for (const cipher of [
    'TLS_AES_256_GCM_SHA384',
    'TLS_AES_128_GCM_SHA256',
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
    'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  ]) {
    assert.equal(isFipsCompliantCipher(cipher), true, cipher);
  }
  assert.equal(isFipsCompliantCipher('TLS_RSA_WITH_AES_256_GCM_SHA384'), false);
  assert.equal(isFipsCompliantCipher('RC4-SHA'), false);
  assert.equal(isFipsCompliantCipher('DES-CBC3-SHA'), false);
  assert.equal(isFipsCompliantCipher('TLS_CHACHA20_POLY1305_SHA256'), false);
  assert.equal(isFipsCompliantCipher(undefined), null);
  assert.equal(isFipsCompliantCipher(''), null);
});

test('FIPS : alias OpenSSL normalisés vers les noms IANA de Suricata', () => {
  assert.equal(normalizeCipherName('TLS13-AES256-GCM-SHA384'), 'TLS_AES_256_GCM_SHA384');
  assert.equal(isFipsCompliantCipher('tls13-aes128-gcm-sha256'), true);
  assert.equal(normalizeCipherName('  TLS_AES_128_GCM_SHA256 '), 'TLS_AES_128_GCM_SHA256');
});

test('classification : alerte sévérité 1 → escalade, catégorie et signature conservées', () => {
  const cls = classifySuricataTelemetry({
    event_type: 'alert', src_ip: '10.0.0.5', dest_ip: '10.0.0.9', proto: 'TCP',
    alert: { signature: 'ET C2 Beacon', signature_id: 2012345, severity: 1, category: 'C2' },
  });
  assert.equal(cls.isAlert, true);
  assert.equal(cls.shouldEscalate, true);
  assert.equal(cls.severity, 1);
  assert.equal(cls.category, 'C2');
  assert.equal(cls.signatureId, '2012345');
  assert.equal(cls.source, 'suricata');
  assert.equal(telemetrySeverityToIncident(cls.severity), 'critical');
});

test('classification : TLS non-FIPS sans alerte → sévérité 1, catégorie SC.L2-3.13.11, escalade', () => {
  const cls = classifySuricataTelemetry({
    event_type: 'tls', src_ip: '10.0.0.5', dest_ip: '10.0.0.9', dest_port: 443,
    tls: { version: 'TLS 1.2', cipher: 'TLS_RSA_WITH_AES_256_GCM_SHA384' },
  });
  assert.equal(cls.isAlert, false);
  assert.equal(cls.fipsCompliant, false);
  assert.equal(cls.severity, 1);
  assert.equal(cls.shouldEscalate, true);
  assert.equal(cls.store, true);
  assert.equal(cls.category, 'CMMC-SC.L2-3.13.11 Non-FIPS Cipher Detected');
});

test('classification : TLS conforme sans alerte → non stocké (anti-flood) ; alerte sev 3 → pas d’escalade', () => {
  const tlsOnly = classifySuricataTelemetry({
    event_type: 'tls', dest_ip: '10.0.0.9',
    tls: { version: 'TLS 1.3', cipher: 'TLS_AES_256_GCM_SHA384' },
  });
  assert.equal(tlsOnly.fipsCompliant, true);
  assert.equal(tlsOnly.store, false);
  assert.equal(tlsOnly.shouldEscalate, false);

  const alert3 = classifySuricataTelemetry({
    event_type: 'alert', alert: { signature: 'Possible scan', severity: 3 },
    tls: { cipher: 'TLS_AES_128_GCM_SHA256' },
  });
  assert.equal(alert3.store, true);
  assert.equal(alert3.shouldEscalate, false);
  assert.equal(alert3.severity, 3);
  assert.equal(telemetrySeverityToIncident(3), 'medium');
  assert.equal(telemetrySeverityToIncident(2), 'high');
  assert.equal(telemetrySeverityToIncident(4), 'low');
});

test('classification : sévérité bornée 1..4 et source tshark si preuve pcap jointe', () => {
  const cls = classifySuricataTelemetry({
    event_type: 'alert', alert: { signature: 'X', severity: 9 },
    pcap_metadata: { sha256: 'a'.repeat(64), storage_ref: '/vault/x.pcap' },
  });
  assert.equal(cls.severity, 4);
  assert.equal(cls.source, 'tshark');
});

test('parseEveRawLines : alert + tls conservés, flow et lignes tronquées ignorés', () => {
  const text = [
    JSON.stringify({ event_type: 'alert', alert: { signature: 'A', severity: 1 } }),
    JSON.stringify({ event_type: 'tls', tls: { cipher: 'TLS_AES_256_GCM_SHA384' } }),
    JSON.stringify({ event_type: 'flow', src_ip: '10.0.0.1' }),
    '{tronqué',
    '',
  ].join('\n');
  const events = parseEveRawLines(text);
  assert.equal(events.length, 2);
  assert.equal(events[0]!.event_type, 'alert');
  assert.equal(events[1]!.event_type, 'tls');
});

test('velociraptor : charge utile CollectArtifact et état de configuration', () => {
  assert.deepEqual(buildCollectPayload({ clientId: 'C.123', artifactName: 'Windows.System.Pslist' }), {
    client_id: 'C.123',
    artifacts: ['Windows.System.Pslist'],
    urgent: true,
  });
  const base = loadConfig();
  assert.equal(isVelociraptorConfigured({ ...base, VELOCIRAPTOR_API_TOKEN: '' }), false);
  assert.equal(isVelociraptorConfigured({ ...base, VELOCIRAPTOR_API_TOKEN: 'jeton-interne' }), true);
});

test('garde production : OLLAMA_BASE_URL externe refusé, interne accepté', () => {
  assert.equal(isInternalServiceUrl('http://127.0.0.1:11434'), true);
  assert.equal(isInternalServiceUrl('http://ollama:11434'), true);
  assert.equal(isInternalServiceUrl('http://10.0.0.50:11434'), true);
  assert.equal(isInternalServiceUrl('http://192.168.10.5:11434'), true);
  assert.equal(isInternalServiceUrl('https://api.example.com'), false);
  assert.equal(isInternalServiceUrl('pas-une-url'), false);

  const base = loadConfig();
  const prod = {
    ...base,
    isProd: true,
    AI_PROVIDER: 'ollama' as const,
    JWT_SECRET: 'x'.repeat(40),
    AUDIT_HMAC_KEY: 'cle-audit-interne-de-test-1234',
    WINRM_PASSWORD: 'valeur-test-interne',
    AD_BIND_PASSWORD: 'valeur-test-interne',
    PFSENSE_API_KEY: 'valeur-test-interne',
    WAZUH_API_PASSWORD: 'valeur-test-interne',
  };
  const external = productionSafetyIssues({ ...prod, OLLAMA_BASE_URL: 'https://llm.public.example' });
  assert.equal(external.some((i) => i.includes('OLLAMA_BASE_URL')), true);
  const internal = productionSafetyIssues({ ...prod, OLLAMA_BASE_URL: 'http://ollama:11434' });
  assert.equal(internal.some((i) => i.includes('OLLAMA_BASE_URL')), false);
});

test('oscal bundle : SSP + POA&M encapsulés, format versionné, nom de fichier', () => {
  assert.equal(OSCAL_FILENAMES.bundle, 'oscal-bundle.json');
  const bundle = buildOscalBundle({
    generatedAt: '2026-12-28T00:00:00.000Z',
    systemSecurityPlan: { 'system-security-plan': { uuid: 'ssp-1' } },
    poamDocument: { 'plan-of-action-and-milestones': { uuid: 'poam-1' } },
  });
  assert.equal(bundle['format'], 'oscal-1.1.3-json');
  assert.equal(bundle['generatedAt'], '2026-12-28T00:00:00.000Z');
  assert.deepEqual(Object.keys(bundle['systemSecurityPlan'] as object), ['system-security-plan']);
  assert.deepEqual(Object.keys(bundle['poamDocument'] as object), ['plan-of-action-and-milestones']);
});
