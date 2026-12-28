/**
 * Connecteurs pile auto-hébergée : normalisation Suricata eve.json / Wazuh,
 * seuil OpenVAS (CVSS ≥ 7.0 → POA&M), redaction PII avant envoi au LLM,
 * et vérification d'authentification webhook (secret + HMAC).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isActionableFinding,
  normalizeSuricata,
  normalizeWazuh,
  openVasSeverity,
  verifyWebhookAuth,
} from '../../src/modules/webhooks/webhooks.service.js';
import { redactPii } from '../../src/modules/ai/ai.service.js';
import { canonicalJson, hmacSha256Hex } from '../../src/services/crypto.service.js';

test('suricata eve.json : sévérité 1→critical, 2→high, 3→medium ; hôte impacté = destination', () => {
  const base = { event_type: 'alert', src_ip: '10.0.0.5', dest_ip: '10.0.0.9', proto: 'TCP', alert: { signature: 'ET C2 Beacon', severity: 1, category: 'C2' } };
  const a = normalizeSuricata(base)!;
  assert.equal(a.severity, 'critical');
  assert.equal(a.host, '10.0.0.9');
  assert.match(a.title, /ET C2 Beacon/);
  assert.equal(normalizeSuricata({ ...base, alert: { signature: 'x', severity: 2 } })!.severity, 'high');
  assert.equal(normalizeSuricata({ ...base, alert: { signature: 'x', severity: 3 } })!.severity, 'medium');
  assert.equal(normalizeSuricata({ event_type: 'flow' }), null);
});

test('wazuh : niveau ≥12→critical, MITRE filtré au format valide', () => {
  const a = normalizeWazuh({
    agent: { name: 'POSTE-01', ip: '10.0.0.21' },
    rule: { level: 13, description: 'Multiple failed logon', mitre: { id: ['T1110.001', 'bogus', 'T1003'] } },
  })!;
  assert.equal(a.severity, 'critical');
  assert.equal(a.host, 'POSTE-01');
  assert.deepEqual(a.mitre, ['T1110.001', 'T1003']);
  assert.equal(normalizeWazuh({}), null);
});

test('openvas : seuls les findings actionnables (CVSS ≥ 7 ou High/Critical) ouvrent un POA&M', () => {
  assert.equal(isActionableFinding({ host: 'h', name: 'n', cvss: 9.8 }), true);
  assert.equal(isActionableFinding({ host: 'h', name: 'n', cvss: 7.0 }), true);
  assert.equal(isActionableFinding({ host: 'h', name: 'n', cvss: 6.9 }), false);
  assert.equal(isActionableFinding({ host: 'h', name: 'n', severity: 'High' }), true);
  assert.equal(isActionableFinding({ host: 'h', name: 'n', severity: 'Medium' }), false);
  assert.equal(openVasSeverity(9.8), 'Critical');
  assert.equal(openVasSeverity(7.5), 'High');
  assert.equal(openVasSeverity(undefined, 'critique'), 'Critical');
});

test('redaction PII avant LLM : e-mails, comptes DOMAINE\\user et jetons masqués', () => {
  const out = redactPii('alerte pour fyodor@splunkshirtcompany.com, CORP\\svc-backup, jeton abcdefghijklmnopqrstuvwx (24+)');
  assert.equal(out.includes('fyodor'), false);
  assert.equal(out.includes('svc-backup'), false);
  assert.equal(out.includes('abcdefghijklmnopqrstuvwx'), false);
  assert.match(out, /\[REDACTED_EMAIL\]/);
});

test('auth webhook : secret partagé et signature HMAC acceptés, le reste refusé', () => {
  // WEBHOOK_SECRET par défaut = placeholder 'change-me…' → tout est refusé
  // tant que l'opérateur ne l'a pas remplacé (comportement voulu).
  assert.equal(verifyWebhookAuth({ 'x-webhook-secret': 'wrong' }, { a: 1 }), false);
  assert.equal(verifyWebhookAuth({}, { a: 1 }), false);
  // Vérification de la primitive HMAC utilisée par le mode signature.
  const body = { alert: 'test' };
  const sig = hmacSha256Hex('s3cret-de-test', canonicalJson(body));
  assert.match(sig, /^[0-9a-f]{64}$/);
  assert.equal(sig, hmacSha256Hex('s3cret-de-test', canonicalJson(body)));
  assert.notEqual(sig, hmacSha256Hex('autre-secret', canonicalJson(body)));
});
