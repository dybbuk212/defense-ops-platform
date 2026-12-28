import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resetConfigCache, productionSafetyIssues, loadConfig, type AppConfig } from '../../src/config/index.js';
import { sanitizeFlowId } from '../../src/services/velociraptor.client.js';
import { isFipsApprovedCipher, isFipsCompliantCipher, isValidVelociraptorClientId, FIPS_APPROVED_CIPHERS } from '../../src/modules/traffic/telemetry-ingestion.service.js';
import { redactPii } from '../../src/modules/ai/ai.service.js';

function baseProd(): AppConfig {
  return {
    NODE_ENV: 'production', PORT: 3000, DATABASE_URL: 'postgres://x',
    JWT_SECRET: 'k'.repeat(40), AUDIT_HMAC_ENABLED: true, AUDIT_HMAC_SECRET: 'h'.repeat(40),
    WEBHOOKS_ENABLED: false, WEBHOOK_SECRET: '', SURICATA_EVE_PATH: '',
    WAZUH_ALERTS_POLL_ENABLED: false, WAZUH_ALERTS_FILE: '', WAZUH_API_URL: '',
    IRIS_API_URL: '', SHUFFLE_WEBHOOK_URL: '',
    AI_PROVIDER: 'local', AI_MODEL: 'm', CF_ACCOUNT_ID: 'change-me', CF_SERVICE_TOKEN: 'change-me',
    CF_AI_GATEWAY_URL: 'https://example.workers.dev',
    OLLAMA_BASE_URL: 'http://localhost:11434', OLLAMA_MODEL: 'm', OLLAMA_TIMEOUT_MS: 1000, OLLAMA_API_KEY: '',
    VELOCIRAPTOR_API_URL: '', VELOCIRAPTOR_API_TOKEN: '', VELOCIRAPTOR_VERIFY_TLS: true,
    REQUIRE_FIPS_CRYPTO: false, REQUIRE_FIPS: false,
  };
}
const noFips = { fipsEnabled: false };

test('prod: AUDIT_HMAC_ENABLED doit rester actif', () => {
  const cfg = baseProd(); cfg.AUDIT_HMAC_ENABLED = false;
  assert.ok(productionSafetyIssues(cfg, noFips).some((i) => i.includes('AUDIT_HMAC_ENABLED')));
  cfg.AUDIT_HMAC_ENABLED = true;
  assert.ok(!productionSafetyIssues(cfg, noFips).some((i) => i.includes('AUDIT_HMAC_ENABLED')));
});

test('prod: AI_PROVIDER=cloudflare avec placeholder → bloquant ; local → ok', () => {
  const cfg = baseProd(); cfg.AI_PROVIDER = 'cloudflare';
  const issues = productionSafetyIssues(cfg, noFips).join(' | ');
  assert.match(issues, /CF_SERVICE_TOKEN/);
  assert.match(issues, /CF_AI_GATEWAY_URL|CF_ACCOUNT_ID/);
  cfg.AI_PROVIDER = 'local';
  assert.ok(!productionSafetyIssues(cfg, noFips).some((i) => i.includes('CF_')));
});

test('prod: IRIS/SHUFFLE externes → bloquant ; internes → ok', () => {
  const cfg = baseProd();
  cfg.IRIS_API_URL = 'https://api.example.com/iris';
  cfg.SHUFFLE_WEBHOOK_URL = 'https://hooks.example.com/shuffle';
  const issues = productionSafetyIssues(cfg, noFips).join(' | ');
  assert.match(issues, /IRIS_API_URL/);
  assert.match(issues, /SHUFFLE_WEBHOOK_URL/);
  cfg.IRIS_API_URL = 'http://iris:8080';
  cfg.SHUFFLE_WEBHOOK_URL = 'http://shuffle:3000/api/v1/webhooks/abc';
  assert.ok(!productionSafetyIssues(cfg, noFips).some((i) => i.includes('IRIS') || i.includes('SHUFFLE')));
});

test('config: REQUIRE_FIPS (alias court) fusionné avec REQUIRE_FIPS_CRYPTO', () => {
  process.env.REQUIRE_FIPS = 'true'; process.env.REQUIRE_FIPS_CRYPTO = 'false';
  process.env.NODE_ENV = 'production';
  resetConfigCache();
  const cfg = loadConfig();
  assert.equal(cfg.REQUIRE_FIPS, true);
  assert.ok(productionSafetyIssues(cfg, noFips).some((i) => i.includes('REQUIRE_FIPS')));
  delete process.env.REQUIRE_FIPS; delete process.env.REQUIRE_FIPS_CRYPTO; delete process.env.NODE_ENV;
  resetConfigCache();
});

test('client host [::1] doit être interne (IPv6 loopback à crochets)', () => {
  const cfg = baseProd();
  cfg.IRIS_API_URL = 'http://[::1]:8080/iris';
  assert.ok(!productionSafetyIssues(cfg, noFips).some((i) => i.includes('IRIS_API_URL')));
});

test('fips: suites CBC ECDHE et alias OpenSSL approuvées ; RC4/DES refusés', () => {
  assert.ok(FIPS_APPROVED_CIPHERS.has('TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'));
  assert.ok(isFipsApprovedCipher('TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'));
  assert.ok(isFipsApprovedCipher('ECDHE-RSA-AES256-GCM-SHA384'));
  assert.ok(isFipsApprovedCipher('ECDHE-ECDSA-AES128-SHA256'));
  assert.ok(!isFipsApprovedCipher('TLS_RSA_WITH_RC4_128_SHA'));
  assert.ok(!isFipsApprovedCipher('DES-CBC3-SHA'));
  assert.equal(isFipsApprovedCipher(''), false);
  assert.equal(isFipsCompliantCipher(null), null);
});

test('velociraptor: clientId C.<16 hex> validé, hostname nettoyé', () => {
  assert.ok(isValidVelociraptorClientId('C.abcdef0123456789'));
  assert.ok(isValidVelociraptorClientId('  c.ABCDEF0123456789  '));
  assert.ok(!isValidVelociraptorClientId('abcdef0123456789'));
  assert.ok(!isValidVelociraptorClientId('C.abcdef'));
  assert.ok(!isValidVelociraptorClientId('../etc'));
});

test('velociraptor: sanitizeFlowId borne longueur et caractères de contrôle', () => {
  assert.equal(sanitizeFlowId('  F.abc123456789  '), 'F.abc123456789');
  assert.throws(() => sanitizeFlowId(''));
  assert.throws(() => sanitizeFlowId(undefined));
  assert.throws(() => sanitizeFlowId('x'.repeat(129)));
  assert.throws(() => sanitizeFlowId('F.1\r\nInjected: yes'));
});

test('ai: redactPii masque chemins utilisateur mais préserve SHA-256 et UUID', () => {
  const sha = 'a'.repeat(64);
  const uuid = '550e8400-e29b-41d4-a716-446655440000';
  const out = redactPii(`hash ${sha} session ${uuid} fichier C:\\Users\\jdupont\\Documents\\secret.docx et /home/jdupont/.ssh/id_rsa et bob@corp.local`);
  assert.ok(out.includes(sha), 'le SHA-256 doit rester pour la corrélation');
  assert.ok(out.includes(uuid), "l'UUID doit rester");
  assert.ok(out.includes('[REDACTED_USER]'), 'chemin utilisateur masqué');
  assert.ok(!out.includes('jdupont'), 'nom utilisateur supprimé');
  assert.ok(out.includes('[REDACTED_EMAIL]'));
});
