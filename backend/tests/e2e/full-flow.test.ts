/**
 * Test de bout en bout du parcours de crise complet.
 * Nécessite une pile vivante (base + API) ET un compte MFA :
 *   E2E_EMAIL / E2E_PASSWORD / E2E_TOTP_SECRET
 * Sans ces variables, le test est explicitement `skip` (jamais vert par défaut).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHmac } from 'node:crypto';

const BASE = process.env['E2E_BASE_URL'] ?? 'http://127.0.0.1:4000';
const EMAIL = process.env['E2E_EMAIL'];
const PASSWORD = process.env['E2E_PASSWORD'];
const SECRET = process.env['E2E_TOTP_SECRET'];

function totp(secret: string): string {
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret.replace(/[=\s]/g, '').toUpperCase()) {
    bits += B32.indexOf(ch).toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const digest = createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const off = digest[digest.length - 1]! & 0x0f;
  const bin = ((digest[off]! & 0x7f) << 24) | ((digest[off + 1]! & 0xff) << 16) | ((digest[off + 2]! & 0xff) << 8) | (digest[off + 3]! & 0xff);
  return String(bin % 1_000_000).padStart(6, '0');
}

async function api(path: string, init: RequestInit = {}, token = ''): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${BASE}/api${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
  });
  const text = await res.text();
  return { status: res.status, body: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
}

test('parcours complet : login MFA → incident → playbook → rapport → chaîne', async (t) => {
  if (!EMAIL || !PASSWORD || !SECRET) {
    return t.skip('E2E_EMAIL / E2E_PASSWORD / E2E_TOTP_SECRET non fournis');
  }
  const login = await api('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email: EMAIL, password: PASSWORD, totp: totp(SECRET) }),
  });
  assert.equal(login.status, 200, `login : ${JSON.stringify(login.body)}`);
  const token = String(login.body['accessToken']);

  const incident = await api('/incidents', { method: 'POST', body: JSON.stringify({ title: 'E2E rançongiciel', severity: 'high', playbookId: 'ransomware' }) }, token);
  assert.equal(incident.status, 201);
  const id = String(incident.body['id']);

  const run = await api(`/incidents/${id}/playbook`, { method: 'POST', body: JSON.stringify({ playbookId: 'ransomware', dryRun: true }) }, token);
  assert.equal(run.status, 200);
  assert.ok(Array.isArray(run.body['steps']));

  const report = await api('/reports/generate', { method: 'POST', body: JSON.stringify({ type: 'ssp', format: 'pdf' }) }, token);
  assert.equal(report.status, 201);

  const chain = await api('/audit/chain', {}, token);
  assert.equal(chain.body['valid'], true);
});
