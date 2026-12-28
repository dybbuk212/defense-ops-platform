/**
 * Alerting sortant (2.9.0) et vérification de sauvegardes :
 * formats de corps webhook (générique/Slack/Teams), signature HMAC sur le
 * corps exact, dispatch réel vers un serveur HTTP local éphémère, canal
 * `disabled` honnête sans configuration, en-têtes d'archive pg_dump/SQL/
 * gzip/chiffrée, sélection de la dernière archive et SHA-256 en streaming.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { createServer, type IncomingMessage } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resetConfigCache } from '../../src/config/index.js';
import {
  buildWebhookBody,
  dispatchEnclaveAlert,
  signAlertBody,
  webhookHostname,
  type EnclaveAlertEvent,
} from '../../src/services/critical-alerter.service.js';
import {
  hashFileSha256,
  isBackupArchiveName,
  pickLatestBackup,
  validateBackupHeader,
} from '../../src/services/backup-verifier.service.js';

const EVENT: EnclaveAlertEvent = {
  level: 'critical',
  code: 'isolation.rollback_unrecovered_host',
  title: 'Hôte réintégré : 10.0.0.7',
  summary: 'Incident toujours ouvert.',
  payload: { host: '10.0.0.7' },
};
const AT = '2026-12-28T08:00:00.000Z';

test('buildWebhookBody : générique, Slack {text}, Teams MessageCard', () => {
  const generic = JSON.parse(buildWebhookBody(EVENT, 'http://shuffle:3337/hook', AT)) as Record<string, unknown>;
  assert.equal(generic['code'], 'isolation.rollback_unrecovered_host');
  assert.equal(generic['sentAt'], AT);
  assert.deepEqual(generic['payload'], { host: '10.0.0.7' });

  const slack = JSON.parse(buildWebhookBody(EVENT, 'https://hooks.slack.com/services/Txxx/Bxxx/yyy', AT)) as Record<string, unknown>;
  assert.match(String(slack['text']), /Hôte réintégré/);

  const teams = JSON.parse(buildWebhookBody(EVENT, 'https://outlook.office.com/webhook/abc', AT)) as Record<string, unknown>;
  assert.equal(teams['@type'], 'MessageCard');
  assert.equal(teams['themeColor'], 'FF0000');
});

test('buildWebhookBody : détection par hostname exact, pas par sous-chaîne d’URL (#60/#61)', () => {
  assert.equal(webhookHostname('https://hooks.slack.com/services/Txxx/Bxxx/yyy'), 'hooks.slack.com');
  assert.equal(webhookHostname('pas une url'), '');
  // Un host Slack piégé dans le PATH d'une autre URL ne doit pas déclencher le format Slack.
  const trap = JSON.parse(buildWebhookBody(EVENT, 'https://example.com/hooks.slack.com/evil', AT)) as Record<string, unknown>;
  assert.equal(trap['text'], undefined);
  assert.equal(trap['code'], EVENT.code);
});

test('signAlertBody = HMAC-SHA256 hex du corps exact', () => {
  const body = buildWebhookBody(EVENT, 'http://intra/hook', AT);
  const expected = createHmac('sha256', 'secret-test').update(body).digest('hex');
  assert.equal(signAlertBody(body, 'secret-test'), expected);
});

test('dispatchEnclaveAlert : webhook local réel, signature vérifiable sur le corps reçu', async () => {
  let receivedBody = '';
  let receivedSig = '';
  const server = createServer((req: IncomingMessage, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      receivedBody = Buffer.concat(chunks).toString('utf8');
      receivedSig = String(req.headers['x-enclave-sig'] ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  const prev = {
    url: process.env['ALERT_WEBHOOK_URL'],
    secret: process.env['ALERT_WEBHOOK_SECRET'],
    host: process.env['SMTP_HOST'],
    to: process.env['ALERT_EMAIL_TO'],
  };
  process.env['ALERT_WEBHOOK_URL'] = `http://127.0.0.1:${port}/hook`;
  process.env['ALERT_WEBHOOK_SECRET'] = 'secret-test';
  process.env['SMTP_HOST'] = '';
  process.env['ALERT_EMAIL_TO'] = '';
  resetConfigCache();
  try {
    const result = await dispatchEnclaveAlert(EVENT);
    assert.equal(result.delivered, true);
    assert.equal(result.channel, 'webhook');
    const expectedSig = `sha256=${createHmac('sha256', 'secret-test').update(receivedBody).digest('hex')}`;
    assert.equal(receivedSig, expectedSig);
    assert.equal((JSON.parse(receivedBody) as Record<string, unknown>)['code'], EVENT.code);
  } finally {
    for (const [k, v] of [
      ['ALERT_WEBHOOK_URL', prev.url],
      ['ALERT_WEBHOOK_SECRET', prev.secret],
      ['SMTP_HOST', prev.host],
      ['ALERT_EMAIL_TO', prev.to],
    ] as const) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetConfigCache();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('dispatchEnclaveAlert sans aucun canal : disabled, jamais « envoyé »', async () => {
  const prev = { url: process.env['ALERT_WEBHOOK_URL'], host: process.env['SMTP_HOST'], to: process.env['ALERT_EMAIL_TO'] };
  process.env['ALERT_WEBHOOK_URL'] = '';
  process.env['SMTP_HOST'] = '';
  process.env['ALERT_EMAIL_TO'] = '';
  resetConfigCache();
  try {
    const result = await dispatchEnclaveAlert(EVENT);
    assert.equal(result.delivered, false);
    assert.equal(result.channel, 'disabled');
  } finally {
    for (const [k, v] of [
      ['ALERT_WEBHOOK_URL', prev.url],
      ['SMTP_HOST', prev.host],
      ['ALERT_EMAIL_TO', prev.to],
    ] as const) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetConfigCache();
  }
});

test('validateBackupHeader : pg_dump custom, SQL, gzip, chiffré opaque, vide', () => {
  assert.equal(validateBackupHeader('db.dump', Buffer.from('PGDMP\x01\x0f\x00\x04')).ok, true);
  assert.equal(validateBackupHeader('db.dump', Buffer.from('NOPE!rest')).ok, false);
  assert.equal(validateBackupHeader('db.sql', Buffer.from('-- PostgreSQL database dump\n--\n')).ok, true);
  assert.equal(validateBackupHeader('db.sql', Buffer.from('binaire quelconque')).ok, false);
  assert.equal(validateBackupHeader('db.sql.gz', Buffer.from([0x1f, 0x8b, 0x08, 0x00])).ok, true);
  assert.equal(validateBackupHeader('db.dump.gz', Buffer.from([0x00, 0x01])).ok, false);
  assert.equal(validateBackupHeader('db.sql.gpg', Buffer.from('armored-or-binary')).ok, true);
  assert.equal(validateBackupHeader('db.dump', Buffer.alloc(0)).ok, false);
});

test('isBackupArchiveName / pickLatestBackup : extensions, fichiers vides exclus, plus récent gagne', () => {
  assert.equal(isBackupArchiveName('backup.DUMP'), true);
  assert.equal(isBackupArchiveName('backup.sql.gz'), true);
  assert.equal(isBackupArchiveName('notes.txt'), false);
  const picked = pickLatestBackup([
    { name: 'ancien.dump', sizeBytes: 10_000, mtimeMs: 1000 },
    { name: 'recent.sql.gz', sizeBytes: 5_000, mtimeMs: 3000 },
    { name: 'vide.dump', sizeBytes: 0, mtimeMs: 9000 },
    { name: 'readme.txt', sizeBytes: 42, mtimeMs: 8000 },
  ]);
  assert.equal(picked?.name, 'recent.sql.gz');
  assert.equal(pickLatestBackup([]), null);
});

test('hashFileSha256 : streaming, vecteur connu', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'backup-test-'));
  try {
    const path = join(dir, 'db.dump');
    const content = Buffer.from('PGDMP' + 'x'.repeat(5000));
    await writeFile(path, content);
    const expected = createHash('sha256').update(content).digest('hex');
    assert.equal(await hashFileSha256(path), expected);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
