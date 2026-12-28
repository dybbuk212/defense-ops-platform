/**
 * Régressions des alertes CodeQL #34–#52 (corrigé en 2.6.1, voir
 * docs/CODE-SCANNING.md §8) : ReDoS redactPii borné, DN LDAP sans
 * méta-caractères de filtre, noms de fichiers de rapport sur liste fermée,
 * collecteur eve tolérant au fichier absent sans pré-stat, client HTTP
 * limité aux protocoles http/https.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redactPii } from '../../src/modules/ai/ai.service.js';
import { assertSafeDn } from '../../src/services/ldap.service.js';
import { isAllowedReportFilename } from '../../src/services/paths.js';
import { createEveCollector } from '../../src/modules/webhooks/collectors.js';
import { request } from '../../src/services/http.js';

test('redactPii : e-mail borné, longue chaîne sans TLD traitée sans explosion (js/redos #49)', () => {
  assert.equal(redactPii('contact bob@corp.local ok'), 'contact [REDACTED_EMAIL] ok');
  const pathos = `${'a'.repeat(50_000)}@${'b'.repeat(50_000)}`;
  const out = redactPii(pathos); // l'ancien motif patterns superposées bouclait en O(n²)
  assert.equal(typeof out, 'string');
  assert.ok(!out.includes('[REDACTED_EMAIL]') || out.length < pathos.length);
});

test('redactPii 2.6.0 inchangé : chemins utilisateur masqués, SHA-256/UUID préservés', () => {
  const sha = 'b'.repeat(64);
  const out = redactPii(`évidence ${sha} C:\\Users\\admin\\x.txt /home/root/.bashrc`);
  assert.ok(out.includes(sha));
  assert.ok(out.includes('[REDACTED_USER]'));
  assert.ok(!out.includes('admin'));
});

test('LDAP : DN avec *, ( ou ) non échappés refusé (js/ldap-injection #44/#45)', () => {
  assert.equal(
    assertSafeDn('CN=Jean Dupont,OU=Compta,DC=corp,DC=local'),
    'CN=Jean Dupont,OU=Compta,DC=corp,DC=local',
  );
  for (const bad of ['CN=a*b,DC=corp,DC=local', 'CN=a(b),DC=corp,DC=local', 'CN=a)b,DC=corp,DC=local', 'CN=*,DC=corp,DC=local', 'CN=a\\b,DC=corp,DC=local', 'CN=a=admin,DC=corp,DC=local']) {
    assert.throws(() => assertSafeDn(bad), /DN LDAP invalide/, bad);
  }
});

test('rapports : nom téléchargeable = nom nu + extension de la liste fermée (#41–#43)', () => {
  assert.ok(isAllowedReportFilename('ssp-1712345678901.pdf'));
  assert.ok(isAllowedReportFilename('poam-2026-12-28.csv'));
  assert.ok(isAllowedReportFilename('executive.html'));
  for (const bad of ['../etc/passwd', 'a/b.pdf', 'evil.exe', 'noext', '.pdf', 'x.pdf.exe', '']) {
    assert.equal(isAllowedReportFilename(bad), false, bad);
  }
});

test('collecteur eve : fichier absent -> cycle vide, sans stat préalable (#52)', async () => {
  const collector = createEveCollector('/nonexistent-dir-261/eve.json');
  assert.deepEqual(await collector.pollOnce(), { read: 0, ingested: 0 });
});

test('http : protocoles hors http/https refusés avant tout socket (#46)', async () => {
  await assert.rejects(request('ftp://127.0.0.1:21/x'), /protocole réseau non autorisé/);
  await assert.rejects(request('file:///etc/passwd'), /protocole réseau non autorisé/);
});
