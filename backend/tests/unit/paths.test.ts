/** Confinement de chemins : garde-fou anti-traversée (CWE-22). */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { join, resolve } from 'node:path';
import { isInsideRoot, resolveInsideRoot, PathOutsideRootError } from '../../src/services/paths.js';

const ROOT = '/var/reports';

test('un chemin relatif simple reste dans la racine', () => {
  assert.equal(resolveInsideRoot(ROOT, '2026-12-25/ssp-1.pdf'), join(ROOT, '2026-12-25/ssp-1.pdf'));
});

test('un chemin absolu situé sous la racine est accepté', () => {
  assert.equal(resolveInsideRoot(ROOT, join(ROOT, '2026-12-25/poam.csv')), join(ROOT, '2026-12-25/poam.csv'));
});

test('rejette la remontée par ..', () => {
  for (const candidate of ['../etc/passwd', '../../etc/passwd', 'a/../../../etc/passwd', './../.env']) {
    assert.equal(isInsideRoot(ROOT, candidate), false, candidate);
    assert.throws(() => resolveInsideRoot(ROOT, candidate), PathOutsideRootError);
  }
});

test('rejette un chemin absolu hors racine (régression : /etc/passwd passait avant)', () => {
  for (const candidate of ['/etc/passwd', '/proc/self/environ', '/var/reports-evil/x.pdf', '/var']) {
    assert.equal(isInsideRoot(ROOT, candidate), false, candidate);
  }
});

test('rejette un répertoire frère au préfixe commun (piège du startsWith)', () => {
  // '/var/reports-evil' commence par '/var/reports' : la comparaison par
  // préfixe de chaîne laisserait passer, path.relative non.
  assert.equal('/var/reports-evil/x'.startsWith(ROOT), true); // ce que faisait le code naïf
  assert.equal(isInsideRoot(ROOT, '/var/reports-evil/x'), false);
});

test("rejette l'octet NUL et les entrées vides", () => {
  assert.equal(isInsideRoot(ROOT, 'ok\0.pdf'), false);
  assert.equal(isInsideRoot(ROOT, ''), false);
});

test('la racine elle-même est autorisée', () => {
  assert.equal(isInsideRoot(ROOT, ROOT), true);
  assert.equal(resolveInsideRoot(ROOT, '.'), resolve(ROOT));
});

// ── Échappement LDAP (RFC 4515) ────────────────────────────────────────────
import { escapeLdapFilterValue, assertSafeFilterFragment } from '../../src/services/ldap.service.js';

test('échappe les caractères spéciaux LDAP, barre oblique inverse comprise', () => {
  assert.equal(escapeLdapFilterValue('a*b'), 'a\\2ab');
  assert.equal(escapeLdapFilterValue('a(b)c'), 'a\\28b\\29c');
  assert.equal(escapeLdapFilterValue('a\\b'), 'a\\5cb');
  assert.equal(escapeLdapFilterValue('a\0b'), 'a\\00b');
  // Séquence d'attaque classique : *) (objectClass=*)
  assert.equal(escapeLdapFilterValue('*)(objectClass=*'), '\\2a\\29\\28objectClass=\\2a');
});

test('assertSafeFilterFragment refuse un fragment déséquilibré', () => {
  assert.equal(assertSafeFilterFragment('(objectClass=user)'), '(objectClass=user)');
  assert.equal(assertSafeFilterFragment('(cn=a\\2ab)'), '(cn=a\\2ab)');
  for (const bad of ['objectClass=user', '(objectClass=user', '(a))', '(a\0b)', '(cn=a\\x1b)']) {
    assert.throws(() => assertSafeFilterFragment(bad), /invalide/, bad);
  }
});
