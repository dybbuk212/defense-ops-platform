/**
 * Gardes nouvellement ajoutés : jetons de chemin, en-tête d'origine (CSRF),
 * DN LDAP. Chacun est testé sur les valeurs qui *doivent* être refusées, pas
 * seulement sur un cas nominal.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Request, Response } from 'express';
import { assertSafeToken, isSafeToken, UnsafePathTokenError } from '../../src/services/paths.js';
import { assertSafeDn } from '../../src/services/ldap.service.js';
import { requireSameOrigin } from '../../src/middleware/origin.js';

test('assertSafeToken accepte les jetons issus des énumérations du domaine', () => {
  for (const ok of ['ssp', 'executive', 'poam', 'md', 'html', 'csv', 'pdf', 'derived_2026-12-25']) {
    assert.equal(assertSafeToken('x', ok), ok);
    assert.equal(isSafeToken(ok), true);
  }
});

test('assertSafeToken refuse tout caractère de chemin', () => {
  for (const bad of ['../ssp', 'a/b', '/etc/passwd', '.', '..', 'ssp.md', 'SSP', 'ssp\u0000', '', 'a'.repeat(65), null, 7]) {
    assert.equal(isSafeToken(bad), false, String(bad));
    assert.throws(() => assertSafeToken('gabarit', bad), UnsafePathTokenError);
  }
});

test('assertSafeDn refuse les DN tronqués ou altérés', () => {
  assert.equal(assertSafeDn('CN=Jean Dupont,OU=Compta,DC=corp,DC=local'), 'CN=Jean Dupont,OU=Compta,DC=corp,DC=local');
  // « .. » n'est pas une remontée de chemin dans un DN : seuls la forme et
  // les octets de contrôle sont vérifiés ici.
  for (const bad of ['', 'CN=', 'administrateur', 'CN=a,,DC=b', 'CN=a\u0000,DC=b']) {
    assert.throws(() => assertSafeDn(bad), /DN LDAP invalide/, bad);
  }
});

/** Faux `Response` minimal : on ne teste que le code de statut et le corps. */
function fakeRes(): { res: Response; seen: { status?: number; body?: unknown } } {
  const seen: { status?: number; body?: unknown } = {};
  const res = {
    status(code: number) {
      seen.status = code;
      return this;
    },
    json(body: unknown) {
      seen.body = body;
      return this;
    },
  } as unknown as Response;
  return { res, seen };
}

function call(method: string, origin?: string): { passed: boolean; seen: { status?: number; body?: unknown } } {
  const { res, seen } = fakeRes();
  let passed = false;
  requireSameOrigin({ method, headers: origin ? { origin } : {} } as unknown as Request, res, () => {
    passed = true;
  });
  return { passed, seen };
}

test('CSRF : une écriture sans en-tête Origin passe (client non navigateur)', () => {
  assert.equal(call('POST').passed, true);
  assert.equal(call('DELETE').passed, true);
});

test('CSRF : une lecture est toujours laissée passer', () => {
  assert.equal(call('GET', 'https://attaquant.example').passed, true);
});

test('CSRF : une écriture depuis une origine inconnue est refusée en 403', () => {
  const r = call('POST', 'https://attaquant.example');
  assert.equal(r.passed, false);
  assert.equal(r.seen.status, 403);
  assert.match(JSON.stringify(r.seen.body), /CSRF_ORIGIN/);
});

test('CSRF : Origin: null (iframe sandbox, fichier local) est refusé', () => {
  const r = call('PATCH', 'null');
  assert.equal(r.passed, false);
  assert.equal(r.seen.status, 403);
});
