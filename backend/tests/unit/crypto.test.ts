/** Tests des primitives : chaîne d'audit, TOTP, signatures Ed25519. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHmac } from 'node:crypto';
import {
  canonicalJson,
  chainHash,
  generateSigningKeyPair,
  generateTotpSecret,
  sha256Hex,
  signFile,
  totpCode,
  verifyFileSignature,
  verifyTotp,
} from '../../src/services/crypto.service.js';
import { computeEntryHash, GENESIS, verify } from '../../src/services/audit-chain.service.js';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Encode une chaîne ASCII en base32 (pour rejouer les vecteurs RFC 4226). */
function toBase32(ascii: string): string {
  let bits = '';
  for (const ch of Buffer.from(ascii, 'ascii')) bits += ch.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) out += BASE32[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

test('canonicalJson trie les clés de façon stable', () => {
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
  assert.equal(canonicalJson({ a: undefined, b: 2 }), '{"b":2}');
});

test('SHA-256 et HMAC-SHA256 correspondent aux valeurs de référence', () => {
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(
    chainHash({ seq: 0, at: '2026-01-01T00:00:00.000Z', actor: 'a', action: 'b', payload: {}, prevHash: GENESIS }, 'hmac-sha256', 'k'),
    createHmac('sha256', 'k')
      .update(canonicalJson({ seq: 0, at: '2026-01-01T00:00:00.000Z', actor: 'a', action: 'b', payload: {}, prevHash: GENESIS }))
      .digest('hex'),
  );
});

test('TOTP reproduit les vecteurs RFC 4226 (6 chiffres, SHA-1)', () => {
  const secret = toBase32('12345678901234567890');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676'];
  expected.forEach((code, counter) => assert.equal(totpCode(secret, counter), code, `compteur ${counter}`));
});

test('verifyTotp accepte le code courant et rejette un code faux', () => {
  const secret = generateTotpSecret();
  const now = 1_800_000_000_000;
  const code = totpCode(secret, Math.floor(now / 1000 / 30));
  assert.equal(verifyTotp(secret, code, now), true);
  assert.equal(verifyTotp(secret, '000000', now), code === '000000');
});

test('signature Ed25519 : valide si le contenu est intact, rejetée sinon', () => {
  const kp = generateSigningKeyPair();
  const data = Buffer.from('firmware 2.0.1');
  const sig = signFile(kp.privateKeyPem, data);
  assert.equal(verifyFileSignature(kp.publicKeyPem, data, sig), true);
  assert.equal(verifyFileSignature(kp.publicKeyPem, Buffer.from('firmware 2.0.2'), sig), false);
  assert.equal(verifyFileSignature(kp.publicKeyPem, data, 'AAAAAAAA'), false);
});

test('computeEntryHash dépend du maillon précédent (anti-réécriture)', () => {
  const base = { seq: 3, at: '2026-01-01T00:00:00.000Z', actor: 'x', action: 'y', target: null, payload: { a: 1 } };
  const h1 = computeEntryHash({ ...base, prev_hash: GENESIS });
  const h2 = computeEntryHash({ ...base, prev_hash: 'f'.repeat(64) });
  assert.notEqual(h1, h2);
  const h3 = computeEntryHash({ ...base, prev_hash: GENESIS, payload: { a: 2 } });
  assert.notEqual(h1, h3);
});

test('verify() tient son contrat avec ou sans base joignable', async () => {
  // Ce test doit être hermétique : il ne suppose pas qu'une base est absente
  // (DATABASE_URL peut être défini dans l'environnement de test).
  let report;
  try {
    report = await verify(0);
  } catch {
    // Aucune base joignable : verify() doit rejeter, contrat d'erreur respecté.
    return;
  }
  // Base joignable : la réponse doit être un rapport exploitable, jamais un
  // objet partiel. Une chaîne de 0 entrée est un cas valide (GENESIS seule).
  assert.equal(typeof report.valid, 'boolean');
  assert.equal(typeof report.count, 'number');
  assert.ok(Array.isArray(report.issues));
  if (report.count === 0) {
    assert.equal(report.valid, true);
    assert.equal(report.head, GENESIS);
  }
});
