/**
 * Primitives cryptographiques partagées :
 * - hachage de chaîne d'audit (SHA-256 + HMAC-SHA256 optionnel)
 * - TOTP RFC 6238 (MFA) sans dépendance externe
 * - signature Ed25519 des paquets OTA et des rapports
 */
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
} from 'node:crypto';
import { readFileSync } from 'node:fs';

export type HashMode = 'sha256' | 'hmac-sha256';

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function hmacSha256Hex(key: string, input: string | Buffer): string {
  return createHmac('sha256', key).update(input).digest('hex');
}

/** Sérialisation canonique (clés triées) indispensable pour un hash reproductible. */
export function canonicalJson(value: unknown): string {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v && typeof v === 'object') {
      const obj = v as Record<string, unknown>;
      return Object.keys(obj)
        .sort()
        .reduce<Record<string, unknown>>((acc, k) => {
          if (obj[k] !== undefined) acc[k] = sort(obj[k]);
          return acc;
        }, {});
    }
    return v;
  };
  return JSON.stringify(sort(value));
}

export interface ChainEntryInput {
  seq: number;
  at: string;
  actor: string;
  action: string;
  payload: unknown;
  prevHash: string;
}

/** Hash d'une entrée de chaîne : dépend du contenu ET du maillon précédent. */
export function chainHash(entry: ChainEntryInput, mode: HashMode, key = ''): string {
  const material = canonicalJson({ ...entry });
  return mode === 'hmac-sha256' ? hmacSha256Hex(key, material) : sha256Hex(material);
}

export function equalHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'hex');
  const bb = Buffer.from(b, 'hex');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

// ── TOTP (RFC 6238, SHA-1, 6 chiffres, pas de 30 s) ───────────────────────
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20): string {
  const buf = randomBytes(bytes);
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

export function base32Decode(secret: string): Buffer {
  const clean = secret.replace(/[=\s]/g, '').toUpperCase();
  let bits = '';
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('Secret TOTP invalide (base32 attendu)');
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

export function totpCode(secret: string, counter: number): string {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const bin =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(bin % 1_000_000).padStart(6, '0');
}

/** Vérifie un code TOTP avec une tolérance de ±drift pas (défaut 1). */
export function verifyTotp(secret: string, code: string, at = Date.now(), drift = 1): boolean {
  const counter = Math.floor(at / 1000 / 30);
  const normalized = code.replace(/\s/g, '');
  for (let d = -drift; d <= drift; d++) {
    if (timingSafeEqual(Buffer.from(totpCode(secret, counter + d)), Buffer.from(normalized))) return true;
  }
  return false;
}

export function otpauthUrl(secret: string, account: string, issuer: string): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// ── Ed25519 (OTA + rapports) ──────────────────────────────────────────────
export interface KeyPairPem {
  privateKeyPem: string;
  publicKeyPem: string;
}

export function generateSigningKeyPair(): KeyPairPem {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

export function signFile(privateKeyPem: string, data: Buffer): string {
  const key = createPrivateKey(privateKeyPem);
  return sign(null, data, key).toString('base64');
}

export function verifyFileSignature(publicKeyPem: string, data: Buffer, signatureB64: string): boolean {
  try {
    return verify(null, data, createPublicKey(publicKeyPem), Buffer.from(signatureB64, 'base64'));
  } catch {
    return false;
  }
}

export function loadPrivateKeyPem(path: string): string {
  return readFileSync(path, 'utf8');
}
