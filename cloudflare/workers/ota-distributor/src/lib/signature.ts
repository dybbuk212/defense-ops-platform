/**
 * Vérification Ed25519 avec WebCrypto (Workers supporte Ed25519 pour
 * verify/importKey — cf. documentation « Web Crypto » : algorithmes
 * Ed25519 et NODE-ED25519).
 *
 * En cas d'algorithme indisponible, on ÉCHOUE FERMÉ : mieux vaut refuser un
 * paquet valide que servir un binaire non vérifié.
 */
export function pemToBuffer(pem: string): ArrayBuffer {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

export function base64ToBuffer(b64: string): ArrayBuffer {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

export interface VerifyResult {
  ok: boolean;
  detail: string;
}

export async function verifyEd25519(publicKeyPem: string, data: ArrayBuffer, signatureB64: string): Promise<VerifyResult> {
  if (!publicKeyPem.includes('BEGIN PUBLIC KEY')) {
    return { ok: false, detail: 'OTA_PUBLIC_KEY n’est pas une clé PEM SPKI' };
  }
  try {
    const key = await crypto.subtle.importKey(
      'spki',
      pemToBuffer(publicKeyPem),
      { name: 'Ed25519' } as unknown as { name: string },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      { name: 'Ed25519' } as unknown as { name: string },
      key,
      base64ToBuffer(signatureB64),
      data,
    );
    return { ok, detail: ok ? 'signature Ed25519 valide' : 'signature invalide' };
  } catch (err) {
    return { ok: false, detail: `vérification impossible : ${(err as Error).message}` };
  }
}

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
