/**
 * Vérification du jeton de service, en temps constant.
 * Comparer des chaînes avec `===` laisse fuiter la longueur du préfixe correct :
 * on compare donc octet par octet avec un accumulateur XOR.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  // La longueur est masquée en comparant toujours la plus grande des deux.
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function extractBearer(request: Request): string | null {
  const header = request.headers.get('authorization') ?? '';
  const [scheme, token] = header.split(' ');
  return scheme?.toLowerCase() === 'bearer' && token ? token : null;
}

export function requireServiceToken(request: Request, expected: string | undefined): Response | null {
  if (!expected || expected.length < 32) {
    return json({ error: 'CF_SERVICE_TOKEN absent ou trop court côté worker', code: 'WORKER_MISCONFIGURED' }, 500);
  }
  const token = extractBearer(request);
  if (!token || !constantTimeEqual(token, expected)) {
    return json({ error: 'jeton de service invalide', code: 'UNAUTHORIZED' }, 401);
  }
  return null;
}

export function json(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extraHeaders },
  });
}
