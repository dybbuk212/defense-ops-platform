/** Limitation de débit par minute, stockée en KV (granularité d'une minute). */
export interface RateLimitEnv {
  RATE_LIMIT?: KVNamespace;
  RATE_LIMIT_PER_MINUTE: string;
  RATE_LIMIT_SALT?: string;
}

export async function hit(env: RateLimitEnv, identity: string): Promise<{ ok: boolean; used: number; limit: number }> {
  const limit = Number(env.RATE_LIMIT_PER_MINUTE) || 30;
  if (!env.RATE_LIMIT) {
    // Pas de KV configuré : on refuse plutôt que de laisser passer en silence.
    return { ok: false, used: limit, limit };
  }
  const salt = env.RATE_LIMIT_SALT ?? 'no-salt';
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${salt}:${identity}`));
  const key = `rl:${[...new Uint8Array(digest)].slice(0, 8).map((b) => b.toString(16).padStart(2, '0')).join('')}:${Math.floor(Date.now() / 60_000)}`;
  const used = Number((await env.RATE_LIMIT.get(key)) ?? '0') + 1;
  await env.RATE_LIMIT.put(key, String(used), { expirationTtl: 120 });
  return { ok: used <= limit, used, limit };
}
