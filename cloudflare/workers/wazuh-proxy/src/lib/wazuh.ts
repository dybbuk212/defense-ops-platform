/** Client Wazuh côté worker : jeton mis en cache KV (durée 13 min < 15 min réels). */
export interface WazuhEnv {
  WAZUH_API_URL: string;
  WAZUH_API_USER?: string;
  WAZUH_API_PASSWORD?: string;
  CACHE?: KVNamespace;
}

interface TokenCache {
  token: string;
  exp: number;
}

const TOKEN_KEY = 'wazuh:token';

export async function getToken(env: WazuhEnv): Promise<string> {
  if (!env.WAZUH_API_USER || !env.WAZUH_API_PASSWORD) {
    throw Object.assign(new Error('identifiants Wazuh absents du worker'), { code: 'WORKER_MISCONFIGURED' });
  }
  if (env.CACHE) {
    const cached = (await env.CACHE.get(TOKEN_KEY, 'json')) as TokenCache | null;
    if (cached && cached.exp > Date.now() + 30_000) return cached.token;
  }
  const basic = btoa(`${env.WAZUH_API_USER}:${env.WAZUH_API_PASSWORD}`);
  const res = await fetch(`${env.WAZUH_API_URL.replace(/\/$/, '')}/security/user/authenticate?raw=true`, {
    method: 'POST',
    headers: { authorization: `Basic ${basic}` },
  });
  if (!res.ok) throw Object.assign(new Error(`authentification Wazuh : HTTP ${res.status}`), { code: 'UPSTREAM_AUTH' });
  const body = (await res.json()) as { data?: { token?: string }; token?: string };
  const token = body.data?.token ?? body.token;
  if (!token) throw Object.assign(new Error('jeton Wazuh absent'), { code: 'UPSTREAM_AUTH' });
  if (env.CACHE) {
    await env.CACHE.put(TOKEN_KEY, JSON.stringify({ token, exp: Date.now() + 13 * 60_000 }), { expirationTtl: 780 });
  }
  return token;
}

/** Chemins autorisés : tout le reste est refusé (pas de proxy générique). */
export const ALLOWED_PATHS = ['/agents', '/manager/info', '/manager/status', '/syscollector'] as const;

export function isAllowed(path: string): boolean {
  return ALLOWED_PATHS.some((p) => path === p || path.startsWith(`${p}/`) || path.startsWith(`${p}?`));
}

export async function callWazuh(env: WazuhEnv, path: string): Promise<unknown> {
  const token = await getToken(env);
  const res = await fetch(`${env.WAZUH_API_URL.replace(/\/$/, '')}${path}`, {
    headers: { authorization: `Bearer ${token}` },
  });
  const text = await res.text();
  if (!res.ok) throw Object.assign(new Error(`Wazuh HTTP ${res.status}`), { code: 'UPSTREAM', status: res.status, body: text.slice(0, 300) });
  return JSON.parse(text || 'null') as unknown;
}
