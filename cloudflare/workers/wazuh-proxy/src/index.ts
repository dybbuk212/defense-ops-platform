/**
 * Worker wazuh-proxy — lecture seule, liste blanche de chemins, cache KV.
 *
 *   GET /agents?limit=100       → liste des agents (cache 30 s)
 *   GET /manager/info|status    → état du manager
 *   POST /agents/{id}/restart   → action, réservée au rôle operator côté backend
 *
 * Toute autre route renvoie 403 : ce worker n'est pas un proxy ouvert.
 */
import { constantTimeEqual, extractBearer, json } from './lib/auth';
import { callWazuh, isAllowed, type WazuhEnv } from './lib/wazuh';

export interface Env extends WazuhEnv {
  CF_SERVICE_TOKEN?: string;
  CACHE_TTL_SECONDS: string;
  ALLOWED_AGENTS_LIMIT: string;
}

const MUTATING = new Set(['POST', 'PUT', 'DELETE']);

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return json({
        status: env.CACHE ? 'ok' : 'degraded',
        cache: Boolean(env.CACHE),
        upstream: env.WAZUH_API_URL,
        detail: env.CACHE ? 'cache KV lié' : 'CACHE non lié : quotas et jetons non partagés entre isolates',
        at: new Date().toISOString(),
      });
    }

    const token = extractBearer(request);
    if (!env.CF_SERVICE_TOKEN || !token || !constantTimeEqual(token, env.CF_SERVICE_TOKEN)) {
      return json({ error: 'jeton de service invalide', code: 'UNAUTHORIZED' }, 401);
    }

    // /api/wazuh/agents?limit=50 → /agents?limit=50
    const upstreamPath = url.pathname.replace(/^\/api\/wazuh/, '') || '/';
    if (!isAllowed(upstreamPath)) {
      return json({ error: 'chemin non autorisé par le proxy', code: 'PATH_NOT_ALLOWED', path: upstreamPath }, 403);
    }

    const isMutation = MUTATING.has(request.method);
    if (isMutation && !/^\/agents\/\d{1,4}\/restart$/.test(upstreamPath)) {
      return json({ error: 'seule la route /agents/{id}/restart est modifiante', code: 'PATH_NOT_ALLOWED' }, 403);
    }

    const cacheKey = `wazuh:${url.pathname}${url.search}`;
    if (!isMutation && env.CACHE) {
      const cached = await env.CACHE.get(cacheKey, 'json');
      if (cached) return json(cached, 200, { 'x-cache': 'HIT' });
    }

    try {
      const data = await callWazuh(env, upstreamPath);
      if (!isMutation && env.CACHE) {
        const ttl = Math.max(5, Math.min(Number(env.CACHE_TTL_SECONDS) || 30, 300));
        await env.CACHE.put(cacheKey, JSON.stringify(data), { expirationTtl: ttl });
      }
      return json(data, 200, { 'x-cache': 'MISS' });
    } catch (err) {
      const e = err as Error & { code?: string; status?: number };
      const status = e.code === 'WORKER_MISCONFIGURED' ? 500 : 502;
      return json({ error: e.message, code: e.code ?? 'UPSTREAM', upstreamStatus: e.status ?? null }, status);
    }
  },
} satisfies ExportedHandler<Env>;
