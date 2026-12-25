/**
 * Worker ai-gateway — seule sortie réseau autorisée vers Workers AI.
 *
 *   POST /v1/chat   → conversation (authentifiée, limitée, filtrée)
 *   GET  /health    → état du binding AI et présence des secrets
 *
 * Aucune route n'expose de clé Cloudflare. Le backend n'a qu'un jeton de
 * service, révocable, qui ne permet rien d'autre que d'appeler ce worker.
 */
import { json, requireServiceToken } from './lib/auth';
import { hit } from './lib/ratelimit';
import { handleChat, type Env } from './handlers/chat';

export interface FullEnv extends Env {
  CF_SERVICE_TOKEN?: string;
  RATE_LIMIT?: KVNamespace;
  RATE_LIMIT_PER_MINUTE: string;
  RATE_LIMIT_SALT?: string;
}

export default {
  async fetch(request: Request, env: FullEnv): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return json({
        status: env.AI ? 'ok' : 'degraded',
        aiBinding: Boolean(env.AI),
        serviceTokenConfigured: Boolean(env.CF_SERVICE_TOKEN && env.CF_SERVICE_TOKEN.length >= 32),
        rateLimitBinding: Boolean(env.RATE_LIMIT),
        model: env.AI_MODEL,
        at: new Date().toISOString(),
      });
    }

    if (url.pathname !== '/v1/chat') return json({ error: 'route inconnue', code: 'NOT_FOUND' }, 404);
    if (request.method !== 'POST') return json({ error: 'méthode non autorisée', code: 'METHOD' }, 405);

    const denied = requireServiceToken(request, env.CF_SERVICE_TOKEN);
    if (denied) return denied;

    const identity = request.headers.get('cf-connecting-ip') ?? request.headers.get('x-conversation-id') ?? 'anonymous';
    const limit = await hit(env, identity);
    if (!limit.ok) {
      return json({ error: 'quota de requêtes atteint', code: 'RATE_LIMIT', ...limit }, 429, {
        'retry-after': '60',
      });
    }

    return handleChat(request, env);
  },
} satisfies ExportedHandler<FullEnv>;
