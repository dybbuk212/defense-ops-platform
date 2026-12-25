/**
 * Client d'API unique.
 *
 * Deux modes :
 *  - normal : appels à /api (proxy Vite en dev, nginx en production)
 *  - démo   : VITE_DEMO=1 → les lectures proviennent de /demo/*.json et les
 *             écritures sont refusées avec un message explicite. La démo ne
 *             prétend jamais avoir exécuté une action distante.
 */
export const DEMO = import.meta.env['VITE_DEMO'] === '1';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
    /** Corps complet de la réponse : certains 422 portent un résultat exploitable
     *  (par ex. le plan de déploiement refusé, avec ses motifs). */
    readonly body?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

let accessToken: string | null = sessionStorage.getItem('dc_token');
let refreshing: Promise<void> | null = null;

export function setToken(token: string | null): void {
  accessToken = token;
  if (token) sessionStorage.setItem('dc_token', token);
  else sessionStorage.removeItem('dc_token');
}

export function getToken(): string | null {
  return accessToken;
}

const DEMO_FILES: Record<string, string> = {
  '/audit/overview': 'overview',
  '/audit/controls': 'controls',
  '/audit/practices': 'practices',
  '/audit/poam': 'poam',
  '/agents': 'agents',
  '/incidents': 'incidents',
  '/traffic/summary': 'traffic',
  '/reports/preview': 'preview',
};

async function demoGet<T>(path: string): Promise<T> {
  const key = Object.keys(DEMO_FILES).find((k) => path.startsWith(k));
  if (!key) throw new ApiError(404, 'DEMO_NO_DATA', `donnée de démonstration absente pour ${path}`);
  const res = await fetch(`/demo/${DEMO_FILES[key]}.json`);
  if (!res.ok) throw new ApiError(res.status, 'DEMO_FETCH', `fichier de démonstration introuvable : ${path}`);
  return (await res.json()) as T;
}

async function refresh(): Promise<void> {
  const res = await fetch('/api/auth/refresh', { method: 'POST', credentials: 'include' });
  if (!res.ok) throw new ApiError(res.status, 'REFRESH_FAILED', 'session expirée');
  const body = (await res.json()) as { accessToken: string };
  setToken(body.accessToken);
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  if (DEMO) {
    if (method === 'GET') return demoGet<T>(path);
    throw new ApiError(
      409,
      'DEMO_READ_ONLY',
      'Mode démonstration : les actions réelles sont désactivées. Démarrez la pile complète pour exécuter cette commande.',
    );
  }

  const doFetch = async (): Promise<Response> =>
    fetch(`/api${path}`, {
      ...init,
      credentials: 'include',
      headers: {
        'content-type': 'application/json',
        ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
        ...(init.headers ?? {}),
      },
    });

  let res = await doFetch();
  if (res.status === 401 && accessToken) {
    refreshing ??= refresh().finally(() => {
      refreshing = null;
    });
    await refreshing;
    res = await doFetch();
  }
  const text = await res.text();
  const payload: unknown = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const err = payload as { error?: string; code?: string; issues?: unknown } | null;
    throw new ApiError(res.status, err?.code ?? 'HTTP_ERROR', err?.error ?? `HTTP ${res.status}`, err?.issues, payload);
  }
  return payload as T;
}

export const apiGet = <T>(path: string): Promise<T> => api<T>(path);
export const apiPost = <T>(path: string, body?: unknown): Promise<T> =>
  api<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });
export const apiPatch = <T>(path: string, body: unknown): Promise<T> =>
  api<T>(path, { method: 'PATCH', body: JSON.stringify(body) });
export const apiPut = <T>(path: string, body: unknown): Promise<T> =>
  api<T>(path, { method: 'PUT', body: JSON.stringify(body) });
export const apiDelete = <T>(path: string): Promise<T> => api<T>(path, { method: 'DELETE' });
