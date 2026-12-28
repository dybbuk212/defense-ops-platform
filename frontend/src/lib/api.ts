/**
 * Client d'API unique.
 *
 * Deux modes :
 *  - normal : appels à /api (proxy Vite en dev, nginx en production)
 *  - démo   : lectures depuis /demo/*.json, écritures refusées avec un
 *             message explicite. La démo ne prétend jamais avoir exécuté
 *             une action distante.
 *
 * Sélection du mode démo, dans l'ordre :
 *  1. VITE_DEMO=1 → démo forcée (développement, aperçu sandbox) ;
 *  2. VITE_DEMO=0 → démo désactivée, même sur workers.dev ;
 *  3. sinon, un fichier local (file://, HTML unique en double-clic) bascule en démo ;
 *  4. sinon, un hôte *.workers.dev bascule seul en démo : l'URL Workers
 *     Builds sert l'UI sans aucun backend derrière /api (les POST y
 *     recevaient un HTTP 405 du worker assets). Ces URLs sont des aperçus
 *     en lecture seule — le domaine de production reste celui servi avec
 *     l'API par nginx/Docker (voir docs/DEPLOYMENT.md).
 */
function resolveDemo(): boolean {
  const flag = import.meta.env['VITE_DEMO'];
  if (flag === '1') return true;
  if (flag === '0') return false;
  if (typeof window !== 'undefined' && window.location.protocol === 'file:') return true;
  return typeof window !== 'undefined' && window.location.hostname.endsWith('.workers.dev');
}

export const DEMO = resolveDemo();

import { DEMO_DATA } from './demo-data';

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
  try {
    const res = await fetch(`/demo/${DEMO_FILES[key]}.json`);
    if (res.ok) return (await res.json()) as T;
  } catch {
    // file:// (HTML unique en double-clic) : fetch y est bloqué par le
    // navigateur — repli sur les captures embarquées dans le bundle.
  }
  const embedded = DEMO_DATA[DEMO_FILES[key]];
  if (embedded !== undefined) {
    // /agents/summary n'a pas de jeu dédié : il est calculé depuis /agents
    // (sinon les compteurs s'affichaient vides en démo).
    if (key === '/agents' && path.startsWith('/agents/summary')) {
      const payload = embedded as { agents?: Array<{ status: string; sysmon: boolean }> };
      const list = payload.agents ?? [];
      return {
        total: list.length,
        active: list.filter((a) => a.status === 'active').length,
        disconnected: list.filter((a) => a.status === 'disconnected').length,
        outdated: 0,
        sysmonMissing: list.filter((a) => !a.sysmon).length,
        wazuhReachable: false,
        detail: 'Mode démonstration : manager Wazuh non connecté — chiffres issus du jeu de démonstration.',
      } as T;
    }
    return embedded as T;
  }
  throw new ApiError(404, 'DEMO_NO_DATA', `donnée de démonstration absente pour ${path}`);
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
  // Une réponse non-JSON (HTML du fallback SPA, 405 d'un worker assets…)
  // ne doit devenir ni une SyntaxError opaque ni un simple « HTTP 405 » :
  // c'est le signe que le backend n'est pas derrière /api.
  let payload: unknown = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }
  if (!res.ok) {
    const err = payload as { error?: string; code?: string; issues?: unknown } | null;
    const message =
      err?.error ??
      (res.status === 404 || res.status === 405
        ? 'API injoignable sur /api : le backend ne répond pas (UI déployée sans API ?).'
        : `HTTP ${res.status}`);
    throw new ApiError(res.status, err?.code ?? 'HTTP_ERROR', message, err?.issues, payload);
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
