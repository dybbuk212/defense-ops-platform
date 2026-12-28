/**
 * Client HTTP minimal basé sur node:http/https.
 * Raison : `fetch` (undici) n'accepte pas d'agent TLS personnalisé — or les
 * équipements du lab (pfSense, Wazuh, DC) utilisent des certificats internes.
 */
import http from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';

export interface HttpOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  headers?: Record<string, string>;
  body?: unknown;
  timeoutMs?: number;
  verifyTls?: boolean;
  /** Réponse brute (téléchargement de paquet OTA). */
  expectBinary?: boolean;
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly url: string,
    readonly body: string,
  ) {
    super(`HTTP ${status} sur ${url} — ${body.slice(0, 300)}`);
    this.name = 'HttpError';
  }
}

export interface HttpResponse<T> {
  status: number;
  headers: http.IncomingHttpHeaders;
  data: T;
}

export async function request<T = unknown>(url: string, opts: HttpOptions = {}): Promise<HttpResponse<T>> {
  const target = new URL(url);
  // Liste fermée de protocoles (alerte CodeQL #46) : ce client générique ne
  // sert que les endpoints configurés côté serveur (config), jamais une URL
  // issue d'une requête. http/https uniquement — rien d'autre ne doit
  // passer par transport.request.
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    throw new Error(`protocole réseau non autorisé : ${target.protocol}`);
  }
  const isHttps = target.protocol === 'https:';
  const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
  const headers: Record<string, string> = {
    accept: opts.expectBinary ? '*/*' : 'application/json',
    'user-agent': 'DefenseCompliance/2.0',
    ...opts.headers,
  };
  if (payload !== undefined) {
    headers['content-type'] = headers['content-type'] ?? 'application/json';
    headers['content-length'] = String(Buffer.byteLength(payload));
  }

  const agent = isHttps
    ? new https.Agent({
        rejectUnauthorized: opts.verifyTls !== false,
        keepAlive: true,
        // Les équipements du lab utilisent des certificats auto-signés.
        // verifyTls=false est explicite et journalisé par les clients appelants.
        maxSockets: 8,
      })
    : undefined;

  const transport = isHttps ? https : http;
  return new Promise<HttpResponse<T>>((resolve, reject) => {
    // Alerte #46 : la cible est un endpoint configuré côté serveur (jamais
    // une URL de requête entrante) et le protocole est borné http/https —
    // voir docs/CODE-SCANNING.md §8/§8.1.
    // codeql[js/file-access-to-http]
    const req = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: opts.method ?? 'GET',
        headers,
        agent,
        timeout: opts.timeoutMs ?? 15_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks);
          const status = res.statusCode ?? 0;
          if (status >= 400) {
            reject(new HttpError(status, url, raw.toString('utf8')));
            return;
          }
          if (opts.expectBinary) {
            resolve({ status, headers: res.headers, data: raw as unknown as T });
            return;
          }
          const text = raw.toString('utf8');
          try {
            resolve({ status, headers: res.headers, data: (text ? JSON.parse(text) : null) as T });
          } catch {
            resolve({ status, headers: res.headers, data: text as unknown as T });
          }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`Timeout ${opts.timeoutMs ?? 15_000} ms sur ${url}`)));
    req.on('error', reject);
    if (payload !== undefined) req.write(payload); // codeql[js/file-access-to-http]
    req.end();
  });
}
