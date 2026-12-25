/**
 * Worker ota-distributor.
 *
 *   GET  /packages/{channel}/latest   → manifeste (version, sha256, signature)
 *   GET  /packages/{channel}/{file}   → binaire, servi seulement si signature OK
 *   PUT  /packages/{channel}/{file}   → publication (jeton de service requis)
 *   GET  /health
 *
 * Le worker ne fait aucune confiance au nom de fichier : il vérifie la
 * signature sur les octets réellement stockés.
 */
import { constantTimeEqual, extractBearer, json } from './lib/auth';
import { sha256Hex, verifyEd25519 } from './lib/signature';

export interface Env {
  PACKAGES: R2Bucket;
  MANIFEST?: KVNamespace;
  CF_SERVICE_TOKEN?: string;
  OTA_PUBLIC_KEY?: string;
  MAX_PACKAGE_BYTES: string;
  OTA_CHANNELS: string;
}

const FILE_RE = /^(stable|beta|canary)\/([A-Za-z0-9._-]{1,120})$/;

function channels(env: Env): string[] {
  return env.OTA_CHANNELS.split(',').map((c) => c.trim()).filter(Boolean);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return json({
        status: env.PACKAGES ? 'ok' : 'degraded',
        r2: Boolean(env.PACKAGES),
        manifest: Boolean(env.MANIFEST),
        publicKeyConfigured: Boolean(env.OTA_PUBLIC_KEY?.includes('BEGIN PUBLIC KEY')),
        channels: channels(env),
        at: new Date().toISOString(),
      });
    }

    // Lecture du manifeste : publique mais sans secret.
    const latest = /^\/packages\/(stable|beta|canary)\/latest$/.exec(url.pathname);
    if (latest && request.method === 'GET') {
      if (!env.MANIFEST) return json({ error: 'MANIFEST KV non lié', code: 'WORKER_MISCONFIGURED' }, 500);
      const manifest = await env.MANIFEST.get(`latest:${latest[1]}`, 'json');
      if (!manifest) return json({ error: 'aucun paquet publié sur ce canal', code: 'NOT_FOUND' }, 404);
      return json(manifest);
    }

    const match = FILE_RE.exec(decodeURIComponent(url.pathname.replace(/^\/packages\//, '')));
    if (!match) return json({ error: 'chemin de paquet invalide', code: 'BAD_PATH' }, 400);
    const [, channel, filename] = match as unknown as [string, string, string];
    const key = `${channel}/${filename}`;

    if (request.method === 'GET') {
      const object = await env.PACKAGES.get(key);
      if (!object) return json({ error: 'paquet absent', code: 'NOT_FOUND' }, 404);
      const data = await object.arrayBuffer();
      const signature = object.customMetadata?.['signature'] ?? '';
      const expectedSha = object.customMetadata?.['sha256'] ?? '';
      if (!signature || !env.OTA_PUBLIC_KEY) {
        return json({ error: 'métadonnées de signature absentes — distribution refusée', code: 'UNSIGNED_PACKAGE' }, 502);
      }
      const digest = await sha256Hex(data);
      if (expectedSha && expectedSha !== digest) {
        return json({ error: 'SHA-256 incohérent avec les métadonnées', code: 'INTEGRITY' }, 502);
      }
      const verdict = await verifyEd25519(env.OTA_PUBLIC_KEY, data, signature);
      if (!verdict.ok) {
        console.warn('signature refusée', { key, detail: verdict.detail });
        return json({ error: 'signature invalide — distribution refusée', code: 'BAD_SIGNATURE', detail: verdict.detail }, 502);
      }
      return new Response(data, {
        headers: {
          'content-type': 'application/octet-stream',
          'content-disposition': `attachment; filename="${filename}"`,
          'x-package-sha256': digest,
          'x-package-channel': channel,
          'cache-control': 'public, max-age=300',
        },
      });
    }

    if (request.method === 'PUT') {
      const token = extractBearer(request);
      if (!env.CF_SERVICE_TOKEN || !token || !constantTimeEqual(token, env.CF_SERVICE_TOKEN)) {
        return json({ error: 'jeton de service invalide', code: 'UNAUTHORIZED' }, 401);
      }
      const signature = request.headers.get('x-package-signature') ?? '';
      const version = request.headers.get('x-package-version') ?? '';
      if (!signature) return json({ error: 'en-tête x-package-signature manquant', code: 'BAD_REQUEST' }, 422);
      if (!/^\d+\.\d+\.\d+(-[a-z0-9.]+)?$/.test(version)) {
        return json({ error: 'en-tête x-package-version invalide', code: 'BAD_REQUEST' }, 422);
      }
      const data = await request.arrayBuffer();
      if (data.byteLength > Number(env.MAX_PACKAGE_BYTES)) {
        return json({ error: 'paquet trop volumineux', code: 'TOO_LARGE', max: Number(env.MAX_PACKAGE_BYTES) }, 413);
      }
      const digest = await sha256Hex(data);
      // On refuse de stocker un objet dont la signature ne correspond pas :
      // le bucket ne doit jamais contenir de binaire non signé.
      if (env.OTA_PUBLIC_KEY) {
        const verdict = await verifyEd25519(env.OTA_PUBLIC_KEY, data, signature);
        if (!verdict.ok) return json({ error: 'signature invalide — publication refusée', code: 'BAD_SIGNATURE', detail: verdict.detail }, 422);
      }
      await env.PACKAGES.put(key, data, {
        customMetadata: { signature, sha256: digest, version },
        httpMetadata: { contentType: 'application/octet-stream' },
      });
      if (env.MANIFEST) {
        await env.MANIFEST.put(
          `latest:${channel}`,
          JSON.stringify({
            channel,
            version,
            filename,
            sha256: digest,
            signature,
            bytes: data.byteLength,
            publishedAt: new Date().toISOString(),
            url: url.origin + '/packages/' + key,
          }),
        );
      }
      return json({ ok: true, channel, filename, version, sha256: digest, bytes: data.byteLength }, 201);
    }

    return json({ error: 'méthode non autorisée', code: 'METHOD' }, 405);
  },
} satisfies ExportedHandler<Env>;
