/**
 * Limiteur de débit : le middleware est `express-rate-limit` (reconnu par
 * CodeQL `js/missing-rate-limiting`), invoqué directement dans les routeurs.
 * Ce test vérifie le comportement observable : au-delà du budget, 429 avec
 * le corps historique `{ code: 'RATE_LIMIT', max, windowMs }`.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import express from 'express';
import rateLimit from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from '../../src/middleware/rateLimit.js';

test('au-delà du budget : 429 RATE_LIMIT avec max/windowMs, avant : 200', async () => {
  const app = express();
  app.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 3, handler: rateLimitHandler }));
  app.get('/ping', (_req, res) => res.json({ ok: true }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  try {
    const addr = server.address();
    assert.ok(addr !== null && typeof addr === 'object');
    const base = `http://127.0.0.1:${addr.port}`;
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${base}/ping`);
      assert.equal(res.status, 200, `requête ${i + 1} sous le budget`);
    }
    const blocked = await fetch(`${base}/ping`);
    assert.equal(blocked.status, 429);
    const body = (await blocked.json()) as { code?: string; max?: number; windowMs?: number };
    assert.equal(body.code, 'RATE_LIMIT');
    assert.equal(body.max, 3);
    assert.equal(body.windowMs, 60_000);
    assert.equal(blocked.headers.get('retry-after'), '60');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
