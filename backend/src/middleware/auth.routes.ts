/**
 * Routes d'authentification : /api/auth
 * - login mot de passe + TOTP (si activé)
 * - refresh par cookie httpOnly
 * - enrôlement MFA obligatoire pour les rôles admin/operator
 */
import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { loadConfig } from '../config/index.js';
import { query } from '../config/database.js';
import { append } from '../services/audit-chain.service.js';
import { generateTotpSecret, otpauthUrl, verifyTotp } from '../services/crypto.service.js';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import { rateLimitHandler, rateLimitDefaults } from './rateLimit.js';
import { validate } from './validate.js';
import { asyncH } from './errorHandler.js';
import {
  authenticate,
  isRefreshTokenActive,
  persistRefreshToken,
  revokeRefreshToken,
  signAccessToken,
  signRefreshToken,
  type AuthUser,
  type Role,
} from './auth.js';

const cfg = loadConfig();
export const authRouter = Router();

const loginSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(8).max(200),
  totp: z.string().regex(/^\d{6}$/).optional(),
});

interface UserRow {
  id: number;
  email: string;
  display_name: string;
  role: Role;
  password_hash: string;
  mfa_secret: string | null;
  mfa_enabled: boolean;
  disabled: boolean;
}

function toAuthUser(u: UserRow): AuthUser {
  return { id: u.id, email: u.email, role: u.role, displayName: u.display_name, mfaEnabled: u.mfa_enabled };
}

// Budget global du routeur (le /login garde en plus son quota anti-bourrinage ci-dessous).
authRouter.use(rateLimit({ ...rateLimitDefaults, windowMs: 60_000, limit: 60, handler: rateLimitHandler }));

authRouter.post(
  '/login',
  rateLimit({
    ...rateLimitDefaults,
    windowMs: 15 * 60_000,
    limit: 10,
    handler: rateLimitHandler,
    // Anti-bourrinage par IP **et** par compte visé (borne la longueur du corps lu).
    keyGenerator: (req) => `${ipKeyGenerator(req.ip ?? '')}:${String((req.body as { email?: string })?.email ?? '').slice(0, 200)}`,
  }),
  validate(loginSchema),
  asyncH(async (req, res) => {
    const body = req.body as z.infer<typeof loginSchema>;
    const found = await query<UserRow>('SELECT * FROM users WHERE email = $1', [body.email]);
    const user = found.rows[0];
    // Comparaison systématique (anti-énumération par timing).
    const hash = user?.password_hash ?? '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidinv';
    const ok = await bcrypt.compare(body.password, hash);
    if (!user || !ok || user.disabled) {
      if (user) await query('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1', [user.id]);
      await append({ actor: body.email, action: 'auth.login_failed', payload: { reason: !user ? 'unknown_user' : !ok ? 'bad_password' : 'disabled' } });
      res.status(401).json({ error: 'identifiants invalides', code: 'BAD_CREDENTIALS' });
      return;
    }
    if (user.mfa_enabled) {
      if (!body.totp) {
        res.status(401).json({ error: 'code TOTP requis', code: 'MFA_REQUIRED' });
        return;
      }
      if (!user.mfa_secret || !verifyTotp(user.mfa_secret, body.totp)) {
        res.status(401).json({ error: 'code TOTP invalide', code: 'MFA_INVALID' });
        return;
      }
    }
    const authUser = toAuthUser(user);
    const access = signAccessToken(authUser);
    const refresh = signRefreshToken(user.id);
    await persistRefreshToken(user.id, refresh, req.headers['user-agent'] ?? '');
    await query('UPDATE users SET last_login_at = now(), failed_logins = 0 WHERE id = $1', [user.id]);
    await append({ actor: user.email, action: 'auth.login', payload: { role: user.role, mfa: user.mfa_enabled } });
    res
      .cookie('refresh_token', refresh, {
        httpOnly: true,
        secure: cfg.isProd,
        sameSite: 'strict',
        maxAge: 7 * 24 * 3600 * 1000,
        path: '/api/auth',
      })
      .json({ accessToken: access, user: authUser, expiresIn: cfg.JWT_EXPIRES_IN });
  }),
);

authRouter.post(
  '/refresh',
  asyncH(async (req, res) => {
    const token = (req.cookies as Record<string, string> | undefined)?.['refresh_token'];
    if (!token || !(await isRefreshTokenActive(token))) {
      res.status(401).json({ error: 'refresh token invalide', code: 'REFRESH_INVALID' });
      return;
    }
    const { default: jwt } = await import('jsonwebtoken');
    const payload = jwt.verify(token, cfg.JWT_SECRET) as { sub: string };
    const found = await query<UserRow>('SELECT * FROM users WHERE id = $1', [Number(payload.sub)]);
    const user = found.rows[0];
    if (!user || user.disabled) {
      res.status(401).json({ error: 'compte indisponible', code: 'USER_DISABLED' });
      return;
    }
    res.json({ accessToken: signAccessToken(toAuthUser(user)), user: toAuthUser(user) });
  }),
);

authRouter.post(
  '/logout',
  asyncH(async (req, res) => {
    const token = (req.cookies as Record<string, string> | undefined)?.['refresh_token'];
    if (token) await revokeRefreshToken(token);
    await append({ actor: 'session', action: 'auth.logout', payload: {} });
    res.clearCookie('refresh_token', { path: '/api/auth' }).status(204).end();
  }),
);

authRouter.get(
  '/me',
  authenticate,
  asyncH(async (req, res) => {
    res.json({ user: req.user });
  }),
);

authRouter.post(
  '/mfa/setup',
  authenticate,
  asyncH(async (req, res) => {
    const user = req.user!;
    const secret = generateTotpSecret();
    // Le secret n'est activé qu'après vérification d'un premier code.
    await query('UPDATE users SET mfa_secret = $2, mfa_enabled = false WHERE id = $1', [user.id, secret]);
    res.json({ secret, otpauth: otpauthUrl(secret, user.email, cfg.MFA_ISSUER), next: 'POST /api/auth/mfa/verify avec un code à 6 chiffres' });
  }),
);

authRouter.post(
  '/mfa/verify',
  authenticate,
  validate(z.object({ totp: z.string().regex(/^\d{6}$/) })),
  asyncH(async (req, res) => {
    const user = req.user!;
    const found = await query<{ mfa_secret: string | null }>('SELECT mfa_secret FROM users WHERE id = $1', [user.id]);
    const secret = found.rows[0]?.mfa_secret;
    if (!secret) {
      res.status(400).json({ error: 'aucun enrôlement MFA en cours', code: 'NO_MFA_SETUP' });
      return;
    }
    if (!verifyTotp(secret, (req.body as { totp: string }).totp)) {
      res.status(401).json({ error: 'code invalide', code: 'MFA_INVALID' });
      return;
    }
    await query('UPDATE users SET mfa_enabled = true WHERE id = $1', [user.id]);
    await append({ actor: user.email, action: 'auth.mfa_enabled', payload: {} });
    res.json({ ok: true, mfaEnabled: true, note: 'Reconnectez-vous : le jeton courant ne porte pas encore l’attribut MFA.' });
  }),
);
