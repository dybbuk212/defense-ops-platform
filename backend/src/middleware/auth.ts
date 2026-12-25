/**
 * Authentification JWT (access court + refresh en cookie httpOnly).
 * Le refresh token est stocké haché (SHA-256) dans `refresh_tokens`.
 */
import type { NextFunction, Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { loadConfig } from '../config/index.js';
import { query } from '../config/database.js';
import { sha256Hex } from '../services/crypto.service.js';

const cfg = loadConfig();

export type Role = 'admin' | 'auditor' | 'operator' | 'viewer';

export interface AuthUser {
  id: number;
  email: string;
  role: Role;
  displayName: string;
  mfaEnabled: boolean;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
      requestId?: string;
    }
  }
}

export interface AccessClaims {
  sub: string;
  email: string;
  role: Role;
  name: string;
  mfa: boolean;
}

export function signAccessToken(user: AuthUser): string {
  const claims: AccessClaims = {
    sub: String(user.id),
    email: user.email,
    role: user.role,
    name: user.displayName,
    mfa: user.mfaEnabled,
  };
  return jwt.sign(claims, cfg.JWT_SECRET, { expiresIn: cfg.JWT_EXPIRES_IN as jwt.SignOptions['expiresIn'] });
}

export function signRefreshToken(userId: number): string {
  // `jti` aléatoire : sans lui, deux connexions dans la même seconde produisent
  // un jeton identique (même sub + même iat) et violent l'unicité du hash.
  return jwt.sign({ sub: String(userId), typ: 'refresh', jti: randomUUID() }, cfg.JWT_SECRET, {
    expiresIn: cfg.REFRESH_EXPIRES_IN as jwt.SignOptions['expiresIn'],
  });
}

export async function persistRefreshToken(userId: number, token: string, userAgent = ''): Promise<void> {
  await query(
    `INSERT INTO refresh_tokens (user_id, token_hash, user_agent, expires_at)
     VALUES ($1, $2, $3, now() + interval '7 days')
     ON CONFLICT (token_hash) DO NOTHING`,
    [userId, sha256Hex(token), userAgent.slice(0, 300)],
  );
}

export async function revokeRefreshToken(token: string): Promise<void> {
  await query('UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1', [sha256Hex(token)]);
}

export async function isRefreshTokenActive(token: string): Promise<boolean> {
  const res = await query<{ ok: boolean }>(
    `SELECT (revoked_at IS NULL AND expires_at > now()) AS ok
       FROM refresh_tokens WHERE token_hash = $1`,
    [sha256Hex(token)],
  );
  return res.rows[0]?.ok === true;
}

export function authenticate(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization ?? '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Bearer' || !token) {
    res.status(401).json({ error: 'jeton absent', code: 'NO_TOKEN' });
    return;
  }
  try {
    const claims = jwt.verify(token, cfg.JWT_SECRET) as AccessClaims;
    req.user = {
      id: Number(claims.sub),
      email: claims.email,
      role: claims.role,
      displayName: claims.name,
      mfaEnabled: claims.mfa === true,
    };
    next();
  } catch (err) {
    const expired = (err as Error).name === 'TokenExpiredError';
    res.status(401).json({ error: expired ? 'jeton expiré' : 'jeton invalide', code: expired ? 'TOKEN_EXPIRED' : 'BAD_TOKEN' });
  }
}
