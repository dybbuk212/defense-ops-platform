/** Contrôle d'accès par rôle, avec exigence MFA pour les rôles sensibles. */
import type { NextFunction, Request, Response } from 'express';
import type { Role } from './auth.js';

/** Matrice rôle → permissions. Toute route écriture exige operator+ ou admin. */
export const PERMISSIONS: Record<Role, string[]> = {
  admin: ['*'],
  auditor: ['audit:read', 'reports:read', 'reports:generate', 'agents:read', 'ad:read', 'traffic:read', 'dns:read', 'ai:ask'],
  operator: [
    'audit:read',
    'audit:write',
    'agents:read',
    'agents:restart',
    'deploy:execute',
    'incidents:read',
    'incidents:write',
    'traffic:read',
    'traffic:isolate',
    'ota:read',
    'ota:deploy',
    'dns:read',
    'dns:write',
    'reports:read',
    'reports:generate',
    'ai:ask',
  ],
  viewer: ['audit:read', 'incidents:read', 'agents:read', 'traffic:read', 'dns:read', 'ota:read', 'reports:read'],
};

export function can(role: Role, permission: string): boolean {
  const perms = PERMISSIONS[role] ?? [];
  return perms.includes('*') || perms.includes(permission);
}

export function authorize(permission: string, opts: { requireMfa?: boolean } = {}) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const user = req.user;
    if (!user) {
      res.status(401).json({ error: 'non authentifié', code: 'NO_USER' });
      return;
    }
    if (!can(user.role, permission)) {
      res.status(403).json({ error: `permission refusée : ${permission}`, code: 'FORBIDDEN', role: user.role });
      return;
    }
    // Les actions destructives ou de déploiement exigent un second facteur.
    const sensitive = /execute|isolate|deploy|write|restart/.test(permission);
    if ((opts.requireMfa ?? sensitive) && !user.mfaEnabled) {
      res.status(403).json({ error: 'MFA obligatoire pour cette action', code: 'MFA_REQUIRED' });
      return;
    }
    next();
  };
}
