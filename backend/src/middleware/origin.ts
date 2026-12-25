/**
 * Défense anti-CSRF (CWE-352).
 *
 * Le jeton d'accès est un JWT porté par l'en-tête `Authorization: Bearer` : il
 * n'est jamais lu depuis un cookie, donc une requête forgée par un site tiers ne
 * peut pas l'obtenir. Le seul cookie du système est le jeton de rafraîchissement
 * (`httpOnly`, `SameSite=Strict`, `Path=/api/auth`) : un formulaire d'un autre
 * domaine ne peut pas le joindre.
 *
 * Ce garde-fou ajoute la vérification d'origine sur toute méthode qui modifie
 * l'état. Trois cas :
 *  - `Origin` absent (curl, script, appel serveur à serveur) : le navigateur
 *    n'est pas l'émetteur, il n'y a pas de requête intersite forgée possible ;
 *  - `Origin` présent et autorisé (`CORS_ORIGINS`) : requête normale de l'UI ;
 *  - `Origin` présent et inconnu : refus 403, avant toute lecture du corps.
 *
 * Un `Origin: null` correspond à une iframe sandbox ou à un fichier local : il
 * est refusé comme une origine inconnue.
 */
import type { NextFunction, Request, Response } from 'express';
import { loadConfig } from '../config/index.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function requireSameOrigin(req: Request, res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method)) {
    next();
    return;
  }
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || origin.length === 0) {
    // Pas de navigateur : la protection dépend de l'absence de cookie ambiant,
    // qui est garantie par SameSite=Strict sur le seul cookie existant.
    next();
    return;
  }
  const allowed = loadConfig().corsOrigins;
  if (origin === 'null' || !allowed.includes(origin)) {
    res.status(403).json({ error: 'origine de la requête refusée', code: 'CSRF_ORIGIN' });
    return;
  }
  next();
}
