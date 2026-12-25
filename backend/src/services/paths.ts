/**
 * Confinement de chemins (CWE-22 / CWE-73).
 *
 * Règle unique du dépôt : un chemin dérivé d'une entrée utilisateur n'est
 * utilisable que s'il reste **à l'intérieur** d'une racine autorisée.
 *
 * Pourquoi pas `resolved.startsWith(base)` : « /var/reports-evil » commence par
 * « /var/reports » et passerait le test. La comparaison correcte se fait avec
 * `path.relative`, qui rend « .. » dès que la cible sort de la racine.
 */
import { isAbsolute, relative, resolve } from 'node:path';

export class PathOutsideRootError extends Error {
  readonly code = 'PATH_OUTSIDE_ROOT';
  readonly statusCode = 400;
  constructor(readonly candidate: string) {
    super(`chemin hors de la racine autorisée : ${candidate}`);
    this.name = 'PathOutsideRootError';
  }
}

/** Vrai si `candidate` (relatif ou absolu) reste sous `root`. */
export function isInsideRoot(root: string, candidate: string): boolean {
  if (typeof candidate !== 'string' || candidate.length === 0) return false;
  // Un octet NUL tronque silencieusement le chemin au niveau système.
  if (candidate.includes('\0')) return false;
  const base = resolve(root);
  const target = isAbsolute(candidate) ? resolve(candidate) : resolve(base, candidate);
  const rel = relative(base, target);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/** Résout `candidate` sous `root` ou lève `PathOutsideRootError`. */
export function resolveInsideRoot(root: string, candidate: string): string {
  if (!isInsideRoot(root, candidate)) throw new PathOutsideRootError(candidate);
  const base = resolve(root);
  return isAbsolute(candidate) ? resolve(candidate) : resolve(base, candidate);
}
