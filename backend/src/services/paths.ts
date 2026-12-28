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
import { basename, isAbsolute, relative, resolve, sep } from 'node:path';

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
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** Résout `candidate` sous `root` ou lève `PathOutsideRootError`. */
export function resolveInsideRoot(root: string, candidate: string): string {
  if (!isInsideRoot(root, candidate)) throw new PathOutsideRootError(candidate);
  const base = resolve(root);
  return isAbsolute(candidate) ? resolve(candidate) : resolve(base, candidate);
}

/**
 * Jeton de nom de fichier sûr : `[a-z0-9_-]` uniquement, 1 à 64 caractères.
 *
 * Les valeurs utilisées pour composer un nom de fichier (type de rapport,
 * format, type de preuve) proviennent d'énumérations validées par zod. Cette
 * fonction le rend vérifiable *au point d'usage* : même si une route venait à
 * passer la valeur brute, aucune barre oblique, aucun `..` et aucun octet NUL
 * ne peut atteindre l'appel système.
 */
const SAFE_TOKEN = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export class UnsafePathTokenError extends Error {
  readonly code = 'UNSAFE_PATH_TOKEN';
  readonly statusCode = 400;
  constructor(readonly label: string, readonly value: unknown) {
    super(`valeur non autorisée pour ${label}`);
    this.name = 'UnsafePathTokenError';
  }
}

export function assertSafeToken(label: string, value: unknown): string {
  if (typeof value !== 'string' || !SAFE_TOKEN.test(value)) throw new UnsafePathTokenError(label, value);
  return value;
}

/** Version booléenne, pour les gardes en ligne dans les gabarits de nom. */
export function isSafeToken(value: unknown): boolean {
  return typeof value === 'string' && SAFE_TOKEN.test(value);
}

/**
 * Nom de fichier de rapport autorisé au téléchargement (alertes CodeQL
 * js/path-injection #41–#43) : nom nu (aucun séparateur) ET extension de
 * la liste fermée des formats produits (pdf/csv/html/md/json). Appliqué au
 * basename du chemin déjà confiné sous REPORTS_DIR — défense en profondeur
 * vérifiable au point d'usage, en plus de resolveInsideRoot.
 */
const REPORT_FILENAME = /^[A-Za-z0-9._-]+\.(pdf|csv|html|md|json)$/;

export function isAllowedReportFilename(filename: string): boolean {
  return basename(filename) === filename && REPORT_FILENAME.test(filename);
}
