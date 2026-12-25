/**
 * Pratiques CMMC non adressables par l'outillage.
 *
 * Source unique : `scripts/meraglim/config/practices-non-adressables.json`.
 * Ce module ne lit que le fichier : il ne consulte pas la base et n'invente
 * aucun état. Les champs propriétaire / échéance y sont volontairement absents —
 * c'est à l'organisation de les renseigner dans son POA&M.
 */
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface OrgGap {
  practice: string;
  family: string;
  intitule: string;
  preuveAttendue: string;
}

export interface OrgGapsFile {
  referentiel: string;
  version: string;
  pratiques: OrgGap[];
}

const CONFIG_PATH = resolve(process.cwd(), 'scripts/meraglim/config/practices-non-adressables.json');
/** Repli quand l'API tourne depuis `backend/` (cwd = backend). */
const CONFIG_PATH_FALLBACK = resolve(process.cwd(), '../scripts/meraglim/config/practices-non-adressables.json');

let cache: OrgGapsFile | null = null;

function load(): OrgGapsFile {
  if (cache) return cache;
  let raw: string | null = null;
  for (const candidate of [CONFIG_PATH, CONFIG_PATH_FALLBACK]) {
    try {
      raw = readFileSync(candidate, 'utf8');
      break;
    } catch {
      // chemin suivant
    }
  }
  if (!raw) {
    // Pas de repli silencieux : un POA&M sans section organisationnelle serait
    // trompeur pour l'auditeur.
    throw new Error(`fichier de pratiques non adressables introuvable (${CONFIG_PATH})`);
  }
  const parsed = JSON.parse(raw) as OrgGapsFile;
  if (!Array.isArray(parsed.pratiques) || parsed.pratiques.length === 0) {
    throw new Error('pratiques non adressables : liste vide ou invalide');
  }
  for (const p of parsed.pratiques) {
    if (!p.practice || !p.intitule || !p.preuveAttendue) {
      throw new Error(`pratique non adressable incomplète : ${JSON.stringify(p)}`);
    }
  }
  cache = parsed;
  return parsed;
}

export function organizationalGaps(): OrgGap[] {
  return load().pratiques;
}

export function organizationalGapRows(): string {
  return organizationalGaps()
    .map((g) => `| ${g.practice} | ${g.intitule.replace(/\|/g, '/')} | ${g.preuveAttendue.replace(/\|/g, '/')} | ____ | ____ |`)
    .join('\n');
}

export function configPath(): string {
  return join(CONFIG_PATH);
}
