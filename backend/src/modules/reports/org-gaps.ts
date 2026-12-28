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

/** Entrée minimale d'une pratique pour la comptabilité de couverture. */
export interface PracticeCoverageInput {
  practiceId: string;
  controls: string[];
}

export interface PracticeCoverageSummary {
  /** Pratiques au référentiel (base). */
  total: number;
  /** Pratiques adressées par au moins un contrôle technique du script. */
  technical: number;
  /** Pratiques organisationnelles (JSON) présentes au référentiel. */
  organizational: number;
  /** Union technique ∪ organisationnel (aucun double comptage). */
  accounted: number;
  unaccounted: number;
  unaccountedIds: string[];
}

/**
 * Comptabilité exhaustive des pratiques (fonction pure, testée) : chaque
 * pratique du référentiel est soit adressée par un contrôle technique,
 * soit listée comme organisationnelle non adressable, soit — en toute
 * transparence — comptée comme restante « non couverte ». Utilisée par
 * le SSP (markdown §7 + déclaration de couverture) pour que l'auditeur
 * voie les 100 % du référentiel, y compris ce que l'outillage ne couvre pas.
 */
export function summarizePracticeCoverage(
  practices: PracticeCoverageInput[],
  gaps: Array<Pick<OrgGap, 'practice'>>,
): PracticeCoverageSummary {
  const allIds = new Set(practices.map((p) => p.practiceId));
  const technicalIds = new Set(
    practices.filter((p) => p.controls.length > 0).map((p) => p.practiceId),
  );
  const organizationalIds = new Set(
    gaps.map((g) => g.practice).filter((id) => allIds.has(id)),
  );
  const accountedIds = new Set([...technicalIds, ...organizationalIds]);
  const unaccountedIds = practices
    .map((p) => p.practiceId)
    .filter((id) => !accountedIds.has(id))
    .sort();
  return {
    total: practices.length,
    technical: technicalIds.size,
    organizational: organizationalIds.size,
    accounted: accountedIds.size,
    unaccounted: unaccountedIds.length,
    unaccountedIds,
  };
}
