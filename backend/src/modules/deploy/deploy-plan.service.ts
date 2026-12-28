/**
 * Construction du plan de déploiement MeraglimFSO v4.3-DEFENSE.
 *
 * Ce module ne déploie rien : il transforme une intention (profil + options)
 * en **ligne de commande exacte** que le script acceptera, ou refuse de la
 * produire avec un motif lisible. Deux règles le gouvernent :
 *
 *  1. **Le bloc `param()` du script fait foi.** Les noms et les `ValidateSet`
 *     sont lus dans `scripts/meraglim/MeraglimFSO_v4.3-DEFENSE.ps1` à
 *     l'exécution. Un drapeau inventé (`-OutputDirectory`, `-NonInteractive`,
 *     `-EnableStrictCertRevocation`, tous proposés par des plans externes) est
 *     donc rejeté ici au lieu d'échouer sur le poste après 20 minutes de
 *     préparation.
 *  2. **Aucun secret dans le plan.** Les identifiants WinRM ne sont jamais
 *     passés au script : le plan ne contient que des paramètres de durcissement.
 *     Un champ d'allure sensible est refusé, pas masqué.
 */
import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { childLogger } from '../../services/logger.js';

const log = childLogger('deploy-plan');

const here = dirname(fileURLToPath(import.meta.url));
/** Racine du dépôt vue depuis `backend/src/modules/deploy` (compilé ou non). */
export const SCRIPT_PATH = join(here, '..', '..', '..', '..', 'scripts', 'meraglim', 'MeraglimFSO_v4.3-DEFENSE.ps1');

export type ParamType = 'switch' | 'string' | 'string[]' | 'int';

export interface ScriptParam {
  name: string;
  type: ParamType;
  validateSet?: string[];
  /** Alias déclarés (`[Alias('Profile')]`) : utilisables comme nom de paramètre. */
  aliases?: string[];
}

/** Extrait le bloc `param ( … )` et ses attributs. Tolérant au formatage. */
export function parseScriptParams(source: string): Map<string, ScriptParam> {
  const start = source.search(/^param\s*\(/m);
  if (start < 0) return new Map();
  let depth = 0;
  let end = -1;
  for (let i = source.indexOf('(', start); i < source.length; i += 1) {
    if (source[i] === '(') depth += 1;
    else if (source[i] === ')') {
      depth -= 1;
      if (depth === 0) {
        end = i;
        break;
      }
    }
  }
  if (end < 0) return new Map();
  const block = source.slice(start, end);
  // Un attribut peut s'écrire sur plusieurs lignes :
  //   [ValidateSet('A', 'B',
  //                'C')]
  // On replie les retours à la ligne tant qu'un crochet reste ouvert, sinon le
  // ValidateSet du profil (écrit ainsi dans le script) serait perdu.
  let folded = '';
  let bracketDepth = 0;
  for (const ch of block) {
    if (ch === '\n' && bracketDepth > 0) {
      folded += ' ';
      continue;
    }
    if (ch === '[') bracketDepth += 1;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    folded += ch;
  }

  const params = new Map<string, ScriptParam>();
  let pendingSet: string[] | undefined;
  let pendingAliases: string[] | undefined;
  for (const rawLine of folded.split(/\r?\n/)) {
    const line = rawLine.trim();
    const aliasMatch = /\[Alias\(([^)]*)\)\]/.exec(line);
    if (aliasMatch) {
      pendingAliases = (aliasMatch[1] ?? '')
        .split(',')
        .map((v) => v.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
    }
    const setMatch = /\[ValidateSet\(([^)]*)\)\]/.exec(line);
    if (setMatch) {
      pendingSet = (setMatch[1] ?? '')
        .split(',')
        .map((v) => v.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
    }
    // `[switch] $NoReboot,` · `[string] $ProxyServer = '',` · `[int] $BastionProbePort = 0,`
    const decl = /\[(switch|string\[\]|string|int)\]\s*\$([A-Za-z_]\w*)/.exec(line);
    if (decl) {
      const type = decl[1] as ParamType;
      const name = decl[2]!;
      if (!params.has(name)) {
        params.set(name, {
          name,
          type,
          ...(pendingSet ? { validateSet: pendingSet } : {}),
          ...(pendingAliases ? { aliases: pendingAliases } : {}),
        });
      }
      pendingSet = undefined;
      pendingAliases = undefined;
    }
  }
  return params;
}

let cache: { mtimeMs: number; params: Map<string, ScriptParam> } | null = null;

/** Paramètres du script, avec cache invalidé par la date de modification. */
export function scriptParams(): { params: Map<string, ScriptParam>; available: boolean; path: string } {
  try {
    // Lecture AVANT le stat (alerte js/file-system-race #48) : aucun
    // check-then-use. Le fichier est relu à chaque appel (script de
    // paramètres, pas un chemin chaud) ; le cache ne sert qu'à éviter le
    // re-parsing quand le mtime n'a pas bougé depuis la lecture.
    const raw = readFileSync(SCRIPT_PATH, 'utf8');
    const { mtimeMs } = statSync(SCRIPT_PATH);
    if (!cache || cache.mtimeMs !== mtimeMs) {
      cache = { mtimeMs, params: parseScriptParams(raw) };
    }
    return { params: cache.params, available: cache.params.size > 0, path: SCRIPT_PATH };
  } catch (err) {
    log.warn('bloc param() illisible', { error: (err as Error).message });
    return { params: new Map(), available: false, path: SCRIPT_PATH };
  }
}

export interface PlanOptions {
  enableFips?: boolean;
  enableForcedProxy?: boolean;
  proxyServer?: string;
  proxyPort?: number;
  enableStrictBastionRouting?: boolean;
  bastionIp?: string;
  bastionProbePort?: number;
  installSysmon?: boolean;
  sysmonMode?: 'Minimal' | 'HighFidelity';
  sysmonPath?: string;
  extendedLogRetention?: boolean;
  generateProofPackage?: boolean;
  fullCmmcMapping?: boolean;
  asrMode?: 'Audit' | 'Block';
  defenderMode?: 'Audit' | 'Block';
  ntlmMode?: 'Off' | 'Audit' | 'Block';
  enableIpsecVerification?: boolean;
  enableBitLocker?: boolean;
  bitLockerEscrow?: 'EntraID' | 'AD' | 'None';
  enableUsbLock?: boolean;
  denyUnencryptedRemovable?: boolean;
  disableRdp?: boolean;
  disableNetBios?: boolean;
  disableWindowsScriptHost?: boolean;
  blockOutboundLegacy?: boolean;
  blockInboundIcmp?: boolean;
  noRestorePoint?: boolean;
  noReboot?: boolean;
  force?: boolean;
}

export interface PlanInput {
  mode: 'Audit' | 'Apply';
  profile: string;
  options: PlanOptions;
  /**
   * Profils que l'API sait réellement orchestrer (`GET /api/deploy/profiles`).
   * Le script en accepte davantage : un profil du script sans séquence d'étapes
   * côté API produirait un plan valide mais inexécutable. On le dit ici.
   */
  orchestratedProfiles?: string[];
}

export interface PlanBlocker {
  code: string;
  message: string;
}

export interface DeployPlan {
  mode: 'Audit' | 'Apply';
  profile: string;
  /** Arguments passés au script, sans le nom du script. */
  argv: string[];
  commandLine: string;
  executable: boolean;
  blockers: PlanBlocker[];
  warnings: string[];
  rebootExpected: boolean;
  optionsApplied: string[];
  paramCheck: {
    script: string;
    available: boolean;
    verified: string[];
    unknown: string[];
  };
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const HOST = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
/** Caractères qui changeraient le sens de la ligne de commande PowerShell. */
const UNSAFE = /['"`$;|&<>\r\n\t\\]/;

/** Valeur PowerShell sûre : on refuse, on n'échappe pas. */
export function quotePs(value: string): string {
  if (value.length === 0 || UNSAFE.test(value)) {
    throw Object.assign(new Error(`valeur refusée pour la ligne de commande : ${JSON.stringify(value)}`), {
      code: 'UNSAFE_VALUE',
      statusCode: 400,
    });
  }
  return `'${value}'`;
}

/**
 * Paramètres communs fournis par `[CmdletBinding()]` : acceptés par tout script
 * PowerShell avancé, donc légitimes sans figurer dans le bloc `param()`.
 */
export const COMMON_PARAMS = new Set([
  'WhatIf', 'Confirm', 'Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction',
  'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer',
  'PipelineVariable', 'ProgressAction',
]);

/** Vrai si `flag` (sans le tiret) est un paramètre du script (nom, alias ou paramètre commun). */
export function isScriptParam(flag: string, params: Map<string, ScriptParam>): boolean {
  if (COMMON_PARAMS.has(flag)) return true;
  for (const p of params.values()) {
    if (p.name.toLowerCase() === flag.toLowerCase()) return true;
    if (p.aliases?.some((a) => a.toLowerCase() === flag.toLowerCase())) return true;
  }
  return false;
}

export function buildPlan(input: PlanInput, scriptParamMap?: Map<string, ScriptParam>): DeployPlan {
  const lookup = scriptParamMap ?? scriptParams().params;
  const scriptAvailable = lookup.size > 0;
  const blockers: PlanBlocker[] = [];
  const warnings: string[] = [];
  const optionsApplied: string[] = [];
  const argv: string[] = [];

  const profileParam = lookup.get('HardeningProfile');
  const allowedProfiles = profileParam?.validateSet ?? [
    'DefenseStandard',
    'DefenseHighSecurity',
    'DefenseAirGapped',
    'DefenseKiosk',
  ];
  if (!allowedProfiles.includes(input.profile)) {
    blockers.push({
      code: 'PROFILE_UNKNOWN',
      message: `profil « ${input.profile} » hors du ValidateSet du script (${allowedProfiles.join(', ')})`,
    });
  }

  if (input.orchestratedProfiles && !input.orchestratedProfiles.includes(input.profile)) {
    blockers.push({
      code: 'PROFILE_NOT_ORCHESTRATED',
      message: `le script accepte « ${input.profile} », mais l’API n’a pas de séquence d’étapes pour ce profil (orchestrés : ${input.orchestratedProfiles.join(', ') || 'aucun'}).`,
    });
  }

  const o = input.options;
  argv.push('-Mode', input.mode);
  argv.push('-HardeningProfile', quotePs(input.profile));

  // --- Sortie et preuves -----------------------------------------------------
  if (o.generateProofPackage) {
    argv.push('-GenerateProofPackage');
    optionsApplied.push('paquet de preuves ZIP');
  }
  if (o.fullCmmcMapping) {
    argv.push('-FullCmmcMapping');
    optionsApplied.push('mapping CMMC complet');
  }
  if (o.extendedLogRetention) {
    argv.push('-ExtendedLogRetention');
    optionsApplied.push('rétention étendue des journaux');
  }

  // --- v4.3 : FIPS -----------------------------------------------------------
  if (o.enableFips) {
    argv.push('-EnableFIPSMode');
    optionsApplied.push('mode FIPS');
    warnings.push(
      'FIPS : redémarrage requis. Un contrôleur de domaine qui exige RC4 ou un pilote non validé peut cesser de fonctionner — vérifier les types de chiffrement Kerberos avant un poste joint au domaine.',
    );
  }

  // --- v4.3 : proxy forcé ----------------------------------------------------
  if (o.enableForcedProxy) {
    const server = (o.proxyServer ?? '').trim();
    const port = o.proxyPort ?? 3128;
    if (!server || !(IPV4.test(server) || HOST.test(server))) {
      blockers.push({ code: 'PROXY_SERVER_INVALID', message: 'proxy activé sans adresse valide (IPv4 ou nom d’hôte)' });
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      blockers.push({ code: 'PROXY_PORT_INVALID', message: `port de proxy hors plage : ${String(o.proxyPort)}` });
    }
    if (blockers.length === 0) {
      argv.push('-EnableForcedProxy', '-ProxyServer', quotePs(server), '-ProxyPort', String(port));
      optionsApplied.push(`proxy système ${server}:${port}`);
    }
    warnings.push(
      'Proxy forcé : portée réelle WinINET / WinHTTP / .NET (proxy système). Un binaire qui ouvre un socket TCP brut l’ignore — l’application réelle se fait au pare-feu (isolation bastion) et sur le bastion.',
    );
  }

  // --- v4.3 : isolation sortante --------------------------------------------
  if (o.enableStrictBastionRouting) {
    const bastion = (o.bastionIp ?? '').trim();
    if (!IPV4.test(bastion)) {
      blockers.push({ code: 'BASTION_IP_INVALID', message: 'isolation activée sans IPv4 de bastion valide' });
    }
    const probe = o.bastionProbePort ?? 0;
    if (!Number.isInteger(probe) || probe < 0 || probe > 65535) {
      blockers.push({ code: 'BASTION_PORT_INVALID', message: `port de sonde hors plage : ${String(o.bastionProbePort)}` });
    }
    if (!blockers.some((b) => b.code.startsWith('BASTION'))) {
      argv.push('-EnableStrictBastionRouting', '-BastionIP', quotePs(bastion));
      if (probe > 0) argv.push('-BastionProbePort', String(probe));
      optionsApplied.push(`isolation sortante via ${bastion}`);
    }
    warnings.push(
      'Isolation sortante : le poste ne garde que le bastion, le DNS, le DHCP et (si joint) les ports du contrôleur de domaine. Le script sonde d’abord le bastion sur 443/3128/8080 (plus le port de proxy et le port de sonde s’ils sont fournis) et REFUSE d’isoler s’il ne répond pas ; il écrit RECOVERY_EGRESS.txt avant toute modification.',
    );
    if (o.force) {
      warnings.push('-Force court-circuite ce refus : un poste peut être isolé sans recours réseau. À n’utiliser qu’avec un accès console physique vérifié.');
    }
  }

  // --- Sysmon ----------------------------------------------------------------
  if (o.installSysmon) {
    argv.push('-InstallSysmon');
    if (o.sysmonPath) argv.push('-SysmonPath', quotePs(o.sysmonPath));
    argv.push('-SysmonMode', quotePs(o.sysmonMode ?? 'HighFidelity'));
    optionsApplied.push(`Sysmon (${o.sysmonMode ?? 'HighFidelity'})`);
  }

  // --- Modes de protection ---------------------------------------------------
  if (o.asrMode) {
    argv.push('-AsrMode', quotePs(o.asrMode));
    optionsApplied.push(`ASR ${o.asrMode}`);
  }
  if (o.defenderMode) {
    argv.push('-DefenderMode', quotePs(o.defenderMode));
    optionsApplied.push(`Defender ${o.defenderMode}`);
  }
  if (o.ntlmMode) {
    argv.push('-NtlmMode', quotePs(o.ntlmMode));
    optionsApplied.push(`NTLM ${o.ntlmMode}`);
  }

  // --- Contrôles à drapeau ---------------------------------------------------
  const switches: Array<[keyof PlanOptions, string, string]> = [
    ['enableIpsecVerification', '-EnableIPsecVerification', 'vérification IPsec'],
    ['enableBitLocker', '-EnableBitLocker', 'BitLocker'],
    ['enableUsbLock', '-EnableUsbLock', 'verrou USB'],
    ['denyUnencryptedRemovable', '-DenyUnencryptedRemovable', 'refus des supports amovibles non chiffrés'],
    ['disableRdp', '-DisableRdp', 'RDP désactivé'],
    ['disableNetBios', '-DisableNetBios', 'NetBIOS désactivé'],
    ['disableWindowsScriptHost', '-DisableWindowsScriptHost', 'WSH désactivé'],
    ['blockOutboundLegacy', '-BlockOutboundLegacy', 'sorties héritées bloquées'],
    ['blockInboundIcmp', '-BlockInboundIcmp', 'ICMP entrant bloqué'],
    ['noRestorePoint', '-NoRestorePoint', 'sans point de restauration'],
    ['noReboot', '-NoReboot', 'sans redémarrage'],
    ['force', '-Force', 'mode forcé'],
  ];
  for (const [key, flag, label] of switches) {
    if (o[key] === true) {
      argv.push(flag);
      optionsApplied.push(label);
    }
  }
  if (o.enableBitLocker) {
    argv.push('-BitLockerEscrow', quotePs(o.bitLockerEscrow ?? 'None'));
    if ((o.bitLockerEscrow ?? 'None') === 'None') {
      warnings.push('BitLocker sans dépôt de clé (BitLockerEscrow=None) : une clé perdue signifie des données perdues. Choisir AD ou EntraID.');
    }
  }
  if (o.noRestorePoint) {
    warnings.push('Sans point de restauration, un retour arrière repose uniquement sur -Mode Rollback et l’état enregistré par le script.');
  }

  // --- Vérification finale contre le bloc param() ---------------------------
  const verified: string[] = [];
  const unknown: string[] = [];
  for (const arg of argv) {
    if (!arg.startsWith('-')) continue;
    const name = arg.slice(1);
    if (scriptAvailable && !isScriptParam(name, lookup)) unknown.push(name);
    else verified.push(name);
  }
  if (!scriptAvailable) {
    warnings.push(
      `bloc param() introuvable (${SCRIPT_PATH}) : les drapeaux n’ont pas pu être vérifiés contre le script réel. Plan non exécutable en l’état.`,
    );
  }
  for (const name of unknown) {
    blockers.push({ code: 'FLAG_UNKNOWN', message: `-${name} n’existe pas dans le bloc param() du script v4.3` });
  }

  // Ce que le script ne promet pas, même quand le plan est valide.
  warnings.push(
    'Ce plan couvre les paramètres de durcissement, pas les paramètres communs PowerShell. -WhatIf est bien honoré par le script, mais via $WhatIfPreference et non via ShouldProcess : la prévisualisation de référence reste -Mode Audit.',
  );
  warnings.push(
    'Vérification de révocation des certificats : contrôle toujours évalué (Certificate_Revocation_WININET), sans commutateur, de portée WinINET/WinHTTP seulement.',
  );

  const rebootExpected = input.mode === 'Apply' && Boolean((o.enableFips || o.enableStrictBastionRouting) && !o.noReboot);
  if (rebootExpected) warnings.push('Apply avec FIPS ou isolation sortante : redémarrage attendu en fin d’exécution.');

  return {
    mode: input.mode,
    profile: input.profile,
    argv,
    commandLine: `& 'MeraglimFSO_v4.3-DEFENSE.ps1' ${argv.join(' ')}`,
    executable: blockers.length === 0,
    blockers,
    warnings,
    rebootExpected,
    optionsApplied,
    paramCheck: { script: SCRIPT_PATH, available: scriptAvailable, verified, unknown },
  };
}
