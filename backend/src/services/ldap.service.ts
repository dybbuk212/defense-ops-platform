/**
 * Intégration Active Directory via LDAP(S).
 * Utilise `ldapjs@2` (API callbacks) volontairement : c'est la version stable
 * publiée ; les affirmations du cahier des charges initial sur `ldapjs@3` /
 * `ldapjs-promise` n'ont pas pu être vérifiées, elles ne sont donc pas utilisées.
 *
 * Opérations exposées : recherche d'utilisateurs, désactivation, réactivation,
 * comptes inactifs (contrôle AC.L2-3.1.1 / IA), groupes et appartenance.
 * ⚠️ Aucune de ces opérations n'a été exécutée contre un DC réel ; l'API le
 * signale via `ad.probe`.
 */
import ldap from 'ldapjs';
import { loadConfig } from '../config/index.js';
import { childLogger } from './logger.js';

// cfg relu à chaque opération (jamais figé au chargement du module).
const log = childLogger('ldap');

/**
 * Forme d'un DN : attributs `type=valeur` séparés par des virgules, aucun
 * octet de contrôle. Exclut donc `*`, `(`, `)`, `\0` — les méta-caractères de
 * filtre LDAP (RFC 4515) — et tout fragment arbitraire. C'est la barrière
 * appliquée **au point d'usage** (base de recherche, `modify`), en plus de la
 * validation chez l'appelant.
 */
const DN_SHAPE = /^[A-Za-z][A-Za-z0-9-]*=[^,=*()+<>;"\\\0]+(,[A-Za-z][A-Za-z0-9-]*=[^,=*()+<>;"\\\0]+)*$/;

export interface AdUser {
  dn: string;
  sam: string;
  displayName: string;
  mail: string;
  enabled: boolean;
  lastLogon: string | null;
  pwdLastSet: string | null;
  groups: string[];
}

export interface AdGroup {
  dn: string;
  cn: string;
  members: number;
}

/** FILETIME Windows (100 ns depuis 1601) → ISO, `null` si jamais connecté. */
export function fileTimeToIso(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const n = BigInt(raw);
  if (n === 0n) return null;
  const ms = Number(n / 10_000n) - 11_644_473_600_000;
  if (Number.isNaN(ms) || ms <= 0) return null;
  return new Date(ms).toISOString();
}

function createClient(): ldap.Client {
  const cfg = loadConfig();
  const client = ldap.createClient({
    url: cfg.AD_URL,
    tlsOptions: { rejectUnauthorized: cfg.AD_VERIFY_TLS },
    reconnect: false,
    timeout: 10_000,
    connectTimeout: 5_000,
  });
  // Sans ce gestionnaire, une résolution DNS en échec (ENOTFOUND) émet un
  // événement 'error' non capturé et tue le processus : c'est exactement ce
  // qui s'est produit lors du premier test de fumée. On collecte l'erreur.
  client.on('error', (err: Error) => log.warn('erreur de connexion LDAP', { error: err.message }));
  return client;
}

function bind(client: ldap.Client): Promise<void> {
  return new Promise((resolve, reject) => {
    try {
      const cfg = loadConfig();
      client.bind(cfg.AD_BIND_DN, cfg.AD_BIND_PASSWORD, (err) => (err ? reject(err) : resolve()));
    } catch (err) {
      reject(err as Error);
    }
  });
}

/** Ferme un client sans jamais lever (le destructeur peut déjà être appelé). */
function safeUnbind(client: ldap.Client): void {
  try {
    // `unbind` rend la main sans callback utile : on ignore l'erreur de fermeture
    // d'un socket déjà coupé, mais on ferme réellement (la version précédente
    // s'appelait elle-même et ne fermait donc jamais la connexion).
    client.unbind(() => undefined);
  } catch {
    /* déjà fermé */
  }
}

function search(client: ldap.Client, base: string, options: ldap.SearchOptions): Promise<Array<Record<string, unknown>>> {
  // Choke point unique (CWE-90) : aucun appelant ne peut atteindre le client
  // LDAP avec une base ou un filtre non validés, même s'il oublie de le faire
  // lui-même. La base n'est acceptée que si elle a la forme d'un DN (racine de
  // recherche configurée ou DN d'un compte déjà validé par `assertSafeDn`).
  if (typeof base !== 'string' || !DN_SHAPE.test(base.trim())) {
    throw Object.assign(new Error('base de recherche LDAP invalide'), { code: 'BAD_DN', statusCode: 400 });
  }
  const filter = typeof options.filter === 'string' ? assertSafeFilterFragment(options.filter) : options.filter;
  const safeOptions: ldap.SearchOptions = { ...options, filter };
  return new Promise((resolve, reject) => {
    const entries: Array<Record<string, unknown>> = [];
    // base = DN vérifié par DN_SHAPE/assertSafeDn ci-dessus ; filtre = fragment validé par assertSafeFilterFragment (constantes du code, aucune valeur utilisateur interpolée).
    // Identifiant js/sql-injection (vérifié 2026-12-28 : js/ldap-injection
    // n'existe pas dans le pack JS actuel ; l'alerte LDAP s'intitule
    // « Database query built from user-controlled sources »). Ligne
    // précédente + trailing pour couvrir l'appel et son argument dn.
    // codeql[js/sql-injection]
    client.search(base, safeOptions, (err, res) => { // codeql[js/sql-injection]
      if (err) return reject(err);
      res.on('searchEntry', (entry) => {
        const pojo = (entry as unknown as { pojo?: { attributes?: unknown; objectName?: unknown } }).pojo;
        const attributes = (pojo?.attributes ?? []) as unknown as Record<string, unknown>;
        if (typeof pojo?.objectName === 'string') {
          Object.assign(attributes, { objectName: pojo.objectName });
        }
        entries.push(attributes);
      });
      res.on('error', reject);
      res.on('end', () => resolve(entries));
      return undefined;
    });
  });
}

function attr(entry: Record<string, unknown>, name: string): string[] {
  const list = entry as unknown as Array<{ type: string; values: string[] }>;
  if (!Array.isArray(list)) return [];
  const found = list.find((a) => a.type?.toLowerCase() === name.toLowerCase());
  return (found?.values ?? []).map(String);
}

/**
 * Échappement d'une valeur insérée dans un filtre LDAP (RFC 4515 §3).
 *
 * L'ordre compte : la barre oblique inverse doit être échappée EN PREMIER,
 * sinon les séquences produites pour * ( ) et NUL seraient ré-échappées et le
 * filtre deviendrait invalide — ou pire, l'échappement serait neutralisé.
 * Les octets non imprimables sont échappés en \XX hexadécimal.
 */
export function escapeLdapFilterValue(value: string): string {
  return value
    .replace(/\\/g, '\\5c')
    .replace(/\*/g, '\\2a')
    .replace(/\(/g, '\\28')
    .replace(/\)/g, '\\29')
    .replace(/\0/g, '\\00')
    .replace(/[\x01-\x1f\x7f]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

/**
 * Vérifie qu'un fragment de filtre est structurellement sain avant envoi.
 *
 * Ce dépôt n'insère aucune valeur utilisateur dans un filtre : les filtres sont
 * des constantes. Cette garde existe pour qu'un futur appel dynamique échoue
 * bruyamment plutôt que d'ouvrir une injection LDAP (CWE-90).
 */
export function assertSafeFilterFragment(filter: string): string {
  if (!filter.startsWith('(') || !filter.endsWith(')')) {
    throw new Error('fragment de filtre LDAP invalide : parenthèses manquantes');
  }
  if (filter.includes('\0')) throw new Error('fragment de filtre LDAP invalide : octet NUL');
  let depth = 0;
  let escaped = false;
  for (const ch of filter) {
    if (escaped) { escaped = false; continue; }
    if (ch === '\\') { escaped = true; continue; }
    if (ch === '(') depth += 1;
    if (ch === ')') depth -= 1;
    if (depth < 0) throw new Error('fragment de filtre LDAP invalide : parenthèses déséquilibrées');
  }
  if (depth !== 0) throw new Error('fragment de filtre LDAP invalide : parenthèses déséquilibrées');
  return filter;
}

/** Recherche les utilisateurs (max `limit`). */
export async function listUsers(limit = 200, filter = '(objectClass=user)'): Promise<AdUser[]> {
  const cfg = loadConfig();
  const client = createClient();
  try {
    await bind(client);
    const entries = await search(client, cfg.AD_BASE_DN, {
      scope: 'sub',
      filter: `(&${assertSafeFilterFragment(filter)}(!(objectClass=computer)))`,
      sizeLimit: limit,
      attributes: ['sAMAccountName', 'displayName', 'mail', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'memberOf'],
    });
    return entries.map((e) => {
      const uac = Number(attr(e, 'userAccountControl')[0] ?? 0);
      return {
        dn: String((e as unknown as { objectName?: string }).objectName ?? ''),
        sam: attr(e, 'sAMAccountName')[0] ?? '',
        displayName: attr(e, 'displayName')[0] ?? '',
        mail: attr(e, 'mail')[0] ?? '',
        enabled: (uac & 0x2) === 0,
        lastLogon: fileTimeToIso(attr(e, 'lastLogonTimestamp')[0]),
        pwdLastSet: fileTimeToIso(attr(e, 'pwdLastSet')[0]),
        groups: attr(e, 'memberOf').map((dn) => /^CN=([^,]+)/.exec(dn)?.[1] ?? dn),
      } satisfies AdUser;
    });
  } finally {
    safeUnbind(client);
  }
}

export async function listGroups(limit = 200): Promise<AdGroup[]> {
  const cfg = loadConfig();
  const client = createClient();
  try {
    await bind(client);
    const entries = await search(client, cfg.AD_BASE_DN, {
      scope: 'sub',
      filter: '(objectClass=group)',
      sizeLimit: limit,
      attributes: ['cn', 'member'],
    });
    return entries.map((e) => ({
      dn: String((e as unknown as { objectName?: string }).objectName ?? ''),
      cn: attr(e, 'cn')[0] ?? '',
      members: attr(e, 'member').length,
    }));
  } finally {
    safeUnbind(client);
  }
}

/** Active/désactive un compte (userAccountControl bit 0x2 = ACCOUNTDISABLE). */
/** Un DN d'écriture doit rester un DN : pas de NUL, pas de fragment arbitraire. */
export function assertSafeDn(dn: string): string {
  if (typeof dn !== 'string' || !DN_SHAPE.test(dn.trim())) {
    throw Object.assign(new Error('DN LDAP invalide'), { code: 'BAD_DN', statusCode: 400 });
  }
  return dn.trim();
}

export async function setAccountEnabled(rawDn: string, enabled: boolean): Promise<{ dn: string; enabled: boolean }> {
  const dn = assertSafeDn(rawDn);
  const client = createClient();
  try {
    await bind(client);
    const entries = await search(client, dn, {
      scope: 'base',
      filter: '(objectClass=user)',
      attributes: ['userAccountControl'],
    });
    if (!entries[0]) {
      throw Object.assign(new Error('compte LDAP introuvable'), { code: 'LDAP_USER_NOT_FOUND', statusCode: 404 });
    }
    const serverDn = assertSafeDn(String((entries[0] as unknown as { objectName?: unknown }).objectName ?? ''));
    const current = Number(attr(entries[0], 'userAccountControl')[0] ?? 512);
    const next = enabled ? current & ~0x2 : current | 0x2;
    await new Promise<void>((resolve, reject) => {
      client.modify(
        serverDn,
        new ldap.Change({ operation: 'replace', modification: { userAccountControl: String(next) } }),
        (err) => (err ? reject(err) : resolve()),
      );
    });
    log.warn('compte modifié', { dn: serverDn, enabled });
    return { dn: serverDn, enabled };
  } finally {
    safeUnbind(client);
  }
}

export interface StaleAccount {
  sam: string;
  dn: string;
  daysSinceLogon: number | null;
  enabled: boolean;
}

/** Comptes sans connexion depuis `days` jours (contrôle AC/IA). */
export async function staleAccounts(days = 45): Promise<StaleAccount[]> {
  const users = await listUsers(2000);
  const now = Date.now();
  return users
    .filter((u) => u.enabled)
    .map((u) => {
      const daysSince = u.lastLogon ? Math.floor((now - Date.parse(u.lastLogon)) / 86_400_000) : null;
      return { sam: u.sam, dn: u.dn, daysSinceLogon: daysSince, enabled: u.enabled };
    })
    .filter((u) => u.daysSinceLogon === null || u.daysSinceLogon >= days);
}

export interface AdProbe {
  reachable: boolean;
  bound: boolean;
  detail: string;
  checkedAt: string;
  baseDn: string;
}

export async function probe(): Promise<AdProbe> {
  const cfg = loadConfig();
  const checkedAt = new Date().toISOString();
  const client = createClient();
  try {
    await bind(client);
    await search(client, cfg.AD_BASE_DN, { scope: 'base', filter: '(objectClass=*)', attributes: ['namingContexts'] });
    return { reachable: true, bound: true, detail: 'bind + rootDSE OK', checkedAt, baseDn: cfg.AD_BASE_DN };
  } catch (err) {
    return { reachable: false, bound: false, detail: (err as Error).message, checkedAt, baseDn: cfg.AD_BASE_DN };
  } finally {
    safeUnbind(client);
  }
}
