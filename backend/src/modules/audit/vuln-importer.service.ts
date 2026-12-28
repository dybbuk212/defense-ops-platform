/**
 * Ingestion des vulnérabilités scanner → POA&M (RA.L2-3.11.2, 2.9.0).
 *
 * Formes acceptées (route `POST /api/audit/vulns/import`, MFA `audit:write`) :
 *  - **`openvas`** : JSON normalisé `{findings:[{cveId,host,port,cvss,
 *    title,solution,…}]}` (alias tolérés : `CVE`, `cvss_score`, `ip`,
 *    `nvt`…) ou tableau brut / `{results:[…]}` d'un export GSA ;
 *  - **`nuclei`** : JSONL Nuclei (une ligne JSON par finding : `templateID`,
 *    `info.{name,severity,tags,classification}`, `host`/`matched-at`/`url`).
 *    Nuclei ne fournit pas de CVSS fiable : le score reste NULL (jamais
 *    fabriqué) et la sévérité vient du scanner ; la CVE est extraite des
 *    tags, sinon repli `NUCLEI-<templateID>` ;
 *  - **`wazuh-vuln`** : même forme normalisée qu'OpenVAS.
 *
 * Règles : déduplication `(scanner, cve_id, host, port)` ; un finding
 * **critique/élevé ou CVSS ≥ 7** ouvre un POA&M `RA.L2-3.11.2` à identifiant
 * DÉTERMINISTE (`POAM-VULN-<sha256[:10]>`) — réimporter le même scan ne crée
 * jamais de doublon. Un finding `remediated` revu repasse `open`.
 * Les parseurs/normalisations sont purs (testés sans base) ; seule
 * l'insertion parle SQL, en transaction.
 */
import { withTransaction } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { sha256Hex } from '../../services/crypto.service.js';

export type Scanner = 'openvas' | 'nuclei' | 'wazuh-vuln';
export type VulnSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface CveFinding {
  scanner: Scanner;
  cveId: string;
  nvtOid: string | null;
  host: string;
  port: number;
  protocol: string | null;
  /** `null` quand le scanner ne fournit pas de CVSS (cas Nuclei). */
  cvss: number | null;
  severity: VulnSeverity;
  title: string;
  solution: string;
}

const CVE_SHAPE = /^CVE-\d{4}-\d{4,}$/;
const TITLE_MAX = 300;
const SOLUTION_MAX = 2000;

const bad = (msg: string) => Object.assign(new Error(msg), { statusCode: 422 });

/** Bandes CVSS classiques : ≥9 critical, ≥7 high, ≥4 medium, sinon low. */
export function severityForCvss(cvss: number): VulnSeverity {
  if (cvss >= 9) return 'critical';
  if (cvss >= 7) return 'high';
  if (cvss >= 4) return 'medium';
  return 'low';
}

/** Normalise une sévérité scanner (casse libre ; `info`/`none`/`log` → low). */
export function normalizeSeverity(value: unknown): VulnSeverity | null {
  if (value === null || value === undefined || value === '') return null;
  const v = String(value).trim().toLowerCase();
  if (v === 'critical') return 'critical';
  if (v === 'high') return 'high';
  if (v === 'medium') return 'medium';
  if (v === 'low' || v === 'info' || v === 'none' || v === 'log' || v === 'informational') return 'low';
  throw bad(`sévérité scanner non reconnue : ${value}`);
}

/** Seuil d'ouverture automatique de POA&M : critique/élevé ou CVSS ≥ 7. */
export function shouldAutoOpenPoam(f: Pick<CveFinding, 'severity' | 'cvss'>): boolean {
  return f.severity === 'critical' || f.severity === 'high' || (f.cvss !== null && f.cvss >= 7);
}

function str(raw: Record<string, unknown>, ...keys: string[]): string {
  for (const k of keys) {
    const v = raw[k];
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
    if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  }
  return '';
}

function numOrNull(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null;
  const n = typeof v === 'number' ? v : Number(String(v).trim());
  return Number.isFinite(n) ? n : null;
}

/** Normalise/valide un finding brut (forme canonique ou alias export). Lève 422 explicites. */
export function normalizeFinding(raw: Record<string, unknown>, scanner: Scanner, index = 0): CveFinding {
  const where = `findings[${index}]`;

  let cveId = str(raw, 'cveId', 'cve_id', 'CVE', 'cve').toUpperCase();
  const nvtOid = str(raw, 'nvtOid', 'nvt_oid', 'oid') || null;
  if (!cveId && nvtOid) cveId = `NVT-${nvtOid}`.slice(0, 32);
  if (!cveId) throw bad(`${where}.cveId requis (CVE-… ou identifiant scanner)`);
  if (cveId.length > 32) throw bad(`${where}.cveId trop long (32 caractères maximum)`);
  if (cveId.startsWith('CVE') && !CVE_SHAPE.test(cveId)) throw bad(`${where}.cveId invalide (format CVE-AAAA-NNNN+) : ${cveId}`);

  const host = str(raw, 'host', 'hostname', 'ip', 'target');
  if (!host || host.length > 255 || /\s/.test(host)) throw bad(`${where}.host requis (255 caractères maximum, sans espace)`);

  const portRaw = numOrNull(raw['port']);
  const port = portRaw === null ? 0 : Math.trunc(portRaw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw bad(`${where}.port invalide (0-65535) : ${raw['port']}`);

  let cvss = numOrNull(raw['cvss'] ?? raw['cvss_score'] ?? raw['cvssScore']);
  if (cvss !== null) {
    if (cvss < 0 || cvss > 10) throw bad(`${where}.cvss hors plage 0-10 : ${cvss}`);
    cvss = Math.round(cvss * 10) / 10;
  }

  const severity = normalizeSeverity(raw['severity'] ?? raw['threat']) ?? (cvss !== null ? severityForCvss(cvss) : 'low');

  const nvtName = typeof raw['nvt'] === 'object' && raw['nvt'] !== null ? str(raw['nvt'] as Record<string, unknown>, 'name') : '';
  const title = (str(raw, 'title', 'name', 'vulnerability', 'summary') || nvtName || cveId).slice(0, TITLE_MAX);
  const solution = str(raw, 'solution', 'recommendation', 'remediation').slice(0, SOLUTION_MAX);
  const protocol = str(raw, 'protocol', 'proto') || null;

  const finalScanner = (raw['scanner'] as Scanner | undefined) && ['openvas', 'nuclei', 'wazuh-vuln'].includes(raw['scanner'] as string)
    ? (raw['scanner'] as Scanner)
    : scanner;

  return { scanner: finalScanner, cveId, nvtOid, host, port, protocol, cvss, severity, title, solution };
}

/** Parse un export OpenVAS/Greenbone JSON : `{findings}|{results}|tableau`. */
export function parseOpenVasFindings(payload: unknown, scanner: Scanner = 'openvas'): CveFinding[] {
  let items: unknown[] | null = null;
  if (Array.isArray(payload)) items = payload;
  else if (payload && typeof payload === 'object') {
    const o = payload as Record<string, unknown>;
    for (const k of ['findings', 'results', 'vulnerabilities']) {
      if (Array.isArray(o[k])) {
        items = o[k] as unknown[];
        break;
      }
    }
  }
  if (!items) {
    throw bad('format OpenVAS JSON non reconnu : tableau, {findings:[]} ou {results:[]} attendu');
  }
  return items.map((item, i) => {
    if (!item || typeof item !== 'object') throw bad(`findings[${i}] n'est pas un objet`);
    return normalizeFinding(item as Record<string, unknown>, scanner, i);
  });
}

function hostPortFrom(rawValue: string): { host: string; port: number } {
  let v = rawValue.trim();
  try {
    const u = new URL(v);
    return { host: u.hostname, port: u.port ? Number(u.port) : 0 };
  } catch {
    /* tombe dans le parsing manuel */
  }
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0] ?? '';
  const at = v.lastIndexOf('@');
  if (at >= 0) v = v.slice(at + 1);
  const colon = v.lastIndexOf(':');
  if (colon > 0 && /^\d+$/.test(v.slice(colon + 1))) {
    return { host: v.slice(0, colon), port: Number(v.slice(colon + 1)) };
  }
  return { host: v, port: 0 };
}

/** Parse le JSONL Nuclei (une entrée JSON par ligne, lignes vides ignorées). */
export function parseNucleiFindings(text: string): CveFinding[] {
  const findings: CveFinding[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] ?? '').trim();
    if (!line) continue;
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(line) as Record<string, unknown>;
    } catch {
      throw bad(`ligne ${i + 1} : JSON Nuclei illisible`);
    }
    const templateId = str(obj, 'templateID', 'template-id', 'template_id') || 'unknown';
    const info = (obj['info'] && typeof obj['info'] === 'object' ? obj['info'] : {}) as Record<string, unknown>;
    const tagsRaw = info['tags'];
    const tags = Array.isArray(tagsRaw) ? tagsRaw.join(',') : str(info, 'tags');
    const cveMatch = tags.match(/CVE-\d{4}-\d{4,}/i);
    const cveId = cveMatch ? cveMatch[0].toUpperCase() : `NUCLEI-${templateId}`.toUpperCase().slice(0, 32);
    const where = str(obj, 'host', 'matched-at', 'matched_at', 'url');
    const { host, port } = where ? hostPortFrom(where) : { host: '', port: 0 };
    const classification = (info['classification'] && typeof info['classification'] === 'object'
      ? info['classification']
      : {}) as Record<string, unknown>;
    const cvss = numOrNull(classification['cvss-score'] ?? classification['cvss_score']);
    findings.push(
      normalizeFinding(
        {
          scanner: 'nuclei',
          cveId,
          host,
          port,
          cvss,
          severity: normalizeSeverity(info['severity']) ?? undefined,
          title: str(info, 'name') || templateId,
          solution: str(info, 'remediation'),
        },
        'nuclei',
        i,
      ),
    );
  }
  return findings;
}

const POAM_SEVERITY: Record<VulnSeverity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

/**
 * Importe des findings normalisés en une transaction : upsert
 * dédupliqué, ouverture POA&M déterministe pour les findings
 * critiques/élevés, réouverture si un finding `remediated` réapparaît.
 * Journalise `vuln.scan.imported` dans la chaîne d'audit.
 */
export async function importScanFindings(
  rawFindings: CveFinding[],
  actorEmail: string,
): Promise<{ imported: number; poamsOpened: number; poamIds: string[] }> {
  const findings = rawFindings.map((f, i) => normalizeFinding(f as unknown as Record<string, unknown>, f.scanner, i));
  const result = await withTransaction(async (client) => {
    let poamsOpened = 0;
    const poamIds: string[] = [];
    for (const f of findings) {
      const existing = await client.query<{ poam_id: string | null }>(
        `SELECT poam_id FROM vulnerability_findings WHERE scanner = $1 AND cve_id = $2 AND host = $3 AND port = $4`,
        [f.scanner, f.cveId, f.host, f.port],
      );
      let poamId: string | null = existing.rows[0]?.poam_id ?? null;
      if (!poamId && shouldAutoOpenPoam(f)) {
        poamId = `POAM-VULN-${sha256Hex(`${f.scanner}|${f.cveId}|${f.host}|${f.port}`).slice(0, 10).toUpperCase()}`;
        const weakness = `[${f.cveId}] ${f.title} — ${f.host}:${f.port} (scanner ${f.scanner})`;
        const currentState = f.solution
          ? `Correction suggérée par le scanner : ${f.solution.slice(0, 200)}`
          : `Détecté par ${f.scanner} (RA.L2-3.11.2) ; remédiation à planifier.`;
        const ins = await client.query<{ id: string }>(
          `INSERT INTO poam_items (id, weakness, control_id, practice_id, title, severity, current_state, owner, status, due_date)
           VALUES ($1, $2, NULL, 'RA.L2-3.11.2', $3, $4, $5, 'ISSO', 'Open', current_date + interval '30 days')
           ON CONFLICT (id) DO NOTHING
           RETURNING id`,
          [poamId, weakness, f.title, POAM_SEVERITY[f.severity], currentState],
        );
        if (ins.rows[0]) {
          poamsOpened++;
          poamIds.push(poamId);
        }
      }
      await client.query(
        `INSERT INTO vulnerability_findings
           (scanner, cve_id, nvt_oid, host, port, protocol, cvss_score, severity, title, solution, poam_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (scanner, cve_id, host, port) DO UPDATE SET
           last_seen_at = NOW(),
           severity = EXCLUDED.severity,
           cvss_score = COALESCE(EXCLUDED.cvss_score, vulnerability_findings.cvss_score),
           title = EXCLUDED.title,
           solution = EXCLUDED.solution,
           nvt_oid = COALESCE(EXCLUDED.nvt_oid, vulnerability_findings.nvt_oid),
           poam_id = COALESCE(vulnerability_findings.poam_id, EXCLUDED.poam_id),
           status = CASE WHEN vulnerability_findings.status = 'remediated' THEN 'open' ELSE vulnerability_findings.status END`,
        [
          f.scanner,
          f.cveId,
          f.nvtOid,
          f.host,
          f.port,
          f.protocol,
          f.cvss,
          f.severity,
          f.title,
          f.solution,
          poamId,
        ],
      );
    }
    return { imported: findings.length, poamsOpened, poamIds };
  });
  await append({
    actor: actorEmail,
    action: 'vuln.scan.imported',
    target: 'vulnerability_findings',
    payload: {
      imported: result.imported,
      poamsOpened: result.poamsOpened,
      poamIds: result.poamIds.slice(0, 20),
      scanners: [...new Set(findings.map((f) => f.scanner))],
    },
  });
  return result;
}
