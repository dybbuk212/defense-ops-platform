/**
 * Sérialiseur OSCAL (NIST SP 800-53 / OSCAL 1.1.x) — exports C3PAO-ready.
 *
 * Transforme les données déjà en base (contrôles + résultats du dernier
 * run d'audit, POA&M) en trois documents OSCAL :
 *  - system-security-plan (ssp.json)
 *  - plan-of-action-and-milestones (poam.json)
 *  - assessment-results (assessment-results.json)
 *
 * Les UUID sont déterministes (dérivés par SHA-256 du nom logique) : un
 * même export régénéré produit les mêmes identifiants, ce qui rend les
 * allers-retours avec oscal-cli / Compliance Trestle stables et testables.
 * Aucun appel réseau : la validation externe reste l'affaire d'oscal-cli
 * côté pipeline (voir docs/STACK-SELFHOSTED.md).
 */
import { createHash } from 'node:crypto';
import type { AssessmentResult, Control, PoamItem } from '../audit/audit.types.js';
import type { OrgGap } from './org-gaps.js';

export const OSCAL_VERSION = '1.1.3';

export type OscalKind = 'ssp' | 'poam' | 'assessment-results' | 'bundle';

/** UUID déterministe au format 8-4-4-4-12 (variante 5, pour stabilité). */
export function deterministicUuid(name: string): string {
  const h = createHash('sha256').update(name).digest('hex');
  const variant = ((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function metadata(title: string, generatedAt: string) {
  return {
    title,
    'last-modified': generatedAt,
    version: '1.0.0',
    'oscal-version': OSCAL_VERSION,
  };
}

export interface OscalControlInput extends Control {
  result?: AssessmentResult['result'];
}

export function buildOscalSsp(input: {
  orgName: string;
  generatedAt: string;
  runId: string;
  controls: OscalControlInput[];
  /** Pratiques CMMC non adressables par les contrôles techniques (org-gaps) :
   *  portées en props du SSP — les control-implementations restent les
   *  contrôles du catalogue (validité oscal-cli préservée). */
  organizationalPractices?: OrgGap[];
  /** Total des pratiques au référentiel (transparence de couverture). */
  practicesTotal?: number;
}): Record<string, unknown> {
  const { orgName, generatedAt, runId, controls, organizationalPractices, practicesTotal } = input;
  const technicalPractices = new Set(controls.flatMap((c) => c.cmmc));
  const systemId = deterministicUuid(`system:${orgName}`);
  return {
    'system-security-plan': {
      uuid: deterministicUuid(`ssp:${orgName}:${runId}`),
      metadata: {
        ...metadata(`System Security Plan — ${orgName} (CMMC 2.0 niveau 2)`, generatedAt),
        props: [
          { name: 'run-id', value: runId },
          ...(practicesTotal !== undefined ? [{ name: 'practices-total', value: String(practicesTotal) }] : []),
          { name: 'practices-technical-coverage', value: String(technicalPractices.size) },
          ...(organizationalPractices ?? []).map((g) => ({
            name: 'organizational-practice',
            value: g.practice,
            remarks: `Non adressable par contrôle technique. Preuve attendue : ${g.preuveAttendue} Responsable et échéance à renseigner dans le POA&M (SSP §7).`,
          })),
        ],
      },
      'import-profile': {
        href: 'https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-171/rev2/json/NIST_SP-800-171_rev2_catalog.json',
        'include-controls': [{ 'with-ids': [...new Set(controls.map((c) => c.controlId.toLowerCase()))] }],
      },
      'system-characteristics': {
        'system-id': systemId,
        'system-name': orgName,
        description: 'Plateforme de conformité défense — CMMC 2.0 niveau 2 (audit DSC/Sysmon, supervision Wazuh, SOC auto-hébergé).',
        props: [
          { name: 'security-sensitivity-level', value: 'moderate' },
          { name: 'run-id', value: runId },
        ],
        'authorization-boundary': {
          description: 'Périmètre du dépôt defense-ops-platform : API Express, frontend React, PostgreSQL, agents et capteurs du réseau d\'enclave.',
        },
      },
      'control-implementations': controls.map((c) => ({
        uuid: deterministicUuid(`control-impl:${c.controlId}`),
        'control-id': c.controlId.toLowerCase(),
        description: c.title,
        props: [
          { name: 'phase', value: c.phase },
          { name: 'severity', value: c.severity },
          ...(c.result ? [{ name: 'assessment-result', value: c.result }] : []),
        ],
        'responsible-roles': [{ 'role-id': 'asset-owner' }],
        'implemented-requirements': (c.cmmc.length > 0 ? c.cmmc : [c.controlId]).map((practiceId) => ({
          uuid: deterministicUuid(`implemented:${practiceId}`),
          'control-id': practiceId.toLowerCase(),
          description: c.title,
          props: [
            { name: 'cmmc-practice', value: practiceId },
            ...(c.nist800171 ? [{ name: 'nist-800-171', value: c.nist800171 }] : []),
          ],
          'responsible-roles': [{ 'role-id': 'asset-owner' }],
          statements: [
            {
              uuid: deterministicUuid(`statement:${practiceId}:${c.controlId}`),
              'statement-id': `${practiceId.toLowerCase()}.stmt-1`,
              description: `Contrôle ${c.controlId} (${c.title}) — résultat du dernier run : ${c.result ?? 'non évalué'}.`,
            },
          ],
        })),
      })),
    },
  };
}

export function buildOscalPoam(input: {
  orgName: string;
  generatedAt: string;
  items: PoamItem[];
}): Record<string, unknown> {
  const { orgName, generatedAt, items } = input;
  return {
    'plan-of-action-and-milestones': {
      uuid: deterministicUuid(`poam:${orgName}`),
      metadata: metadata(`Plan of Action and Milestones — ${orgName}`, generatedAt),
      'system-id': deterministicUuid(`system:${orgName}`),
      poams: items.map((item) => ({
        item: {
          uuid: deterministicUuid(`poam-item:${item.id}`),
          title: item.title,
          description: item.weakness,
          props: [
            { name: 'severity', value: item.severity },
            { name: 'poam-status', value: item.status },
            ...(item.controlId ? [{ name: 'control-id', value: item.controlId }] : []),
            ...(item.practiceId ? [{ name: 'cmmc-practice', value: item.practiceId }] : []),
            { name: 'owner', value: item.owner },
          ],
          'responsible-roles': [{ 'role-id': 'asset-owner' }],
          'scheduled-completion-date': item.dueDate ?? undefined,
          ...(item.closedAt ? { 'actual-completion-date': item.closedAt } : {}),
          milestones:
            item.milestonePct > 0 || item.currentState
              ? [
                  {
                    milestone: {
                      uuid: deterministicUuid(`poam-milestone:${item.id}`),
                      title: `Avancement — ${item.milestonePct} %`,
                      description: item.currentState,
                      props: [{ name: 'milestone-change', value: 'initial' }],
                    },
                  },
                ]
              : [],
        },
      })),
    },
  };
}

export function buildOscalAssessmentResults(input: {
  orgName: string;
  generatedAt: string;
  runId: string;
  host: string;
  mode: string;
  results: AssessmentResult[];
}): Record<string, unknown> {
  const { orgName, generatedAt, runId, host, mode, results } = input;
  return {
    'assessment-results': {
      uuid: deterministicUuid(`assessment-results:${runId}`),
      metadata: {
        ...metadata(`Assessment Results — ${orgName} (run ${runId})`, generatedAt),
        props: [
          { name: 'run-id', value: runId },
          { name: 'host', value: host },
          { name: 'mode', value: mode },
        ],
      },
      'import-ssp': { href: '#ssp' },
      'import-ap': { href: '#assessment-plan' },
      results: [
        {
          uuid: deterministicUuid(`result:${runId}`),
          title: `Run d'audit ${runId} (${mode}) sur ${host}`,
          description: `${results.length} résultats de contrôles importés depuis MeraglimFSO / Wazuh SCA.`,
          started: generatedAt,
          ended: generatedAt,
          'reviewed-controls': {
            'control-selections': [{ 'control-id': 'all', include: 'all' }],
          },
          observations: results.map((r) => ({
            uuid: deterministicUuid(`observation:${runId}:${r.controlId}`),
            title: `Contrôle ${r.controlId}`,
            description: r.detail || `Résultat ${r.result} (précédent : ${r.previous}, courant : ${r.current}).`,
            methods: ['TEST'],
            props: [
              { name: 'result', value: r.result },
              { name: 'severity', value: r.severity },
            ],
            subjects: [{ 'subject-uuid': deterministicUuid(`control-impl:${r.controlId}`), type: 'control' }],
          })),
        },
      ],
    },
  };
}

export const OSCAL_FILENAMES: Record<OscalKind, string> = {
  ssp: 'ssp.json',
  poam: 'poam.json',
  'assessment-results': 'assessment-results.json',
  bundle: 'oscal-bundle.json',
};

/**
 * Bundle SSP + POA&M en un seul document de téléchargement (les deux
 * documents gardent leurs UUID déterministes d'origine et restent
 * validables séparément par oscal-cli — voir docs/TELEMETRY-INGESTION.md).
 */
export function buildOscalBundle(input: {
  generatedAt: string;
  systemSecurityPlan: Record<string, unknown>;
  poamDocument: Record<string, unknown>;
}): Record<string, unknown> {
  return {
    format: `oscal-${OSCAL_VERSION}-json`,
    generatedAt: input.generatedAt,
    systemSecurityPlan: input.systemSecurityPlan,
    poamDocument: input.poamDocument,
  };
}
