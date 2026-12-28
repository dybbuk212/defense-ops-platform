/**
 * Pont POA&M → remédiation (2.9.0) — APERÇU dry-run, jamais d'exécution.
 *
 * Réalité du script de durcissement : `MeraglimFSO_v4.3-DEFENSE.ps1`
 * n'expose AUCUN sélecteur unitaire (`-ControlId` n'existe pas) — il
 * évalue/applique par PROFIL (`-HardeningProfile`), avec des interrupteurs
 * transverses (`-DisableRdp`, `-InstallSysmon`, …). Inventer un mapping
 * contrôle → flag serait un faux positif dangereux. Le pont fait donc :
 *
 *  1. si le POA&M porte un `remediation_flag` annoté par un opérateur
 *     (proposition four-eyes), il le VALIDE contre les vrais paramètres
 *     du script (parsés par `deploy-plan.service`) et construit, s'il est
 *     mappable vers `PlanOptions`, un plan **Audit dry-run** prêt à relire
 *     dans l'assistant Deploy ;
 *  2. sinon il répond honnêtement `remediationAvailable=false` avec la
 *     marche à suivre par profil — l'exécution Apply reste l'assistant
 *     Deploy (MFA + déverrouillage dry-run explicite + justification),
 *     et la clôture POA&M exigera ensuite un PASS frais ré-importé
 *     (gate 2.7.0) : boucle fermée, pas de contournement.
 */
import { query } from '../../config/database.js';
import { append } from '../../services/audit-chain.service.js';
import { childLogger } from '../../services/logger.js';
import { buildPlan, isScriptParam, scriptParams, type DeployPlan, type PlanOptions } from '../deploy/deploy-plan.service.js';
import { normalizeRemediationFlag } from './four-eyes.policy.js';

const log = childLogger('poam-remediation');

/** Paramètres-switch du script traduisibles en PlanOptions (clé : nom minuscule). */
const FLAG_OPTIONS: Record<string, PlanOptions> = {
  enablefipsmode: { enableFips: true },
  enableforcedproxy: { enableForcedProxy: true },
  enablestrictbastionrouting: { enableStrictBastionRouting: true },
  enableipsecverification: { enableIpsecVerification: true },
  installsysmon: { installSysmon: true },
  extendedlogretention: { extendedLogRetention: true },
  generateproofpackage: { generateProofPackage: true },
  fullcmmcmapping: { fullCmmcMapping: true },
  enablebitlocker: { enableBitLocker: true },
  enableusblock: { enableUsbLock: true },
  denyunnencryptedremovable: { denyUnencryptedRemovable: true },
  disablerdp: { disableRdp: true },
  disablenetbios: { disableNetBios: true },
  disablewindowsscripthost: { disableWindowsScriptHost: true },
  blockoutboundlegacy: { blockOutboundLegacy: true },
  blockinboundicmp: { blockInboundIcmp: true },
  norestorepoint: { noRestorePoint: true },
  noreboot: { noReboot: true },
  force: { force: true },
};

export interface PoamRemediationPlan {
  poamId: string;
  controlId: string | null;
  practiceId: string | null;
  status: string;
  remediationFlag: string | null;
  remediationAvailable: boolean;
  /** Toujours true : ce pont ne produit qu'un aperçu ; l'Apply est dans l'assistant Deploy. */
  dryRunDefault: true;
  reason: string | null;
  /** Plan dry-run (mode Audit) quand le flag est connu et mappable. */
  plan: DeployPlan | null;
  retest: {
    instructions: string;
    endpoint: string;
  };
}

const RETEST = {
  instructions:
    'Après application via l’assistant Deploy (MFA, dry-run levé explicitement), ré-importez la preuve ' +
    '(scripts/deploy/Invoke-LiveAuditSmokeTest.ps1 ou POST /api/audit/import-bundle) : la clôture du POA&M ' +
    'exigera alors un PASS frais postérieur à l’ouverture, ou une acceptation de risque en four-eyes.',
  endpoint: 'POST /api/audit/poam/:id/propose-acceptance puis /approve-acceptance (second opérateur)',
};

export async function buildPoamRemediationPlan(poamId: string, actorEmail: string): Promise<PoamRemediationPlan> {
  const res = await query<{
    id: string;
    control_id: string | null;
    practice_id: string | null;
    status: string;
    remediation_flag: string | null;
  }>(`SELECT id, control_id, practice_id, status, remediation_flag FROM poam_items WHERE id = $1`, [poamId]);
  const row = res.rows[0];
  if (!row) {
    throw Object.assign(new Error(`POA&M introuvable : ${poamId}`), { statusCode: 404, code: 'POAM_NOT_FOUND' });
  }

  const base: Omit<PoamRemediationPlan, 'remediationAvailable' | 'reason' | 'plan'> = {
    poamId: row.id,
    controlId: row.control_id,
    practiceId: row.practice_id,
    status: row.status,
    remediationFlag: row.remediation_flag,
    dryRunDefault: true,
    retest: RETEST,
  };

  let result: PoamRemediationPlan;
  if (row.status === 'Closed') {
    result = {
      ...base,
      remediationAvailable: false,
      reason: 'POA&M déjà clôturé : aucune remédiation à préparer.',
      plan: null,
    };
  } else if (!row.remediation_flag) {
    result = {
      ...base,
      remediationAvailable: false,
      reason:
        'Aucun flag de remédiation annoté sur ce POA&M. MeraglimFSO n’expose pas de sélecteur par contrôle : ' +
        'la remédiation se fait par profil complet dans l’assistant Deploy (-Mode Apply -Profile DefenseStandard), ' +
        'puis ré-import de la preuve. Annotez un flag (ex. DisableRdp) via la proposition four-eyes pour obtenir un plan pré-rempli.',
      plan: null,
    };
  } else {
    let flag: string | null = null;
    try {
      flag = normalizeRemediationFlag(row.remediation_flag);
    } catch {
      flag = null;
    }
    const { params, available } = scriptParams();
    if (!flag) {
      result = {
        ...base,
        remediationAvailable: false,
        reason: `Flag annoté invalide (« ${row.remediation_flag} ») : forme attendue = nom de paramètre du script (ex. DisableRdp).`,
        plan: null,
      };
    } else if (!available) {
      result = {
        ...base,
        remediationAvailable: false,
        reason: 'Script MeraglimFSO illisible côté API : validation des paramètres impossible.',
        plan: null,
      };
    } else if (!isScriptParam(flag, params)) {
      result = {
        ...base,
        remediationAvailable: false,
        reason: `« ${flag} » n’est pas un paramètre de MeraglimFSO_v4.3-DEFENSE.ps1 (${params.size} paramètres vérifiés). Corrigez l’annotation du POA&M.`,
        plan: null,
      };
    } else {
      const options = FLAG_OPTIONS[flag.toLowerCase()];
      if (!options) {
        result = {
          ...base,
          remediationAvailable: false,
          reason: `« ${flag} » existe bien dans le script mais n’est pas un interrupteur restituable automatiquement (paramètre à valeur) : construisez le plan manuellement dans l’assistant Deploy.`,
          plan: null,
        };
      } else {
        result = {
          ...base,
          remediationAvailable: true,
          reason: null,
          plan: buildPlan({ mode: 'Audit', profile: 'DefenseStandard', options }, params),
        };
      }
    }
  }

  await append({
    actor: actorEmail,
    action: 'poam.remediation_plan.built',
    target: row.id,
    payload: { remediationFlag: row.remediation_flag, remediationAvailable: result.remediationAvailable },
  }).catch((err: Error) => log.warn('journal du plan de remédiation en échec', { error: err.message }));

  return result;
}
