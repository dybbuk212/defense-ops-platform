/**
 * Module Active Directory : inventaire et contrôles de conformité réalisables
 * via LDAP uniquement. Tout ce qui exige une lecture hors LDAP (MFA, LAPS,
 * BitLocker…) est listé dans `notVerified` plutôt que supposé conforme.
 */
import { listUsers, staleAccounts, setAccountEnabled, probe, type AdUser } from '../../services/ldap.service.js';
import { append } from '../../services/audit-chain.service.js';
import type { AdComplianceFinding, AdComplianceReport, AdUserView } from './ad.types.js';

export function toView(u: AdUser): AdUserView {
  return {
    dn: u.dn,
    sam: u.sam,
    displayName: u.displayName,
    mail: u.mail,
    enabled: u.enabled,
    lastLogon: u.lastLogon,
    pwdLastSet: u.pwdLastSet,
    groups: u.groups,
  };
}

export async function users(limit = 200, onlyEnabled = false): Promise<AdUserView[]> {
  const all = await listUsers(limit);
  return all.filter((u) => (onlyEnabled ? u.enabled : true)).map(toView);
}

/**
 * Contrôles AD vérifiables en LDAP :
 * - AC.L2-3.1.1 : comptes inactifs non désactivés
 * - IA.L2-3.5.1 : comptes sans changement de mot de passe > 365 j
 * - AC.L2-3.1.5 : comptes activés hors OU « Postes » (postes hors périmètre)
 */
export async function complianceReport(staleDays = 45, pwdMaxDays = 365): Promise<AdComplianceReport> {
  const findings: AdComplianceFinding[] = [];
  const usersAll = await listUsers(2000);
  const stale = await staleAccounts(staleDays);
  const enabled = usersAll.filter((u) => u.enabled);

  if (stale.length > 0) {
    findings.push({
      id: 'AD-STALE-ACCOUNTS',
      practice: 'AC.L2-3.1.1',
      severity: 'high',
      title: `Comptes actifs sans connexion depuis ${staleDays} j`,
      affected: stale.slice(0, 50).map((s) => s.sam),
      detail: `${stale.length} compte(s) activés n’ont pas d’ouverture de session récente (lastLogonTimestamp).`,
    });
  }

  const oldPwd = enabled.filter((u) => {
    if (!u.pwdLastSet) return true;
    const days = Math.floor((Date.now() - Date.parse(u.pwdLastSet)) / 86_400_000);
    return days > pwdMaxDays;
  });
  if (oldPwd.length > 0) {
    findings.push({
      id: 'AD-PWD-AGE',
      practice: 'IA.L2-3.5.1',
      severity: 'medium',
      title: `Mot de passe inchangé depuis plus de ${pwdMaxDays} jours`,
      affected: oldPwd.slice(0, 50).map((u) => u.sam),
      detail: `${oldPwd.length} compte(s) concernés (pwdLastSet).`,
    });
  }

  const noGroups = enabled.filter((u) => u.groups.length === 0 && u.sam !== 'Administrator');
  if (noGroups.length > 0) {
    findings.push({
      id: 'AD-NO-GROUP',
      practice: 'AC.L2-3.1.2',
      severity: 'low',
      title: 'Comptes sans appartenance à un groupe',
      affected: noGroups.slice(0, 50).map((u) => u.sam),
      detail: 'Ces comptes échappent à toute revue d’accès basée sur les groupes.',
    });
  }

  return {
    generatedAt: new Date().toISOString(),
    usersScanned: usersAll.length,
    findings,
    notVerified: [
      'MFA réellement appliquée (aucun attribut LDAP standard ne la prouve — vérifier la stratégie Azure AD / NPS)',
      'Chiffrement des postes (BitLocker) — dépend de l’inventaire Intune/AD CS',
      'Stratégies de mot de passe fines (PSO) — nécessitent une lecture de GPO hors LDAP',
      'Appartenance au groupe « Domain Admins » hiérarchisée — vérifier manuellement les groupes imbriqués',
    ],
  };
}

export async function setEnabled(dn: string, enabled: boolean, actor: string): Promise<{ dn: string; enabled: boolean }> {
  if (!/^(CN|OU)=[^,]+(,(CN|OU|DC)=[^,]+)+$/i.test(dn)) {
    throw Object.assign(new Error('DN LDAP invalide'), { statusCode: 400 });
  }
  const result = await setAccountEnabled(dn, enabled);
  await append({ actor, action: enabled ? 'ad.enable' : 'ad.disable', target: dn, payload: result });
  return result;
}

export async function health(): Promise<{ reachable: boolean; bound: boolean; detail: string }> {
  const p = await probe();
  return { reachable: p.reachable, bound: p.bound, detail: p.detail };
}
