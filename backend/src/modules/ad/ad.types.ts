/** Types du module Active Directory. */
export interface AdUserView {
  dn: string;
  sam: string;
  displayName: string;
  mail: string;
  enabled: boolean;
  lastLogon: string | null;
  pwdLastSet: string | null;
  groups: string[];
}

export interface AdComplianceFinding {
  id: string;
  practice: string;
  severity: 'low' | 'medium' | 'high';
  title: string;
  affected: string[];
  detail: string;
}

export interface AdComplianceReport {
  generatedAt: string;
  usersScanned: number;
  findings: AdComplianceFinding[];
  /** Ce qui n'a PAS pu être vérifié (honnêteté du rapport). */
  notVerified: string[];
}
