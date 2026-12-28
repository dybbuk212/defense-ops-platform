/** Types du module audit (contrôles, pratiques, évaluations, POA&M). */
export type ControlResult = 'PASS' | 'WOULD_CHANGE' | 'APPLIED' | 'FAILED' | 'SKIPPED';
export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';
export type PoamStatus = 'Open' | 'InProgress' | 'Mitigated' | 'Accepted' | 'Closed';

export interface Control {
  controlId: string;
  phase: string;
  title: string;
  severity: Severity;
  cis: string | null;
  nist: string | null;
  nist800171: string | null;
  cmmc: string[];
}

export interface Practice {
  practiceId: string;
  requirement: string;
  family: string;
  domain: string;
  level: number;
  title: string;
  controls: string[];
  /** Statut dérivé à partir des résultats du run courant (jamais stocké). */
  status?: 'covered' | 'covered-with-gap' | 'not-covered' | 'unknown';
}

export interface AssessmentResult {
  controlId: string;
  result: ControlResult;
  previous: string;
  current: string;
  detail: string;
  severity: Severity;
}

export interface Assessment {
  runId: string;
  host: string;
  mode: 'Audit' | 'Apply';
  profile: string;
  scriptVersion: string | null;
  generatedAt: string;
  importedAt: string;
  importedBy: string;
  score: Record<string, number>;
}

export interface FamilyScore {
  family: string;
  domain: string;
  controls: number;
  passed: number;
  score: number;
}

export interface Overview {
  generatedAt: string;
  latestRun: string | null;
  host: string | null;
  score: {
    controlsEvaluated: number;
    skipped: number;
    pass: number;
    wouldChange: number;
    applied: number;
    failed: number;
    conformityScore: number;
    debtScore: number;
  };
  families: FamilyScore[];
  poam: { open: number; inProgress: number; closed: number; overdue: number };
  practices: { total: number; covered: number; withGap: number; notCovered: number };
  /** Ce que le script ne couvre pas — repris tel quel de l'exécution. */
  notCoveredByScript: string[];
  agents: { active: number; disconnected: number };
  generatedBy: string;
}

export interface PoamItem {
  id: string;
  weakness: string;
  controlId: string | null;
  practiceId: string | null;
  title: string;
  severity: Severity;
  currentState: string;
  owner: string;
  status: PoamStatus;
  openedAt: string;
  dueDate: string | null;
  closedAt: string | null;
  milestonePct: number;
  notes: string;
  /** Proposition d'acceptation de risque en attente (four-eyes, migration 009) ; null si aucune. */
  proposedBy: string | null;
  proposedAt: string | null;
  proposedJustification: string | null;
  /** Flag MeraglimFSO annoté pour le plan de remédiation (validation au pont). */
  remediationFlag: string | null;
}

export interface ImportSummary {
  runId: string;
  controls: number;
  practices: number;
  poam: number;
  duplicates: number;
  sourceFile: string;
}
