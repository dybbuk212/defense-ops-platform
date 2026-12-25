/** Types de la console d'exploitation (agrégats issus uniquement de la base). */
export interface PhaseStat {
  phase: string;
  total: number;
  passed: number;
}

export interface DashboardSummary {
  generatedAt: string;
  /** Provenance de l'exécution de référence — null si aucun import. */
  provenance: {
    host: string;
    profile: string;
    mode: string;
    runId: string;
    scriptVersion: string | null;
    generatedAt: string;
    importedAt: string | null;
    sourceFile: string | null;
  } | null;
  score: {
    controlsEvaluated: number;
    pass: number;
    applied: number;
    wouldChange: number;
    failed: number;
    skipped: number;
    conformityScore: number;
    debtScore: number;
  };
  families: Array<{ family: string; domain: string; controls: number; passed: number; score: number }>;
  practices: {
    total: number;
    covered: number;
    withGap: number;
    notCovered: number;
    /** Pratiques sans contrôle rattaché : jamais conformes, jamais inventées. */
    unknown: number;
    /** Pratiques organisationnelles (fichier de configuration, pas la base). */
    organizational: number;
    /** Répartition réelle par domaine CMMC, statuts dérivés du run courant. */
    byDomain: Array<{ domain: string; total: number; covered: number; withGap: number; notCovered: number; unknown: number }>;
  };
  controls: { byPhase: PhaseStat[]; total: number };
  poam: {
    open: number;
    inProgress: number;
    closed: number;
    overdue: number;
    bySeverity: Record<string, number>;
  };
  agents: { total: number; active: number; disconnected: number; outdated: number; sysmonMissing: number };
  chain: { valid: boolean; count: number; mode: string; head: string | null };
  incidents: { open: number; total: number; byStatus: Record<string, number>; bySeverity: Record<string, number> };
  ota: { version: string; channel: string; publishedAt: string | null } | null;
  dns: { overrides: number; blockedEnabled: number };
  evidence: { count: number; bytes: number };
  /** Rappel affiché par l'interface : ce que ces chiffres ne disent pas. */
  caveats: string[];
}
