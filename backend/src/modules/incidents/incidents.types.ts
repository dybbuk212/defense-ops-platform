/** Types du module incidents (NIST 800-61 r2). */
export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'eradicated' | 'recovered' | 'closed';
export type IncidentPhase = 'preparation' | 'detection' | 'containment' | 'eradication' | 'recovery' | 'lessons';

export interface Incident {
  id: string;
  title: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  phase: IncidentPhase;
  host: string | null;
  mitre: string[];
  detectedAt: string;
  closedAt: string | null;
  owner: string;
  summary: string;
  playbookId: string | null;
  slaDueAt: string | null;
  slaBreached?: boolean;
}

export interface IncidentEvent {
  id: number;
  at: string;
  actor: string;
  kind: 'note' | 'status' | 'action' | 'evidence' | 'ai';
  body: string;
}

export interface PlaybookStep {
  order: number;
  title: string;
  action: string;
  params?: Record<string, unknown>;
  reversible?: boolean;
  rollback?: string;
  evidence?: string;
}

export interface Playbook {
  id: string;
  name: string;
  nistPhase: IncidentPhase;
  slaHours: number;
  practices: string[];
  steps: PlaybookStep[];
}

/** Matrice de transition : impossible de « clôturer » un incident sans confinement. */
export const ALLOWED_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  open: ['investigating', 'contained'],
  investigating: ['contained', 'eradicated'],
  contained: ['eradicated', 'investigating'],
  eradicated: ['recovered', 'contained'],
  recovered: ['closed', 'eradicated'],
  closed: [],
};

export function canTransition(from: IncidentStatus, to: IncidentStatus): boolean {
  return ALLOWED_TRANSITIONS[from]?.includes(to) ?? false;
}
