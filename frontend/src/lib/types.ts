/** Types partagés avec l'API (miroir des contrôleurs, maintenu à la main). */
export type Role = 'admin' | 'auditor' | 'operator' | 'viewer';

export interface User {
  id: number;
  email: string;
  role: Role;
  displayName: string;
  mfaEnabled: boolean;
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
  families: Array<{ family: string; domain: string; controls: number; passed: number; score: number }>;
  poam: { open: number; inProgress: number; closed: number; overdue: number };
  practices: { total: number; covered: number; withGap: number; notCovered: number };
  notCoveredByScript: string[];
  agents: { active: number; disconnected: number };
  generatedBy: string;
}

export interface Control {
  controlId: string;
  phase: string;
  title: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  cmmc: string[];
  result?: 'PASS' | 'WOULD_CHANGE' | 'APPLIED' | 'FAILED' | 'SKIPPED';
}

export interface Practice {
  practiceId: string;
  requirement: string;
  family: string;
  domain: string;
  title: string;
  controls: string[];
  status?: 'covered' | 'covered-with-gap' | 'not-covered' | 'unknown';
}

export interface PoamItem {
  id: string;
  weakness: string;
  controlId: string | null;
  title: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  owner: string;
  status: 'Open' | 'InProgress' | 'Mitigated' | 'Accepted' | 'Closed';
  dueDate: string | null;
  milestonePct: number;
  practiceId?: string | null;
  /** Proposition d'acceptation de risque en attente (four-eyes) ; null si aucune. */
  proposedBy: string | null;
  proposedAt: string | null;
  proposedJustification: string | null;
  remediationFlag: string | null;
}

export interface Agent {
  id: string;
  hostname: string;
  ip: string | null;
  osName: string | null;
  status: 'active' | 'disconnected' | 'pending' | 'never_connected' | 'unknown';
  wazuhVersion: string | null;
  sysmon: boolean;
  lastKeepalive: string | null;
}

export interface Incident {
  id: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'investigating' | 'contained' | 'eradicated' | 'recovered' | 'closed';
  phase: string;
  host: string | null;
  mitre: string[];
  detectedAt: string;
  slaDueAt: string | null;
  slaBreached?: boolean;
  playbookId: string | null;
  owner?: string;
  summary?: string;
}

export interface TrafficSummary {
  generatedAt: string;
  pfReachable: boolean;
  detail: string;
  states: number;
  topTalkers: Array<{ ip: string; bytes: number }>;
  suricata: { total: number; critical: number; bySignature: Array<{ signature: string; count: number }> };
  isolations: Array<{ id: string; ip: string; expiresAt: string; dryRun: boolean; requestedBy: string }>;
}

export interface NetworkAlarm {
  id: string;
  source: string;
  signatureId: string | null;
  severity: number;
  category: string;
  srcIp: string | null;
  srcPort: number | null;
  destIp: string | null;
  destPort: number | null;
  proto: string | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
  fipsCompliant: boolean | null;
  pcapSha256: string | null;
  pcapPath: string | null;
  incidentId: string | null;
  observedAt: string;
}

export interface NetworkAlarmsResponse {
  items: NetworkAlarm[];
  caveats: string[];
}

export interface ForensicCollectResult {
  status: 'dry_run' | 'dispatched';
  flowId: string;
  artifactName: string;
  incidentId: string;
}

export interface AiAnswer {
  conversationId: string;
  message: { content: string; blocked: boolean; blockReason: string | null; model: string };
  provider: 'cloudflare-workers-ai' | 'ollama' | 'local-rules';
  guardrailsApplied: string[];
}

export interface SocSummary {
  generatedAt: string;
  totals: {
    incidentsOpen: number;
    incidents24h: number;
    trafficEvents24h: number;
    suricataCritical24h: number;
    agentsActive: number;
    agentsDisconnected: number;
    poamOpen: number;
    poamOverdue: number;
    conformityScore: number;
  };
  alarmsByDay: Array<{ date: string; incidents: number; traffic: number }>;
  topAlarms: Array<{ name: string; value: number }>;
  classification: Array<{ name: string; value: number }>;
  mitreTechniques: Array<{ name: string; value: number }>;
  originUsers: Array<{ name: string; value: number }>;
  originHosts: Array<{ name: string; value: number }>;
  impactedHosts: Array<{ name: string; value: number }>;
  topApplications: Array<{ name: string; value: number }>;
  logSources: Array<{ name: string; value: number }>;
  entities: Array<{ name: string; value: number }>;
  riskBySeverity: Array<{ name: string; value: number }>;
  recentIncidents: Incident[];
}

export interface Health {
  status: 'ok' | 'degraded';
  version: string;
  uptimeSeconds: number;
  database: { ok: boolean; latencyMs: number };
  auditChain: { valid: boolean; count: number; mode: string };
  configIssues: string[];
  dryRun: boolean;
}
