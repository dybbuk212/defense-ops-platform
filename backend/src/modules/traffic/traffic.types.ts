/** Types du module trafic (pfSense + Suricata). */
export interface TrafficSummary {
  generatedAt: string;
  pfReachable: boolean;
  detail: string;
  states: number;
  topTalkers: Array<{ ip: string; bytes: number }>;
  suricata: { total: number; critical: number; bySignature: Array<{ signature: string; count: number }> };
  isolations: Array<{ id: string; ip: string; expiresAt: string; dryRun: boolean; requestedBy: string }>;
}

export interface IsolationRequest {
  ip: string;
  seconds?: number;
  dryRun?: boolean;
  justification: string;
}
