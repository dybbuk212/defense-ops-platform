/** Types du module agents (Wazuh + Sysmon). */
export interface AgentView {
  id: string;
  hostname: string;
  ip: string | null;
  osName: string | null;
  osVersion: string | null;
  wazuhVersion: string | null;
  status: 'active' | 'disconnected' | 'pending' | 'never_connected' | 'unknown';
  groups: string[];
  sysmon: boolean;
  lastKeepalive: string | null;
  /** Écart entre la source Wazuh et la base locale (preuve d'obsolescence). */
  staleSinceSync?: boolean;
}

export interface AgentFleetSummary {
  total: number;
  active: number;
  disconnected: number;
  outdated: number;
  sysmonMissing: number;
  wazuhReachable: boolean;
  detail: string;
}
