/** Types normalisés des événements reçus par les webhooks (pile auto-hébergée). */
import type { IncidentSeverity } from '../incidents/incidents.types.js';

export interface NormalizedAlert {
  source: 'suricata' | 'wazuh';
  title: string;
  severity: IncidentSeverity;
  host: string | null;
  detail: string;
  mitre: string[];
  /** Empreinte SHA-256 d'une capture associée (pcap tshark…), si fournie. */
  evidenceSha256?: string;
}

export interface VelociraptorFlowInput {
  flowId?: string;
  incidentId?: string;
  host?: string;
  clientId?: string;
  artifact?: string;
  evidenceSha256?: string;
  summary?: string;
}

export interface OpenVasFinding {
  host: string;
  name: string;
  cve?: string;
  cvss?: number;
  severity?: string;
  port?: string | number;
  solution?: string;
}

export interface OpenVasResult {
  created: number;
  skipped: number;
  belowThreshold: number;
  poamIds: string[];
}
