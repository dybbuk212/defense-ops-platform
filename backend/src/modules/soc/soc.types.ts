/** Agrégats SOC temps réel (alimentent les dashboards redesign côté UI). */
export interface SocCount {
  name: string;
  value: number;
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
  topAlarms: SocCount[];
  classification: SocCount[]; // par sévérité d'incident
  mitreTechniques: SocCount[];
  originUsers: SocCount[]; // propriétaires d'incidents (webhook:* inclus)
  originHosts: SocCount[];
  impactedHosts: SocCount[];
  topApplications: SocCount[]; // signatures Suricata dominantes
  logSources: SocCount[];
  entities: SocCount[]; // hôtes + utilisateurs confondus (vue entités)
  riskBySeverity: SocCount[]; // POA&M ouverts par sévérité
  recentIncidents: Array<Record<string, unknown>>;
}
