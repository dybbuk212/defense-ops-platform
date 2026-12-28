import React from "react";
import { AlertItem, FilterChip } from "../data/socData";

export interface DashboardCommonProps {
  filters: FilterChip[];
  onToggleFilter: (field: string, value: string, color?: string, fieldLabel?: string) => void;
  onSetFieldFilter: (field: string, value: string, color?: string) => void;
  onClearFilters: () => void;
  onTimeframeChange: (tf: string) => void;
  onUpdateAlertStatus: (id: string, status: AlertItem["status"]) => void;
  onBulkStatus: (ids: string[], status: AlertItem["status"]) => void;
  timeframe: string;
  live: boolean;
  alerts: AlertItem[];
  onInspectAlert: (a: AlertItem) => void;
  onInspectEntity: (kind: "user" | "host" | "ip" | "technique" | "object", value: string) => void;
  onAddEvidence: (evidence: string) => void;
  onOpenCreateInvestigation: () => void;
  investigation: { name: string; objects: string[]; count: number } | null;
  onCloseInvestigation: () => void;
  onLoadInvestigationById: (id: string) => void;
  investigationsList: { id: string; name: string; objects: number; owner: string }[];
  onOpenLogs: () => void;
  notify: (msg: string) => void;
  zenMode: boolean;
  onToggleZen: () => void;
  onShare: () => void;
  onCloneDashboard: (name: string) => void;
  onOpenReport: () => void;
  onGoAlarms: () => void;
  onGoCases: () => void;
  filterBarSlot?: React.ReactNode;
}

const FIELD_MAP: Record<string, keyof AlertItem | undefined> = {
  alarmName: "name",
  alertName: "name",
  classification: "classification",
  user: "user",
  srcHost: "srcHost",
  dstHost: "dstHost",
  application: "application",
  logSource: "logSource",
  countryOrigin: "countryOrigin",
  countryImpacted: "countryImpacted",
  severity: "severity",
  status: "status",
  tenant: "tenant",
  tech: "tech",
  technique: "technique",
  subTechnique: "technique",
  tactic: "tactic",
  indicator: "indicator",
};

export function filterAlertsByChips(alerts: AlertItem[], filters: FilterChip[]): AlertItem[] {
  if (!filters.length) return alerts;
  const byField: Record<string, FilterChip[]> = {};
  filters.forEach((f) => {
    if (!byField[f.field]) byField[f.field] = [];
    byField[f.field].push(f);
  });
  const matchOne = (a: AlertItem, f: FilterChip) => {
    const rec = a as unknown as Record<string, string>;
    const mapped = FIELD_MAP[f.field];
    const direct = rec[f.field];
    const val = direct ?? (mapped ? rec[mapped] : undefined);
    if (!val) return true; // field not part of triage record — keep unfiltered for queue
    const vLow = val.toLowerCase();
    const fLow = f.value.toLowerCase().replace(/[^a-z0-9]/g, "");
    const vClean = vLow.replace(/[^a-z0-9]/g, "");
    return vLow.includes(f.value.toLowerCase()) || (fLow.length >= 4 && vClean.includes(fLow));
  };
  return alerts.filter((a) => Object.values(byField).every((group) => group.some((f) => matchOne(a, f))));
}

export function hasFilter(filters: FilterChip[], field: string, value: string) {
  return filters.some((f) => f.field === field && f.value === value);
}
