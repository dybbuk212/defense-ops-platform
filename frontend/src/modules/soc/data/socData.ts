// Defense Ops Platform — deterministic reference-grade SOC datasets
// Tuned to match Splunk ES Risk Analysis, LogRhythm Analyst, and Analyst Console references.

export interface FilterChip {
  id: string;
  field: string;
  fieldLabel?: string;
  value: string;
  color?: string;
}

export interface Datum {
  name: string;
  value: number;
  color: string;
  sub?: string;
  meta?: string;
  filterField?: string;
  extra?: number;
}

export const fmtK = (v: number): string => {
  if (v === 0) return "0";
  if (Math.abs(v) >= 10000) return `${Math.round(v / 1000)}k`;
  if (Math.abs(v) >= 1000) return `${(v / 1000).toFixed(1)}k`;
  return `${Math.round(v)}`;
};

export const fmtNum = (v: number): string => v.toLocaleString("en-US");

// Seeded PRNG for reproducible waveforms
export function mulberry32(seed: number) {
  return function () {
    let t = (seed += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/* ============================
   1. SECURITY ANALYST (LogRhythm)
============================ */
export const ALARMS_30D = (() => {
  const rand = mulberry32(303);
  const months = ["Mar", "Mar", "Mar", "Mar"];
  const days = Array.from({ length: 30 }, (_, i) => `Mar ${String(i + 2).padStart(2, "0")}`);
  const vals = days.map((_, i) => {
    if (i === 0) return 95;
    if (i === 1) return 210;
    if (i === 2) return 275;
    if (i === 28) return 285;
    if (i === 29) return 64;
    const wave = Math.sin(i * 0.75) * 24 + Math.cos(i * 1.7) * 14;
    return Math.round(265 + wave + (rand() - 0.5) * 30);
  });
  return days.map((label, i) => ({ label, value: vals[i], full: `${months[i]} ${label.split(" ")[1]} 2026` }));
})();

export interface MultiSeries {
  name: string;
  fullName?: string;
  color: string;
  values: number[];
  filterField?: string;
}

export const TOP_ALARMS_LABELS = Array.from({ length: 37 }, (_, i) => {
  const totalMin = 3 * 60 + i * 15;
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
});

const topAlarmsMeta = [
  { name: "AIE: Powershell Spawned ...", fullName: "AIE: Powershell Spawned Encoded Command", color: "#b5a436" },
  { name: "AIE: Excessive Pages Print...", fullName: "AIE: Excessive Pages Printed", color: "#7c8d29" },
  { name: "AIE: Compromise: CloudAI...", fullName: "AIE: Compromise: CloudAI Privilege Anomaly", color: "#c8378d" },
  { name: "AIE: CSC: Linux sudo Failu...", fullName: "AIE: CSC: Linux sudo Failure Threshold", color: "#2f6fb2" },
  { name: "AIE: CSC: Password Modif...", fullName: "AIE: CSC: Password Modification Burst", color: "#1b9aaa" },
  { name: "AIE: Finance Account An...", fullName: "AIE: Finance Account Anomalous Access", color: "#9b744e" },
  { name: "AIE: RTU Intrusion Detect...", fullName: "AIE: RTU Intrusion Detection Signature", color: "#8d272d" },
  { name: "AIE: Concurrent VPN from...", fullName: "AIE: Concurrent VPN Logons from Multiple Geos", color: "#00a6c8" },
  { name: "AIE: Compromise: CloudAI...", fullName: "AIE: Compromise: CloudAI OAuth Consent Grant", color: "#e09218" },
  { name: "AIE: Suspicious Process - ...", fullName: "AIE: Suspicious Process - Rundll32 Injection", color: "#d4be2a" },
];

export const TOP_ALARMS_SERIES: MultiSeries[] = topAlarmsMeta.map((m, s) => {
  const rand = mulberry32(500 + s * 17);
  const values = TOP_ALARMS_LABELS.map((lbl, i) => {
    const mins = 3 * 60 + i * 15;
    const base = rand() < 0.25 ? Math.round(rand() * 2) : 0;
    // Big spike around 06:00 (min 360 -> idx 12)
    let spike = 0;
    if (s === 8) {
      const d = Math.abs(mins - 357);
      spike = d <= 15 ? Math.round(26 * Math.max(0, 1 - d / 32)) : 0;
      if (i === 12) spike = 26;
    }
    if (s === 2) {
      const d = Math.abs(mins - 360);
      spike = d <= 30 ? Math.round(16 * Math.max(0, 1 - d / 45)) : 0;
    }
    // smaller spikes around 09:15-09:45 (555 min)
    if ([0, 4, 7, 9].includes(s)) {
      const d = Math.abs(mins - 560 - s * 6);
      if (d < 20) spike += Math.round((3 + (s % 3)) * (1 - d / 22));
    }
    if (s === 7 && mins === 195) spike += 2;
    void lbl;
    return base + spike;
  });
  return { ...m, values, filterField: "alarmName" };
});

export const TOP_CLASSIFICATIONS: Datum[] = [
  { name: "Reconnaissance", value: 18420, color: "#0091d9", filterField: "classification" },
  { name: "Access Granted", value: 8900, color: "#0085c8", filterField: "classification" },
  { name: "Denial of Service", value: 640, color: "#0078b5", filterField: "classification" },
  { name: "Attack", value: 520, color: "#0c8fd0", filterField: "classification" },
  { name: "Authentication Failure", value: 980, color: "#0070ab", filterField: "classification" },
  { name: "Access Failure", value: 760, color: "#1487c4", filterField: "classification" },
  { name: "Malware", value: 430, color: "#006399", filterField: "classification" },
  { name: "Account Created", value: 310, color: "#1b97d4", filterField: "classification" },
  { name: "Suspicious Vulnerability", value: 890, color: "#006fa8", filterField: "classification" },
];

export const TOP_COMMON_EVENTS: Datum[] = [
  { name: "Reconnaissance Activity", value: 16000, color: "#0095d9", filterField: "commonEvent" },
  { name: "Vuln Medium Severity : General", value: 11100, color: "#0095d9", filterField: "commonEvent" },
  { name: "Access Granted Activity", value: 11000, color: "#0095d9", filterField: "commonEvent" },
  { name: "Suspicious Host Activity", value: 5500, color: "#0095d9", filterField: "commonEvent" },
  { name: "Suspicious Activity", value: 5400, color: "#0095d9", filterField: "commonEvent" },
  { name: "Account Added To Group", value: 4700, color: "#0095d9", filterField: "commonEvent" },
  { name: "Detected Malware Activity", value: 3300, color: "#0095d9", filterField: "commonEvent" },
  { name: "Access Object Failure", value: 3100, color: "#0095d9", filterField: "commonEvent" },
  { name: "Group Created", value: 2300, color: "#0095d9", filterField: "commonEvent" },
  { name: "General Attack Activity", value: 2200, color: "#0095d9", filterField: "commonEvent" },
];

export const TOP_ORIGIN_USERS: Datum[] = [
  { name: "(administrator)", value: 14000, color: "#0095d9", filterField: "user" },
  { name: "Marcus Burnett", value: 264, color: "#0095d9", filterField: "user" },
  { name: "Alice Jones (alice.j)", value: 6, color: "#0095d9", filterField: "user" },
  { name: "ELR User1 (ELR)", value: 5, color: "#0095d9", filterField: "user" },
];

const amberGradColors = ["#f0b20c", "#e8ab0b", "#e2a509", "#d99e08", "#d19607", "#c88f06", "#bf8706", "#b67f05", "#ad7705", "#a47004"];
export const TOP_ORIGIN_HOSTS: Datum[] = [
  "10.10.4.18", "10.10.4.21", "10.10.4.22", "10.10.4.25", "10.10.4.31",
  "10.10.4.34", "10.10.4.37", "10.10.4.42", "10.10.4.45", "10.10.4.52",
].map((h, i) => ({
  name: h,
  value: [480, 370, 365, 364, 364, 360, 359, 356, 352, 349][i],
  color: amberGradColors[i],
  filterField: "srcHost",
}));

const goldColors = ["#f2b300", "#de9f00", "#c88e00", "#b57e00", "#9d6c00", "#875c00", "#704d00", "#5b3e00"];
export const TOP_IMPACTED_HOSTS: Datum[] = [
  { name: "webserver2", value: 410, filterField: "dstHost" },
  { name: "mailserver.a", value: 350, filterField: "dstHost" },
  { name: "ftpserver01", value: 290, filterField: "dstHost" },
  { name: "10.10.8.14", value: 230, filterField: "dstHost" },
  { name: "erp-app-01", value: 175, filterField: "dstHost" },
  { name: "db-prod-02", value: 130, filterField: "dstHost" },
  { name: "vpn-gw-01", value: 95, filterField: "dstHost" },
  { name: "dc02.corp", value: 70, filterField: "dstHost" },
].map((d, i) => ({ ...d, color: goldColors[i] }));

const amberAppColor = "#f2ac08";
export const TOP_APPLICATIONS: Datum[] = [
  { name: "IMAP - Internet Message Access Protocol", value: 2100, color: amberAppColor, filterField: "application" },
  { name: "End Point Mapper", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "Microsoft Directory Services", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "LDAP - Lightweight Directory Access Protocol", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "UPS - Uninterruptible Power Supply", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "PPTP - Point-to-Point Tunneling Protocol", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "DNS - Domain Name System", value: 2000, color: amberAppColor, filterField: "application" },
  { name: "Finger", value: 1200, color: "#e5a200", filterField: "application" },
  { name: "POP3 - Post Office Protocol Version 3", value: 1200, color: "#e5a200", filterField: "application" },
  { name: "NNTP - Network News Transfer Protocol", value: 1200, color: "#e5a200", filterField: "application" },
];

const logSrcGold = "#f2b705";
export const TOP_LOG_SOURCES: Datum[] = [
  { name: "Syslog - LogRhythm Syslog Generator", value: 80000, color: logSrcGold, filterField: "logSource" },
  { name: "API - Okta Event", value: 1600, color: logSrcGold, filterField: "logSource" },
  { name: "MS Windows Event Logging - Security", value: 1000, color: logSrcGold, filterField: "logSource" },
  { name: "LogRhythm File Monitor (Windows)", value: 295, color: logSrcGold, filterField: "logSource" },
  { name: "LogRhythm CloudAI", value: 264, color: logSrcGold, filterField: "logSource" },
  { name: "API - AWS CloudTrail", value: 144, color: logSrcGold, filterField: "logSource" },
  { name: "LogRhythm AI Engine", value: 119, color: logSrcGold, filterField: "logSource" },
  { name: "MS Windows Event Logging - Sysmon", value: 34, color: logSrcGold, filterField: "logSource" },
  { name: "MS Windows Event Logging XML", value: 24, color: logSrcGold, filterField: "logSource" },
  { name: "MS Windows Event Logging - App", value: 14, color: logSrcGold, filterField: "logSource" },
];

const tealPalette = ["#00a3a3", "#009696", "#008b8b", "#007f7f", "#009e9e", "#007474", "#006a6a", "#008282", "#006060", "#005656"];
export const TOP_COUNTRIES_ORIGIN: Datum[] = [
  { name: "United States", value: 28400, filterField: "countryOrigin" },
  { name: "Netherlands", value: 1900, filterField: "countryOrigin" },
  { name: "Canada", value: 1500, filterField: "countryOrigin" },
  { name: "Brazil", value: 1300, filterField: "countryOrigin" },
  { name: "France", value: 1180, filterField: "countryOrigin" },
  { name: "South Korea", value: 960, filterField: "countryOrigin" },
  { name: "Germany", value: 880, filterField: "countryOrigin" },
  { name: "Japan", value: 790, filterField: "countryOrigin" },
  { name: "China", value: 2100, filterField: "countryOrigin" },
  { name: "United Kingdom", value: 1150, filterField: "countryOrigin" },
].map((d, i) => ({ ...d, color: tealPalette[i] }));

export const TOP_COUNTRIES_IMPACTED: Datum[] = [
  { name: "United Kingdom", value: 21500, filterField: "countryImpacted" },
  { name: "United States", value: 9800, filterField: "countryImpacted" },
  { name: "Hong Kong", value: 1650, filterField: "countryImpacted" },
  { name: "Germany", value: 1420, filterField: "countryImpacted" },
  { name: "Netherlands", value: 1290, filterField: "countryImpacted" },
  { name: "France", value: 1100, filterField: "countryImpacted" },
  { name: "Singapore", value: 940, filterField: "countryImpacted" },
  { name: "Ireland", value: 810, filterField: "countryImpacted" },
  { name: "Australia", value: 690, filterField: "countryImpacted" },
  { name: "Thailand", value: 1720, filterField: "countryImpacted" },
].map((d, i) => ({ ...d, color: tealPalette[(i + 1) % tealPalette.length] }));

export const TOP_ENTITY_LABELS = Array.from({ length: 61 }, (_, i) => {
  const totalMin = 3 * 60 + i * 10;
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
});

export const TOP_ENTITY_SERIES: MultiSeries[] = (() => {
  const r1 = mulberry32(901);
  const r2 = mulberry32(902);
  const r3 = mulberry32(903);
  const globalVals = TOP_ENTITY_LABELS.map((_, i) => {
    let v = 560 + r1() * 110 + Math.sin(i * 0.4) * 25;
    if (i % 19 === 7) v -= 80;
    return Math.round(v);
  });
  const primaryVals = TOP_ENTITY_LABELS.map((_, i) => {
    let v = 150 + r2() * 55;
    if ([21, 22, 43, 54].includes(i)) v = 280 + r2() * 120;
    return Math.round(v);
  });
  const echoVals = TOP_ENTITY_LABELS.map((_, i) => {
    if ([11, 28, 43, 54].includes(i)) return 160 + Math.round(r3() * 90);
    return Math.round(r3() * 12);
  });
  return [
    { name: "Global Entity", color: "#9fa936", values: globalVals, filterField: "entity" },
    { name: "Primary Site", color: "#c6a983", values: primaryVals, filterField: "entity" },
    { name: "EchoTestEntity", color: "#7b8c42", values: echoVals, filterField: "entity" },
  ];
})();

/* ============================
   SPLUNK RISK DATASETS
============================ */
export const RISK_OVER_TIME = [
  { label: "Fri May 20", subLabel: "2022", riskScore: 120, count: 4 },
  { label: "Sat May 21", riskScore: 90, count: 3 },
  { label: "Sun May 22", riskScore: 150, count: 5 },
  { label: "Mon May 23", riskScore: 1650, count: 28 },
  { label: "Tue May 24", riskScore: 4900, count: 96 },
  { label: "Wed May 25", riskScore: 25600, count: 510 },
  { label: "Thu May 26", riskScore: 4350, count: 88 },
  { label: "Fri May 27", riskScore: 310, count: 6 },
];

export const RISK_MOD_BY_ANNOT: Datum[] = [
  { name: "other", value: 34, color: "#a58cf2", meta: "34 sources", filterField: "annotation" },
  { name: "T1059.001 - PowerShell", value: 24, color: "#b88bf7", filterField: "annotation" },
  { name: "T1566.002 - Phishing Link", value: 18, color: "#7d63e8", filterField: "annotation" },
  { name: "T1030 - Data Transfer Size Limits", value: 21, color: "#e8a33d", filterField: "annotation" },
  { name: "T1021 - Remote Services", value: 14, color: "#5b8def", filterField: "annotation" },
  { name: "Suspicious Emails", value: 11, color: "#27c4b8", filterField: "annotation" },
  { name: "PUP", value: 9, color: "#58b957", filterField: "annotation" },
  { name: "Delivery", value: 12, color: "#f06c5c", filterField: "annotation" },
  { name: "CIS 7", value: 8, color: "#3aaed8", filterField: "annotation" },
  { name: "Brand Monitoring", value: 10, color: "#2a62c9", filterField: "annotation" },
];

export const RISK_SCORE_BY_ANNOT: Datum[] = [
  { name: "other", value: 48, color: "#a882ff", meta: "29 annotations", filterField: "annotation" },
  { name: "T1059.001 - PowerShell", value: 18, color: "#8758f5", filterField: "annotation" },
  { name: "T1566.002 - Phishing Link", value: 21, color: "#1d5fc4", filterField: "annotation" },
  { name: "T1030 - Data Transfer Size Limits", value: 5, color: "#e5a53a", filterField: "annotation" },
  { name: "Delivery", value: 4, color: "#36b37e", filterField: "annotation" },
  { name: "CIS 7", value: 2, color: "#38b6c9", filterField: "annotation" },
  { name: "Brand Monitoring", value: 2, color: "#c94b3c", filterField: "annotation" },
];

export const RISK_BY_THREAT_OBJ: Datum[] = [
  { name: "OTHER", value: 28, color: "#e837a2", filterField: "threatObject" },
  { name: "172.16.3.197 (host)", value: 12, color: "#2fb7d9", filterField: "threatObject" },
  { name: "34.215.24.225 (host)", value: 10, color: "#5a41e8", filterField: "threatObject" },
  { name: "52.84.235.102 (host)", value: 11, color: "#18d98a", filterField: "threatObject" },
  { name: "54.230.147.47 (host)", value: 9, color: "#a4c916", filterField: "threatObject" },
  { name: "54.230.147.59 (host)", value: 7, color: "#f2c230", filterField: "threatObject" },
  { name: "10.0.1.4 (host)", value: 6, color: "#ef7d2c", filterField: "threatObject" },
  { name: "C:\\Windows\\SysWOW64\\cmd.exe (process)", value: 5, color: "#8a5cf6", filterField: "threatObject" },
  { name: "185.192.69.97 (ip)", value: 9, color: "#1c9cd6", filterField: "threatObject" },
  { name: "107.77.211.7 (ip)", value: 7, color: "#29d3b6", filterField: "threatObject" },
  { name: "586EF56F4...6507 (hash)", value: 6, color: "#147a38", filterField: "threatObject" },
];

export interface RiskObjectRow {
  riskObject: string;
  riskType: string;
  riskScore: number;
  riskScoreLabel: string;
  sources: number;
  count: number;
}

export const RISK_OBJECTS_TABLE: RiskObjectRow[] = [
  { riskObject: "fyodor@splunkshirtcompany.com", riskType: "user", riskScore: 4932, riskScoreLabel: "4932.0", sources: 6, count: 187 },
  { riskObject: "unknown", riskType: "user", riskScore: 2520, riskScoreLabel: "2520", sources: 1, count: 42 },
  { riskObject: "FYODOR-L.splunkshirtcompany.com", riskType: "system", riskScore: 2480, riskScoreLabel: "2480", sources: 1, count: 31 },
  { riskObject: "172.16.0.127", riskType: "system", riskScore: 2080, riskScoreLabel: "2080", sources: 2, count: 28 },
  { riskObject: "172.16.0.13", riskType: "system", riskScore: 2080, riskScoreLabel: "2080", sources: 2, count: 28 },
  { riskObject: "172.16.0.149", riskType: "system", riskScore: 2080, riskScoreLabel: "2080", sources: 2, count: 28 },
  { riskObject: "18.0.1.4", riskType: "system", riskScore: 1840, riskScoreLabel: "1840", sources: 2, count: 24 },
  { riskObject: "alice.j@splunkshirtcompany.com", riskType: "user", riskScore: 1620, riskScoreLabel: "1620", sources: 3, count: 22 },
  { riskObject: "WEB-PROD-07", riskType: "system", riskScore: 1410, riskScoreLabel: "1410", sources: 4, count: 19 },
  { riskObject: "svc-backup@corp.local", riskType: "user", riskScore: 1180, riskScoreLabel: "1180", sources: 2, count: 16 },
  { riskObject: "185.192.69.97", riskType: "system", riskScore: 960, riskScoreLabel: "960", sources: 3, count: 12 },
  { riskObject: "FS-SERVER-02", riskType: "system", riskScore: 740, riskScoreLabel: "740", sources: 1, count: 9 },
];

export interface ActiveSourceRow {
  source: string;
  riskScore: number;
  riskScoreLabel: string;
  objects: number;
  count: number;
}

export const MOST_ACTIVE_SOURCES: ActiveSourceRow[] = [
  { source: "Network - Unusual Volume of Outbound Traffic By Src - Rule", riskScore: 19040, riskScoreLabel: "19040", objects: 18, count: 238 },
  { source: "Access - Geographically Improbable Access Detected Demo - Rule", riskScore: 204, riskScoreLabel: "204.0", objects: 3, count: 284 },
  { source: "Threat - Threat List Activity - Rule", riskScore: 11040, riskScoreLabel: "11040", objects: 23, count: 184 },
  { source: "ESCU - Malicious PowerShell Process - Encoded Command Demo - Rule", riskScore: 4960, riskScoreLabel: "4960", objects: 2, count: 62 },
  { source: "ESCU - Monitor Email For Brand Abuse Demo - Rule", riskScore: 620, riskScoreLabel: "620", objects: 1, count: 31 },
  { source: "Threat - UEBA Threat Detected Demo - Rule", riskScore: 50, riskScoreLabel: "50", objects: 5, count: 5 },
  { source: "Audit - Anomalous Audit Trail Activity Detected - Rule", riskScore: 160, riskScoreLabel: "160", objects: 2, count: 4 },
  { source: "Endpoint - Suspicious PowerShell Command-Line - Rule", riskScore: 1280, riskScoreLabel: "1280", objects: 6, count: 18 },
  { source: "Authentication - Multiple Failed Logins Followed By Success - Rule", riskScore: 890, riskScoreLabel: "890", objects: 4, count: 27 },
  { source: "Network - DNS Tunneling High Entropy Domain - Rule", riskScore: 640, riskScoreLabel: "640", objects: 3, count: 15 },
];

/* ============================
   MY SOC — ALL DETECTIONS (td)
============================ */
export const TACTIC_LEGEND = [
  { name: "Defence Evasion", short: "Defence Evasion", color: "#e87e7e" },
  { name: "Initial Access", short: "Initial Access", color: "#4f86c6" },
  { name: "Persistence", short: "Persistence", color: "#8b5cf6" },
  { name: "Exfiltration", short: "Exfiltration", color: "#b8c93a" },
  { name: "Impact", short: "Impact", color: "#e8b93b" },
  { name: "Command And Control", short: "Command And Cont...", color: "#d9533f" },
  { name: "Execution", short: "Execution", color: "#e88b3a" },
  { name: "Lateral Movement", short: "Lateral Movement", color: "#c4b43a" },
  { name: "Discovery", short: "Discovery", color: "#8a9a3b" },
  { name: "Reconnaissance", short: "Reconnaissance", color: "#8fa3b8" },
  { name: "Credential Access", short: "Credential Access", color: "#d6d9de" },
  { name: "Resource Development", short: "Resource Developm...", color: "#3b7dd8" },
];

const subTechForTactic: Record<string, string[]> = {
  "Defence Evasion": ["Disable or Modify Tools", "Obfuscated Files or Information", "Masquerading"],
  "Initial Access": ["Spearphishing Link", "External Remote Services", "Valid Accounts"],
  Persistence: ["Web Shell", "Scheduled Task / Job", "Account Manipulation"],
  Exfiltration: ["Exfiltration Over C2 Channel", "Exfiltration Over Web Service"],
  Impact: ["Data Encrypted for Impact", "Service Stop", "Inhibit System Recovery"],
  "Command And Control": ["Application Layer Protocol", "Proxy", "Remote Access Software"],
  Execution: ["PowerShell", "Command and Scripting Interpreter", "Signed Binary Proxy Execution"],
  "Lateral Movement": ["Remote Services: SMB/Windows Admin Shares", "Pass the Hash"],
  Discovery: ["System Information Discovery", "Account Discovery", "Network Service Discovery"],
  Reconnaissance: ["Active Scanning", "Gather Victim Identity Information"],
  "Credential Access": ["OS Credential Dumping", "Brute Force", "Credentials from Password Stores"],
  "Resource Development": ["Compromise Infrastructure", "Acquire Infrastructure"],
};

const mspForIndex = ["KOL", "Northwind MSSP", "Contoso MDR", "Fabrikam Shield"];

export interface TimelineGroup {
  label: string;
  values: number[];
  color: string;
}

export function buildDetectionTimeline(mode: "Technique" | "Sub Technique" | "MSPs"): { times: string[]; groups: TimelineGroup[] } {
  const times: string[] = [];
  for (let i = 0; i < 24; i++) {
    const h = (14 + i) % 24;
    times.push(`${String(h).padStart(2, "0")}:00`);
  }
  const rand = mulberry32(mode === "Technique" ? 1715 : mode === "Sub Technique" ? 1401 : 9911);
  const seriesCount = mode === "Technique" ? TACTIC_LEGEND.length : mode === "Sub Technique" ? 12 : 4;
  const labels =
    mode === "Technique"
      ? TACTIC_LEGEND.map((t) => ({ label: t.name, color: t.color }))
      : mode === "Sub Technique"
      ? [
          { label: "Cloud Accounts", color: "#4f86c6" },
          { label: "Malware", color: "#e87e7e" },
          { label: "Spearphishing Link", color: "#8b5cf6" },
          { label: "Disable or Modify Tools", color: "#e88b3a" },
          { label: "Web Shell", color: "#b8c93a" },
          { label: "Bypass User Account Control", color: "#e8b93b" },
          { label: "Service Execution", color: "#c4b43a" },
          { label: "Clear Command History", color: "#8fa3b8" },
          { label: "PowerShell", color: "#3b7dd8" },
          { label: "OS Credential Dumping", color: "#d9533f" },
          { label: "Brute Force", color: "#8a9a3b" },
          { label: "Obfuscated Files", color: "#d6d9de" },
        ]
      : [
          { label: "KOL", color: "#4f86c6" },
          { label: "Northwind MSSP", color: "#e87e7e" },
          { label: "Contoso MDR", color: "#e8b93b" },
          { label: "Fabrikam Shield", color: "#b8c93a" },
        ];
  void mspForIndex;
  void subTechForTactic;
  const raw = Array.from({ length: seriesCount }, () => Array(24).fill(0));
  for (let t = 0; t < 24; t++) {
    for (let s = 0; s < seriesCount; s++) {
      const r = rand();
      raw[s][t] = r < 0.72 ? 0 : Math.round(1 + rand() * 4);
    }
  }
  // Bursts to mirror the reference profile (tall stacks near 15:00, 18:00 and 06:00)
  const burst = (idx: number, weights: number[]) => {
    weights.forEach((w, s) => {
      if (s < raw.length) raw[s][idx] = w;
    });
  };
  burst(1, [45, 27]);
  burst(0, [0, 5]);
  burst(2, [14, 8, 0, 0, 5]);
  burst(4, [5, 14]);
  burst(5, [10, 7, 3]);
  burst(7, [7, 7]);
  burst(9, [8, 0, 4]);
  burst(10, [10, 6]);
  burst(12, [7, 7, 4]);
  burst(14, [11]);
  burst(15, [10, 5]);
  burst(16, [40, 14, 6, 8]);
  burst(17, [12, 11]);
  burst(19, [11, 8, 14]);
  burst(20, [15, 8, 5]);
  burst(21, [7, 7, 6]);
  burst(22, [8, 5, 11]);

  return {
    times,
    groups: labels.map((l, i) => ({
      ...l,
      values: raw[i].map((v) => (mode === "Technique" ? v : Math.round(v * (mode === "Sub Technique" ? 1.2 : 3.0)))),
    })),
  };
}

export const ALERT_CATEGORIES_PAGE1 = [
  { name: "Windows Defender Actions", sev: 15, total: 4 },
  { name: "Exploitation of log4j from the inside - NIDS", sev: 15, total: 2 },
  { name: "Crowdstrike Prevention", sev: 15, total: 2 },
  { name: "O365 Impossible Travel", sev: 14, total: 58 },
  { name: "TrendMicro Endpoint WorryFree URL Detection", sev: 13, total: 1 },
  { name: "Remote Windows Share Mapping", sev: 13, total: 3 },
  { name: "PaloAlto Allowed a Threat", sev: 13, total: 1 },
  { name: "Shells Spawned by Web Servers", sev: 12, total: 1 },
  { name: "Critical Internal Vulnerability", sev: 11, total: 2 },
  { name: "Sentinel Detection", sev: 11, total: 1 },
  { name: "Potentially Compromised 3CXDesktopApp", sev: 11, total: 1 },
  { name: "wesfuti susp activities", sev: 10, total: 1 },
];

const extraCategoryNames = [
  "M365 Suspicious OAuth Consent Granted", "Kerberos Pre-Auth Failure Spike", "Suspicious LSASS Access Detected",
  "Anomalous SMB Lateral Movement", "New Inbox Forwarding Rule Created", "Multiple Failed VPN Logins Followed by Success",
  "Unsigned Binary Loaded from Temp", "DNS Query to Newly Registered Domain", "Large S3 Bucket Download Volume",
  "AWS Root Account Console Login", "Azure AD Privileged Role Assigned", "RDP Login from Unusual Geolocation",
  "Encoded PowerShell Command Line", "Scheduled Task Created via Command Line", "Registry Run Key Modification",
  "Outbound Connection to Tor Exit Node", "SQL Service Account Privilege Escalation", "EDR Sensor Service Stopped",
  "Memory Injection via Process Hollowing", "External Sharing Enabled on SharePoint", "Domain Admin Added to Local Group",
  "Abnormal Mailbox Delegation Change", "VPN Authentication from TOR Network", "High Volume DNS TXT Queries",
  "Unusual Child Process of WINWORD.EXE", "Git Repository Cloned to Build Server", "Suspicious Base64 Encoded Payload",
  "Service Account Interactive Logon", "Firewall Policy Modified Outside Change Window", "Dormant Account Reactivated",
  "Anomalous Data Staging on Fileshare", "SMB Share Enumeration Spike", "Cloud API Calls from New ASN",
  "Suspicious Driver Installation", "Certificates Exported from Store", "Cleartext Password in Process Args",
];

export const ALL_ALERT_CATEGORIES = (() => {
  const rows = [...ALERT_CATEGORIES_PAGE1];
  const rand = mulberry32(1313);
  let sevCursor = 10;
  for (let i = 0; i < 13 * 12 - ALERT_CATEGORIES_PAGE1.length; i++) {
    if (i > 0 && i % 7 === 0 && sevCursor > 4) sevCursor--;
    const name = extraCategoryNames[i % extraCategoryNames.length] + (i >= extraCategoryNames.length ? ` (${Math.floor(i / extraCategoryNames.length) + 1})` : "");
    const total = rand() < 0.45 ? 1 : Math.round(1 + rand() * (sevCursor >= 8 ? 24 : 18));
    rows.push({ name, sev: sevCursor, total });
  }
  // Normalize totals so all 156 rows sum to 1,715 exactly (nice internal consistency)
  const sum = rows.reduce((a, r) => a + r.total, 0);
  let diff = 1715 - sum;
  let step = 0; // never touch first 12 rows so page 1 matches reference exactly
  while (diff !== 0) {
    const idx = 12 + ((step * 7) % (rows.length - 12));
    step++;
    const row = rows[idx];
    if (diff > 0) {
      row.total += 1;
      diff -= 1;
    } else if (row.total > 1) {
      row.total -= 1;
      diff += 1;
    }
  }
  return rows;
})();

export const DETECTION_TECH: Datum[] = [
  { name: "hids", value: 285, color: "#6ba6e8", filterField: "tech" },
  { name: "Network IDS", value: 105, color: "#f29b9b", filterField: "tech" },
  { name: "o365", value: 62, color: "#f5d5b8", filterField: "tech" },
  { name: "Network Sensor", value: 24, color: "#e9c46a", filterField: "tech" },
  { name: "autoruns", value: 18, color: "#8ecae6", filterField: "tech" },
  { name: "bitdefender", value: 15, color: "#c77dff", filterField: "tech" },
  { name: "panw", value: 14, color: "#ff6b6b", filterField: "tech" },
  { name: "okta", value: 12, color: "#90be6d", filterField: "tech" },
  { name: "hids-ml", value: 10, color: "#43aa8b", filterField: "tech" },
  { name: "o365-ml", value: 9, color: "#577590", filterField: "tech" },
  { name: "wazuhagent", value: 8, color: "#f94144", filterField: "tech" },
  { name: "agentinventory", value: 7, color: "#f3722c", filterField: "tech" },
  { name: "cloudtrail", value: 6, color: "#f8961e", filterField: "tech" },
  { name: "mimecast", value: 5, color: "#43aa8b", filterField: "tech" },
  { name: "cisco", value: 5, color: "#90be6d", filterField: "tech" },
];

export const ADVERSARY_TECHNIQUES = [
  { sub: "Cloud Accounts", count: 115, id: "T1078.004" },
  { sub: "Malware", count: 28, id: "T1204.002" },
  { sub: "Spearphishing Link", count: 16, id: "T1566.002" },
  { sub: "Disable or Modify Tools", count: 8, id: "T1562.001" },
  { sub: "Web Shell", count: 5, id: "T1505.003" },
  { sub: "Bypass User Account Control", count: 3, id: "T1548.002" },
  { sub: "Service Execution", count: 2, id: "T1569.002" },
  { sub: "Clear Command History", count: 1, id: "T1070.003" },
  { sub: "Compromise Software Supply Chain", count: 1, id: "T1195.002" },
  { sub: "Compromise Software Dependencies and Development Tools", count: 1, id: "T1195.001" },
];

export const ASSETS_AT_RISK = [
  { asset: "172.100.1.14", count: 2, color: "#f0532b", text: "#1a120c" },
  { asset: "172.100.2.86", count: 2, color: "#f0532b", text: "#1a120c" },
  { asset: "192.168.202.78", count: 1, color: "#fff9c4", text: "#24210a" },
  { asset: "DESKTOP-BK73HFP", count: 1, color: "#fff9c4", text: "#24210a" },
  { asset: "DXB11-WS042", count: 1, color: "#fff9c4", text: "#24210a" },
  { asset: "EC2AMAZ-FA70CEO", count: 1, color: "#fff9c4", text: "#24210a" },
  { asset: "SRV-DC02-EU", count: 1, color: "#fff9c4", text: "#24210a" },
];

export const TOP_INDICATORS: Datum[] = [
  { name: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc SQBFAFgA...", value: 186, color: "#6ba6e8", filterField: "indicator" },
  { name: "Kerberos pre-authentication failed (0x18) - user: administrator", value: 58, color: "#6ba6e8", filterField: "indicator" },
  { name: "127.0.0.1", value: 42, color: "#6ba6e8", filterField: "indicator" },
  { name: "5.255.255.77", value: 31, color: "#6ba6e8", filterField: "indicator" },
  { name: "185.192.69.97:443 — TLS JA3 anomalous beacon", value: 27, color: "#6ba6e8", filterField: "indicator" },
  { name: "rundll32.exe shell32.dll,Control_RunDLL", value: 19, color: "#6ba6e8", filterField: "indicator" },
];

/* ============================
   TRIAGE QUEUE / ALARMS / HUNT
============================ */
export type Severity = "Critical" | "High" | "Medium" | "Low";
export type AlertStatus = "Open" | "In Progress" | "Escalated" | "Closed";

export interface AlertItem {
  id: string;
  name: string;
  severity: Severity;
  status: AlertStatus;
  category: string;
  classification: string;
  srcHost: string;
  dstHost: string;
  user: string;
  srcIp: string;
  countryOrigin: string;
  countryImpacted: string;
  technique: string;
  tactic: string;
  tenant: string;
  tech: string;
  logSource: string;
  application: string;
  time: string;
  minutesAgo: number;
  riskScore: number;
  assignee: string;
  indicator: string;
  description: string;
  mitreId: string;
  commandLine: string;
}

const severityColors: Record<Severity, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#3b82f6",
};

export const SEV_COLORS = severityColors;

const tenants = ["KOL", "Northwind Group", "Contoso Financial", "Fabrikam Manufacturing"];
const assignees = ["Unassigned", "j.morales", "a.oconnor", "r.tanaka", "s.kowalski", "L1-Tier-2"];
const usersPool = ["(administrator)", "fyodor", "Marcus Burnett", "Alice Jones", "ELR User1", "svc-backup", "j.chen", "m.alvarez"];
const srcHostsPool = ["10.10.4.18", "10.10.4.21", "10.10.4.22", "192.168.202.78", "172.16.0.127", "10.10.4.37", "172.16.3.197", "10.10.4.52"];
const dstHostsPool = ["webserver2", "mailserver.a", "ftpserver01", "DESKTOP-BK73HFP", "FYODOR-L", "db-prod-02", "172.100.1.14", "dc01.corp"];
const originCountries = ["United States", "Netherlands", "Russia", "China", "Brazil", "Germany", "Canada", "France", "South Korea", "Japan", "United Kingdom"];
const impactedCountries = ["United Kingdom", "United States", "Hong Kong", "Germany", "Netherlands", "Thailand", "France", "Singapore"];
const techsPool = ["hids", "Network IDS", "o365", "Network Sensor", "bitdefender", "panw", "okta", "wazuhagent", "cloudtrail"];
const appsPool = TOP_APPLICATIONS.map((a) => a.name);
const logSourcesPool = TOP_LOG_SOURCES.map((l) => l.name);

const techniquePairs = [
  { sub: "Cloud Accounts", id: "T1078.004", tactic: "Initial Access", cls: "Access Granted" },
  { sub: "Malware", id: "T1204.002", tactic: "Execution", cls: "Malware" },
  { sub: "Spearphishing Link", id: "T1566.002", tactic: "Initial Access", cls: "Attack" },
  { sub: "Disable or Modify Tools", id: "T1562.001", tactic: "Defence Evasion", cls: "Attack" },
  { sub: "Web Shell", id: "T1505.003", tactic: "Persistence", cls: "Attack" },
  { sub: "Bypass User Account Control", id: "T1548.002", tactic: "Privilege Escalation", cls: "Suspicious Vulnerability" },
  { sub: "OS Credential Dumping", id: "T1003.001", tactic: "Credential Access", cls: "Attack" },
  { sub: "Active Scanning", id: "T1595", tactic: "Reconnaissance", cls: "Reconnaissance" },
  { sub: "PowerShell", id: "T1059.001", tactic: "Execution", cls: "Attack" },
  { sub: "Data Encrypted for Impact", id: "T1486", tactic: "Impact", cls: "Malware" },
  { sub: "Brute Force", id: "T1110", tactic: "Credential Access", cls: "Authentication Failure" },
  { sub: "Service Execution", id: "T1569.002", tactic: "Execution", cls: "Attack" },
];

export const INITIAL_ALERTS: AlertItem[] = (() => {
  const rand = mulberry32(20260);
  const list: AlertItem[] = [];
  const categories = ALL_ALERT_CATEGORIES;
  for (let i = 0; i < 156; i++) {
    const cat = categories[i];
    const tp = techniquePairs[i % techniquePairs.length];
    const sevRoll = rand();
    const severity: Severity =
      cat.sev >= 14 ? (sevRoll < 0.35 ? "Critical" : "High")
      : cat.sev >= 12 ? (sevRoll < 0.12 ? "Critical" : sevRoll < 0.6 ? "High" : "Medium")
      : cat.sev >= 9 ? (sevRoll < 0.4 ? "Medium" : sevRoll < 0.85 ? "Low" : "High")
      : sevRoll < 0.7 ? "Low" : "Medium";
    const statusRoll = rand();
    const status: AlertStatus =
      statusRoll < 0.44 ? "Open" : statusRoll < 0.7 ? "In Progress" : statusRoll < 0.85 ? "Escalated" : "Closed";
    const minsAgo = Math.round(2 + rand() * 540);
    const dt = new Date(Date.UTC(2026, 2, 31, 12, 30) - minsAgo * 60000);
    const hh = String(dt.getUTCHours()).padStart(2, "0");
    const mm = String(dt.getUTCMinutes()).padStart(2, "0");
    const srcHost = srcHostsPool[i % srcHostsPool.length];
    const user = usersPool[(i * 3) % usersPool.length];
    const srcIp = i % 4 === 0 ? srcHost : `${rand() < 0.5 ? "185.192" : rand() < 0.5 ? "34.215" : "172.16"}.${Math.floor(rand() * 250)}.${Math.floor(rand() * 254) + 1}`;
    list.push({
      id: `AL-${4820 - i}`,
      name: cat.name,
      severity,
      status,
      category: cat.name,
      classification: tp.cls,
      srcHost,
      dstHost: dstHostsPool[i % dstHostsPool.length],
      user,
      srcIp,
      countryOrigin: originCountries[i % originCountries.length],
      countryImpacted: impactedCountries[i % impactedCountries.length],
      technique: tp.sub,
      tactic: tp.tactic,
      tenant: tenants[i % tenants.length],
      tech: techsPool[i % techsPool.length],
      logSource: logSourcesPool[i % logSourcesPool.length],
      application: appsPool[i % appsPool.length],
      time: `${hh}:${mm}`,
      minutesAgo: minsAgo,
      riskScore: cat.sev * 100 + Math.round(rand() * 160),
      assignee: status === "Open" ? "Unassigned" : assignees[1 + (i % (assignees.length - 1))],
      indicator: i % 3 === 0 ? "185.192.69.97" : i % 3 === 1 ? "powershell.exe -enc SQBFAFgA" : srcIp,
      mitreId: tp.id,
      description: `${cat.name} triggered on ${srcHost} for account ${user}. Correlated activity mapped to MITRE ATT&CK ${tp.id} (${tp.sub}) under tactic ${tp.tactic}.`,
      commandLine:
        i % 4 === 0
          ? `powershell.exe -NoP -NonI -W Hidden -enc SQBFAFgAKABO... (${srcHost})`
          : i % 4 === 1
          ? `rundll32.exe shell32.dll,ShellExec_RunDLL ${srcIp}:8080/update`
          : i % 4 === 2
          ? `net group "Domain Admins" ${user} /add /domain`
          : `wmic /node:${srcIp} process call create "cmd.exe /c whoami"`,
    });
  }
  // Guarantee strong representative presence for filtered views
  list[0] = { ...list[0], name: "O365 Impossible Travel", category: "O365 Impossible Travel", severity: "High", status: "Open", tenant: "KOL" };
  list[1] = { ...list[1], name: "Windows Defender Actions", category: "Windows Defender Actions", severity: "Critical", status: "Open", tenant: "KOL" };
  return list;
})();

export interface LogLine {
  id: string;
  time: string;
  logSource: string;
  host: string;
  user: string;
  srcIp: string;
  classification: string;
  action: string;
  status: string;
  message: string;
  technique: string;
  severity: Severity;
}

export const LOG_DATASET: LogLine[] = (() => {
  const rand = mulberry32(777);
  const actions = [
    { cls: "Reconnaissance", action: "Port scan detected", msg: "Inbound SYN sweep on ports 22,135,139,445,3389 from external source", app: "DNS - Domain Name System" },
    { cls: "Access Granted", action: "Logon Type 10", msg: "Successful RemoteInteractive logon via RDP session established", app: "Microsoft Directory Services" },
    { cls: "Authentication Failure", action: "Logon Type 3 failure", msg: "Unknown user name or bad password (0xC000006D)", app: "LDAP - Lightweight Directory Access Protocol" },
    { cls: "Malware", action: "Signature blocked", msg: "Trojan:Script/EncodedPS.A quarantined by endpoint protection", app: "End Point Mapper" },
    { cls: "Attack", action: "Encoded command", msg: "PowerShell spawned with -EncodedCommand and bypass policy flags", app: "IMAP - Internet Message Access Protocol" },
    { cls: "Access Failure", action: "Access denied", msg: "Handle to sensitive share \\\\fs01\\finance denied (0xC0000022)", app: "End Point Mapper" },
    { cls: "Account Created", action: "User created", msg: "Security-enabled account provisioned in OU=ServiceAccounts", app: "LDAP - Lightweight Directory Access Protocol" },
    { cls: "Denial of Service", action: "Rate limit exceeded", msg: "UDP flood threshold exceeded — upstream rate limiting engaged", app: "DNS - Domain Name System" },
  ];
  return Array.from({ length: 180 }, (_, i) => {
    const a = actions[i % actions.length];
    const mins = Math.floor(i * 2.6);
    const dt = new Date(Date.UTC(2026, 2, 31, 12, 30) - mins * 60000);
    const hh = String(dt.getUTCHours()).padStart(2, "0");
    const mm = String(dt.getUTCMinutes()).padStart(2, "0");
    const ss = String(Math.floor(rand() * 60)).padStart(2, "0");
    const user = usersPool[i % usersPool.length];
    const host = srcHostsPool[(i * 5) % srcHostsPool.length];
    const ip = `${rand() < 0.5 ? "185.192" : rand() < 0.5 ? "192.168" : "10.10"}.${Math.floor(rand() * 200)}.${Math.floor(rand() * 250) + 1}`;
    return {
      id: `LOG-${90000 + i}`,
      time: `Mar 31 ${hh}:${mm}:${ss}`,
      logSource: logSourcesPool[i % logSourcesPool.length],
      host,
      user,
      srcIp: ip,
      classification: a.cls,
      action: a.action,
      status: a.cls.includes("Failure") ? "Failure" : i % 5 === 0 ? "Blocked" : "Success",
      message: a.msg,
      technique: techniquePairs[i % techniquePairs.length].sub,
      severity: a.cls === "Malware" || a.cls === "Attack" ? "High" : a.cls === "Reconnaissance" ? "Medium" : "Low",
    };
  });
})();

/* Cases, tasks, MITRE matrix, map coordinates */
export interface CaseItem {
  id: string;
  title: string;
  status: "New" | "In Progress" | "On Hold" | "Resolved";
  priority: "Critical" | "High" | "Medium" | "Low";
  owner: string;
  created: string;
  evidence: string[];
  notes: string;
}

export const INITIAL_CASES: CaseItem[] = [
  {
    id: "CASE-0481",
    title: "Suspicious PowerShell Execution & Outbound Beaconing",
    status: "In Progress",
    priority: "High",
    owner: "j.morales",
    created: "Mar 31 09:12",
    evidence: ["fyodor@splunkshirtcompany.com", "172.16.0.127", "185.192.69.97"],
    notes: "EDR flagged encoded PowerShell on FYODOR-L followed by HTTPS beacons every 60s. Awaiting memory capture.",
  },
  {
    id: "CASE-0480",
    title: "Impossible Travel — O365 Admin Account Compromise",
    status: "New",
    priority: "Critical",
    owner: "Unassigned",
    created: "Mar 31 08:45",
    evidence: ["administrator", "O365 Impossible Travel"],
    notes: "Logins from US and NL within 14 minutes for privileged admin identity.",
  },
  {
    id: "CASE-0479",
    title: "Phishing Campaign Targeting Finance Department",
    status: "In Progress",
    priority: "Medium",
    owner: "a.oconnor",
    created: "Mar 31 07:20",
    evidence: ["T1566.002 - Phishing Link", "Marcus Burnett"],
    notes: "18 recipients received lookalike DocuSign lure. Mail gateway quarantine applied to 15/18.",
  },
  {
    id: "CASE-0477",
    title: "External Reconnaissance Sweep Across DMZ Range",
    status: "Resolved",
    priority: "Low",
    owner: "r.tanaka",
    created: "Mar 30 22:10",
    evidence: ["10.10.4.18", "Reconnaissance"],
    notes: "Confirmed internet background radiation; perimeter ACL hardened for /24 source.",
  },
];

export const INITIAL_TASKS = [
  { id: "T-1", text: "Acquire memory image from FYODOR-L.splunkshirtcompany.com", done: false, owner: "j.morales" },
  { id: "T-2", text: "Reset credentials for O365 admin identity & revoke sessions", done: false, owner: "a.oconnor" },
  { id: "T-3", text: "Add 185.192.69.97 to perimeter firewall blocklist (24h watch)", done: true, owner: "r.tanaka" },
  { id: "T-4", text: "Review Syslog collector lag on EU-DMZ sensor", done: false, owner: "s.kowalski" },
];

export const MITRE_MATRIX = [
  { tactic: "Reconnaissance", id: "TA0043", techniques: [{ name: "Active Scanning", count: 214 }, { name: "Gather Victim Info", count: 63 }, { name: "Phishing for Info", count: 28 }] },
  { tactic: "Initial Access", id: "TA0001", techniques: [{ name: "Spearphishing Link", count: 96 }, { name: "Valid Accounts", count: 82 }, { name: "External Remote Svcs", count: 41 }] },
  { tactic: "Execution", id: "TA0002", techniques: [{ name: "PowerShell", count: 118 }, { name: "User Execution", count: 52 }, { name: "Cmd / Shell", count: 67 }] },
  { tactic: "Persistence", id: "TA0003", techniques: [{ name: "Web Shell", count: 14 }, { name: "Account Manip.", count: 22 }, { name: "Scheduled Task", count: 19 }] },
  { tactic: "Privilege Escalation", id: "TA0004", techniques: [{ name: "Bypass UAC", count: 17 }, { name: "Exploitation", count: 9 }, { name: "Sudo Abuse", count: 24 }] },
  { tactic: "Defense Evasion", id: "TA0005", techniques: [{ name: "Modify Tools", count: 31 }, { name: "Obfuscation", count: 44 }, { name: "Masquerading", count: 12 }] },
  { tactic: "Credential Access", id: "TA0006", techniques: [{ name: "OS Cred Dumping", count: 23 }, { name: "Brute Force", count: 88 }, { name: "Kerberoasting", count: 11 }] },
  { tactic: "Discovery", id: "TA0007", techniques: [{ name: "Network Scan", count: 74 }, { name: "Account Discovery", count: 38 }, { name: "Sys Info", count: 46 }] },
  { tactic: "Lateral Movement", id: "TA0008", techniques: [{ name: "SMB Shares", count: 21 }, { name: "Pass the Hash", count: 6 }, { name: "Remote Services", count: 15 }] },
  { tactic: "Exfiltration", id: "TA0010", techniques: [{ name: "Over C2 Channel", count: 8 }, { name: "Over Web Service", count: 5 }, { name: "Archive Data", count: 19 }] },
  { tactic: "Command & Control", id: "TA0011", techniques: [{ name: "App Layer Proto", count: 37 }, { name: "Proxy / Beacon", count: 26 }, { name: "Encrypted C2", count: 18 }] },
  { tactic: "Impact", id: "TA0040", techniques: [{ name: "Data Encrypted", count: 4 }, { name: "Service Stop", count: 9 }, { name: "Inhibit Recovery", count: 3 }] },
];

export const LOG_SOURCE_HEALTH = [
  { name: "Syslog - LogRhythm Syslog Generator", eps: "3.42k", status: "Healthy", lag: "0.4s", pct: 92, color: "#22c55e" },
  { name: "MS Windows Event Logging - Security", eps: "1.86k", status: "Healthy", lag: "1.1s", pct: 78, color: "#22c55e" },
  { name: "API - Okta Event", eps: "640", status: "Healthy", lag: "2.3s", pct: 56, color: "#22c55e" },
  { name: "API - AWS CloudTrail", eps: "420", status: "Healthy", lag: "4.8s", pct: 44, color: "#22c55e" },
  { name: "LogRhythm File Monitor (Windows)", eps: "95", status: "Degraded", lag: "48.2s", pct: 24, color: "#eab308" },
];

// Simplified continent outlines for SVG world map (lon/lat projected via simple equirectangular)
export const WORLD_LANDMASSES: string[] = [
  // North America
  "M152,58 L168,46 L196,38 L228,36 L256,44 L282,54 L296,72 L286,90 L272,104 L262,122 L250,134 L240,130 L230,118 L214,114 L198,106 L184,100 L170,92 L158,80 L148,68 Z",
  // Central America
  "M246,130 L262,134 L278,146 L290,154 L284,160 L270,150 L256,142 Z",
  // South America
  "M286,156 L308,162 L328,176 L334,192 L322,214 L308,238 L294,262 L282,278 L274,268 L276,246 L270,222 L264,200 L268,178 Z",
  // Greenland
  "M282,26 L312,20 L324,32 L310,46 L288,44 Z",
  // Europe
  "M424,62 L440,48 L464,44 L488,48 L506,56 L512,72 L498,84 L484,96 L470,102 L452,98 L438,94 L428,84 L418,74 Z",
  // UK & Ireland
  "M416,62 L422,56 L426,66 L422,76 L414,72 Z",
  "M406,66 L412,62 L414,70 L408,74 Z",
  // Scandinavia
  "M454,38 L472,22 L488,26 L492,42 L478,50 Z",
  // Africa
  "M420,104 L448,96 L482,100 L508,114 L520,136 L514,162 L502,186 L490,214 L478,224 L466,206 L456,180 L442,160 L426,142 L412,122 Z",
  // Asia
  "M508,52 L548,34 L596,28 L648,32 L694,44 L720,64 L712,86 L692,98 L674,116 L654,132 L640,148 L622,140 L608,120 L588,114 L570,106 L552,114 L534,104 L518,92 L512,72 Z",
  // SE Asia islands
  "M634,152 L656,154 L672,162 L658,166 Z M666,174 L686,178 L680,186 Z M684,156 L704,162 L700,172 Z",
  // Japan
  "M704,84 L712,72 L718,80 L710,98 Z",
  // India
  "M586,114 L610,118 L618,136 L602,158 L590,142 Z",
  // Australia
  "M676,212 L704,198 L734,204 L750,222 L742,246 L714,254 L690,246 L674,230 Z",
  // New Zealand
  "M766,258 L774,268 L768,276 L762,266 Z",
];
