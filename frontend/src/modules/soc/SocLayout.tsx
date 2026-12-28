import React from "react";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { Link, Outlet, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell, Check, ChevronDown, Clock, Download, HelpCircle, List, Maximize2, Minimize2, Pause, Play,
  Plus, RefreshCw, Search, Share2, SlidersHorizontal, User, X, LogOut, ShieldCheck,
} from "lucide-react";
import { AnalystDashboard } from "./views/AnalystDashboard";
import { RiskDashboard } from "./views/RiskDashboard";
import { MySocDashboard } from "./views/MySocDashboard";
import { DashboardCommonProps } from "./views/common";
import { BottomDock, CaseDrawer, InspectorDrawer, InspectorTarget } from "./components/Overlays";
import { ExportDashKey, ExportModal } from "./components/ExportModal";
import { Modal } from "./components/Panel";
import {
  AlertItem, AlertStatus, CaseItem, FilterChip, INITIAL_ALERTS, INITIAL_CASES,
  TOP_CLASSIFICATIONS, TOP_COMMON_EVENTS, TOP_COUNTRIES_ORIGIN, TOP_LOG_SOURCES,
} from "./data/socData";
import { useAuth } from "../../hooks/useAuth";
import { apiGet } from "../../lib/api";
import type { Health, Incident, SocSummary } from "../../lib/types";

type MainTab = "Dashboards" | "Alarms" | "Detections" | "Cases" | "Searches" | "Reports";

const DASH_INFO: Record<ExportDashKey, { label: string; selectorLabel: string; themeBg: string }> = {
  lr: { label: "Security: Analyst Dashboard", selectorLabel: "Security: Analyst Dash...", themeBg: "bg-[#0e1013]" },
  sp: { label: "Risk Analysis (Enterprise Security)", selectorLabel: "Risk Analysis", themeBg: "bg-[#1d1f22]" },
  td: { label: "My SOC – All Detections", selectorLabel: "My SOC - All Detections", themeBg: "bg-[#202329]" },
};

const INITIAL_INVESTIGATIONS = [
  { id: "INV-1042", name: "Phishing Campaign Cluster — Q2", objects: 34, owner: "j.morales" },
  { id: "INV-1038", name: "Domain Controller Kerberos Anomalies", objects: 12, owner: "r.tanaka" },
  { id: "INV-1031", name: "Cloud OAuth Token Theft Hunt", objects: 19, owner: "a.oconnor" },
];

const FILTER_CATALOG = [
  { field: "classification", label: "classification", values: TOP_CLASSIFICATIONS.map((d) => d.name) },
  { field: "commonEvent", label: "common_event", values: TOP_COMMON_EVENTS.slice(0, 8).map((d) => d.name) },
  { field: "countryOrigin", label: "country_origin", values: TOP_COUNTRIES_ORIGIN.map((d) => d.name) },
  { field: "logSource", label: "log_source_type", values: TOP_LOG_SOURCES.map((d) => d.name) },
  { field: "severity", label: "severity", values: ["Critical", "High", "Medium", "Low"] },
  { field: "status", label: "status", values: ["Open", "In Progress", "Escalated", "Closed"] },
  { field: "user", label: "user", values: ["(administrator)", "Marcus Burnett", "Alice Jones (alice.j)", "ELR User1 (ELR)", "svc-backup"] },
];

const TAB_PATH: Record<MainTab, string> = {
  Dashboards: "/",
  Alarms: "/alarms",
  Detections: "/detections",
  Cases: "/cases",
  Searches: "/searches",
  Reports: "/reports",
};

/** Modules « plateforme » (backend réel), options fusionnées par famille dans la barre d'outils SOC. */
const PLATFORM_GROUPS: ReadonlyArray<{ label: string; links: ReadonlyArray<{ to: string; label: string }> }> = [
  { label: "Conformité", links: [
    { to: "/compliance", label: "Posture CMMC 2.0" },
    { to: "/reports", label: "Rapports & OSCAL" },
  ] },
  { label: "Supervision", links: [
    { to: "/agents", label: "Agents (Wazuh)" },
    { to: "/traffic", label: "Trafic & webShark" },
    { to: "/dns", label: "DNS (Unbound)" },
  ] },
  { label: "Réponse", links: [
    { to: "/incidents", label: "Incidents" },
    { to: "/deploy", label: "Déploiement (DSC)" },
  ] },
  { label: "Système", links: [
    { to: "/ota", label: "OTA signée" },
    { to: "/admin-ai", label: "Assistant IA" },
  ] },
];

/** Liste plate (fil d'Ariane + détection de page plateforme). */
const PLATFORM_LINKS: ReadonlyArray<{ to: string; label: string }> = PLATFORM_GROUPS.flatMap((g) => [...g.links]);

interface SocContextValue {
  commonProps: DashboardCommonProps;
  alerts: AlertItem[];
  cases: CaseItem[];
  currentCaseId: string;
  onSelectCase: (id: string) => void;
  onCreateCase: (title: string, priority: CaseItem["priority"], notes: string) => void;
  onOpenCaseDrawer: () => void;
  onInspectAlert: (a: AlertItem) => void;
  onInspectEntity: (kind: "user" | "host" | "ip" | "technique" | "object", value: string) => void;
  onUpdateAlertStatus: (id: string, status: AlertStatus) => void;
  onBulkStatus: (ids: string[], status: AlertStatus) => void;
  addEvidence: (evidence: string) => void;
  notify: (msg: string) => void;
  searchQuery: string;
  /** Agrégats SOC temps réel (mode API) ; null en démo / avant chargement. */
  socSummary: SocSummary | null;
}

const SocCtx = createContext<SocContextValue | null>(null);

/** État partagé de la console SOC (alertes, cas, filtres) pour les routes filles. */
export function useSoc(): SocContextValue {
  const ctx = useContext(SocCtx);
  if (!ctx) throw new Error("useSoc doit être utilisé sous <SocLayout>");
  return ctx;
}

/** Incident API réel → alerte du workbench SOC (mode réel uniquement). */
function mapIncidentToAlert(i: Incident): AlertItem {
  const severity =
    i.severity === 'critical' ? 'Critical' : i.severity === 'high' ? 'High' : i.severity === 'medium' ? 'Medium' : 'Low';
  const status: AlertStatus =
    i.status === 'open' ? 'Open'
    : i.status === 'investigating' ? 'In Progress'
    : i.status === 'contained' ? 'Escalated'
    : 'Closed';
  const detected = new Date(i.detectedAt);
  return {
    id: i.id,
    name: i.title,
    severity,
    status,
    category: 'Incident API',
    classification: i.mitre[0] ?? 'Incident',
    srcHost: i.host ?? '—',
    dstHost: i.host ?? '—',
    user: i.owner ?? '—',
    srcIp: '—',
    countryOrigin: '—',
    countryImpacted: '—',
    technique: i.mitre[0] ?? '—',
    tactic: '—',
    tenant: 'SOC',
    tech: 'API',
    logSource: 'API Express',
    application: 'Incident',
    time: Number.isNaN(detected.getTime()) ? '--:--' : detected.toTimeString().slice(0, 5),
    minutesAgo: Math.max(0, Math.round((Date.now() - detected.getTime()) / 60000)),
    riskScore: severity === 'Critical' ? 95 : severity === 'High' ? 75 : severity === 'Medium' ? 50 : 25,
    assignee: i.owner ?? '',
    indicator: i.host ?? '—',
    description: i.summary ?? i.title,
    mitreId: i.mitre[0] ?? '—',
    commandLine: '',
  };
}

function BrandLogo() {
  return (
    <div className="flex shrink-0 items-center gap-2.5 pr-4 pl-3">
      <svg width="28" height="30" viewBox="0 0 32 34" fill="none" aria-hidden="true">
        <path d="M16 1.8L29.5 7.3V17.2C29.5 25.2 23.9 30.6 16 33C8.1 30.6 2.5 25.2 2.5 17.2V7.3L16 1.8Z" fill="#0b6ea8" stroke="#38bdf8" strokeWidth="1.4" />
        <circle cx="16" cy="11" r="2.4" fill="#e0f2fe" />
        <circle cx="10.5" cy="20" r="2.2" fill="#e0f2fe" />
        <circle cx="21.5" cy="20" r="2.2" fill="#e0f2fe" />
        <path d="M16 11L10.5 20M16 11L21.5 20M10.5 20H21.5" stroke="#e0f2fe" strokeWidth="1.6" strokeLinecap="round" />
      </svg>
      <div className="leading-none">
        <div className="text-[15.5px] font-bold tracking-tight text-white">Defense Ops</div>
        <div className="mt-1 text-[8.5px] font-semibold tracking-[0.3em] text-[#4fc3f7]">PLATFORM</div>
      </div>
    </div>
  );
}

export function SocLayout() {

  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const pathname = location.pathname;
  const mainTab: MainTab | "" =
    pathname === "/" ? "Dashboards"
    : pathname === "/detections" ? "Detections"
    : pathname === "/alarms" ? "Alarms"
    : pathname === "/cases" ? "Cases"
    : pathname === "/searches" ? "Searches"
    : pathname === "/reports" ? "Reports"
    : "";
  const goTab = useCallback((t: MainTab) => { navigate(TAB_PATH[t]); }, [navigate]);

  const { user, logout, demo } = useAuth();
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => apiGet<Health>("/health"),
    enabled: !demo,
    refetchInterval: 60_000,
    retry: false,
  });

  // Données réelles (mode API) : les incidents alimentent le workbench
  // Alarmes ; /soc/summary est exposé au contexte pour les vues.
  // En démo, le jeu du redesign est conservé tel quel.
  const [socSummary, setSocSummary] = useState<SocSummary | null>(null);
  useEffect(() => {
    if (demo) return;
    let cancelled = false;
    apiGet<{ items: Incident[] }>("/incidents?limit=100")
      .then((res) => {
        if (cancelled || !res.items?.length) return;
        setAlerts(res.items.map(mapIncidentToAlert));
      })
      .catch(() => undefined);
    apiGet<SocSummary>("/soc/summary")
      .then((res) => { if (!cancelled) setSocSummary(res); })
      .catch(() => undefined);
    return () => { cancelled = true; };
  }, [demo]);
  const dashParam = searchParams.get("dash");
  const activeDash: ExportDashKey =
    dashParam === "lr" || dashParam === "sp" || dashParam === "td"
      ? dashParam
      : (() => {
          const w = (window as unknown as { __DOP_INITIAL_DASH__?: string }).__DOP_INITIAL_DASH__;
          return w === "lr" || w === "sp" || w === "td" ? w : "lr";
        })();
  const setActiveDash = useCallback((k: ExportDashKey) => {
    setSearchParams((prev) => { const n = new URLSearchParams(prev); n.set("dash", k); return n; }, { replace: true });
  }, [setSearchParams]);
  const [activeCloneId, setActiveCloneId] = useState<string | null>(null);
  const [cloned, setCloned] = useState<{ id: string; label: string; base: ExportDashKey }[]>([]);
  const [timeframe, setTimeframe] = useState("Last 9h 5m");
  const [live, setLive] = useState(true);
  const [zenMode, setZenMode] = useState(false);
  const [filters, setFilters] = useState<FilterChip[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>(INITIAL_ALERTS);
  const [cases, setCases] = useState<CaseItem[]>(INITIAL_CASES);
  const [currentCaseId, setCurrentCaseId] = useState(INITIAL_CASES[0].id);
  const [caseDrawerOpen, setCaseDrawerOpen] = useState(false);
  const [inspectTarget, setInspectTarget] = useState<InspectorTarget | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [dashMenuOpen, setDashMenuOpen] = useState(false);
  const [timeMenuOpen, setTimeMenuOpen] = useState(false);

  const [investModalOpen, setInvestModalOpen] = useState(false);
  const [newInvName, setNewInvName] = useState("");
  const [investigation, setInvestigation] = useState<{ name: string; objects: string[]; count: number } | null>(null);
  const [investigationsList, setInvestigationsList] = useState(INITIAL_INVESTIGATIONS);
  const [searchQuery, setSearchQuery] = useState("");
  const [topSearch, setTopSearch] = useState("");
  const [refreshSpin, setRefreshSpin] = useState(false);
  const [dockForce, setDockForce] = useState<"LOGS" | "TASKS" | null>(null);
  const [toasts, setToasts] = useState<{ id: number; msg: string }[]>([]);

  const dashMenuRef = useRef<HTMLDivElement>(null);
  const platformMenuRef = useRef<HTMLElement>(null);
  const [openGroup, setOpenGroup] = useState<string | null>(null);
  const queryClient = useQueryClient();
  const timeMenuRef = useRef<HTMLDivElement>(null);

  const notify = useCallback((msg: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((t) => [...t.slice(-3), { id, msg }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3400);
  }, []);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (dashMenuRef.current && !dashMenuRef.current.contains(e.target as Node)) setDashMenuOpen(false);
      if (timeMenuRef.current && !timeMenuRef.current.contains(e.target as Node)) setTimeMenuOpen(false);
      if (platformMenuRef.current && !platformMenuRef.current.contains(e.target as Node)) setOpenGroup(null);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  }, [mainTab, activeDash, activeCloneId]);

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setZenMode(false);
        setDashMenuOpen(false);
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  const toggleFilter = useCallback((field: string, value: string, color?: string) => {
    if (!value) return;
    setFilters((prev) => {
      const exists = prev.some((f) => f.field === field && f.value === value);
      if (exists) return prev.filter((f) => !(f.field === field && f.value === value));
      return [...prev, { id: `${field}::${value}`, field, value, color }];
    });
  }, []);

  const setFieldFilter = useCallback((field: string, value: string, color?: string) => {
    setFilters((prev) => {
      const rest = prev.filter((f) => f.field !== field);
      if (!value) return rest;
      return [...rest, { id: `${field}::${value}`, field, value, color }];
    });
  }, []);

  const currentCase = useMemo(() => cases.find((c) => c.id === currentCaseId) || cases[0], [cases, currentCaseId]);

  const addEvidence = useCallback((ev: string) => {
    setCases((cs) => cs.map((c) => (c.id === currentCaseId ? { ...c, evidence: c.evidence.includes(ev) ? c.evidence : [...c.evidence, ev] } : c)));
    setInvestigation((inv) => {
      if (inv) {
        return { ...inv, objects: inv.objects.includes(ev) ? inv.objects : [...inv.objects, ev], count: inv.count + 1 };
      }
      return { name: `Investigation — ${currentCaseId}`, objects: [ev], count: 1 };
    });
    notify(`Added "${ev}" to Current Case & Investigation`);
  }, [currentCaseId, notify]);

  const createCase = useCallback((title: string, priority: CaseItem["priority"], notes: string) => {
    const id = `CASE-${String(482 + cases.length + Math.floor(Math.random() * 40)).padStart(4, "0")}`;
    const item: CaseItem = {
      id,
      title,
      status: "New",
      priority,
      owner: "me",
      created: "Mar 31 12:35",
      evidence: [],
      notes: notes || "Newly created from Defense Ops Platform.",
    };
    setCases((cs) => [item, ...cs]);
    setCurrentCaseId(id);
    notify(`Created ${id} and loaded as Current Case`);
  }, [cases.length, notify]);

  const onUpdateAlertStatus = useCallback((id: string, status: AlertStatus) => {
    setAlerts((arr) => arr.map((a) => (a.id === id ? { ...a, status } : a)));
  }, []);

  const onBulkStatus = useCallback((ids: string[], status: AlertStatus) => {
    const set = new Set(ids);
    setAlerts((arr) => arr.map((a) => (set.has(a.id) ? { ...a, status } : a)));
  }, []);

  const onInspectAlert = useCallback((a: AlertItem) => {
    setInspectTarget({ type: "alert", alert: a });
  }, []);

  const onInspectEntity = useCallback((kind: "user" | "host" | "ip" | "technique" | "object", value: string) => {
    setInspectTarget({ type: "entity", entityKind: kind, entityValue: value });
  }, []);

  const onShare = useCallback(() => {
    const txt = `Defense Ops Platform — ${mainTab === "Dashboards" ? DASH_INFO[activeDash].label : mainTab}${filters.length ? ` | Filters: ${filters.map((f) => `${f.field}=${f.value}`).join(", ")}` : ""} | Timeframe: ${timeframe}`;
    navigator.clipboard?.writeText(txt).catch(() => {});
    notify("Share summary copied to clipboard");
  }, [mainTab, activeDash, filters, timeframe, notify]);

  const onCloneDashboard = useCallback((name: string) => {
    const id = `clone-${Date.now()}`;
    setCloned((c) => [...c, { id, label: name, base: "td" }]);
    setActiveDash("td");
    setActiveCloneId(id);
    navigate("/");
    notify(`Cloned dashboard "${name}" added to dashboard selector`);
  }, [notify]);

  const doRefresh = () => {
    void queryClient.invalidateQueries();
    setRefreshSpin(true);
    setTimeout(() => {
      setRefreshSpin(false);
      notify(`Dashboard refreshed · Timeframe: ${timeframe}`);
    }, 650);
  };

  const freshInspectTarget = useMemo(() => {
    if (inspectTarget?.type === "alert" && inspectTarget.alert) {
      const found = alerts.find((a) => a.id === inspectTarget.alert!.id);
      return { ...inspectTarget, alert: found || inspectTarget.alert };
    }
    return inspectTarget;
  }, [inspectTarget, alerts]);

  const commonProps: DashboardCommonProps = {
    filters,
    onToggleFilter: toggleFilter,
    onSetFieldFilter: setFieldFilter,
    onClearFilters: () => setFilters([]),
    onTimeframeChange: setTimeframe,
    onUpdateAlertStatus,
    onBulkStatus,
    timeframe,
    live,
    alerts,
    onInspectAlert,
    onInspectEntity,
    onAddEvidence: addEvidence,
    onOpenCreateInvestigation: () => {
      setNewInvName("");
      setInvestModalOpen(true);
    },
    investigation,
    onCloseInvestigation: () => {
      setInvestigation(null);
      notify("Investigation closed");
    },
    onLoadInvestigationById: (id) => {
      const found = investigationsList.find((x) => x.id === id);
      if (!found) return;
      const objs =
        found.id === "INV-1042"
          ? ["fyodor@splunkshirtcompany.com", "T1566.002 - Phishing Link", "172.16.0.127"]
          : found.id === "INV-1038"
          ? ["FYODOR-L.splunkshirtcompany.com", "unknown"]
          : ["alice.j@splunkshirtcompany.com", "185.192.69.97"];
      setInvestigation({ name: found.name, objects: objs, count: found.objects });
      notify(`Loaded investigation: ${found.name}`);
    },
    investigationsList,
    onOpenLogs: () => setDockForce("LOGS"),
    notify,
    zenMode,
    onToggleZen: () => setZenMode((z) => !z),
    onShare,
    onCloneDashboard,
    onOpenReport: () => {
      navigate("/reports");
      notify("Reporting center opened");
    },
    onGoAlarms: () => navigate("/alarms"),
    onGoCases: () => navigate("/cases"),
    filterBarSlot: <div className="my-1"><FilterBarRow filters={filters} onToggleFilter={toggleFilter} onClear={() => setFilters([])} variant="td" /></div>,
  };

  const onDashboardsPage = mainTab === "Dashboards" || mainTab === "Detections";
  const effectiveDashKey: ExportDashKey = mainTab === "Detections" ? "td" : activeDash;
  const themeBg = onDashboardsPage ? DASH_INFO[effectiveDashKey].themeBg : "bg-[#0e1013]";

  const currentDashTitle =
    activeCloneId ? cloned.find((c) => c.id === activeCloneId)?.label || DASH_INFO[activeDash].label
    : mainTab === "Detections" ? "My SOC - All Detections"
    : mainTab === "Dashboards" ? DASH_INFO[activeDash].selectorLabel
    : mainTab;

  const handleExportDashDefault: ExportDashKey = onDashboardsPage ? effectiveDashKey : "lr";

  const CRUMB_LABELS: Record<string, string> = {
    "/compliance": "Conformité", "/incidents": "Incidents", "/agents": "Agents",
    "/deploy": "Déploiement", "/traffic": "Trafic", "/dns": "DNS", "/ota": "OTA",
    "/admin-ai": "Assistant IA", "/reports": "Reports",
  };
  const pageLabel =
    mainTab === "Searches" ? "Threat Hunt (Searches)"
    : mainTab || CRUMB_LABELS[pathname] || PLATFORM_LINKS.find((l) => pathname.startsWith(l.to + "/"))?.label || "";

  const isPlatformPage =
    pathname === "/reports" || PLATFORM_LINKS.some((l) => pathname === l.to || pathname.startsWith(l.to + "/"));

  const socValue: SocContextValue = {
    commonProps,
    alerts,
    cases,
    currentCaseId,
    onSelectCase: setCurrentCaseId,
    onCreateCase: createCase,
    onOpenCaseDrawer: () => setCaseDrawerOpen(true),
    onInspectAlert,
    onInspectEntity,
    onUpdateAlertStatus,
    onBulkStatus,
    addEvidence,
    notify,
    searchQuery,
    socSummary,
  };

  return (
    <SocCtx.Provider value={socValue}>
    <div className="min-h-screen bg-[#0e1013] text-[#d5dbe3]">
      {/* ===== TOP PRIMARY NAV (LogRhythm style adapted to Defense Ops Platform) ===== */}
      {!zenMode && (
        <header className="sticky top-0 z-[90] bg-[#24272d] shadow-[0_1px_0_#14161a]">
          <div className="flex h-[46px] items-stretch">
            <BrandLogo />
            <nav className="flex items-stretch overflow-x-auto">
              {(["Dashboards", "Alarms", "Detections", "Cases", "Searches", "Reports"] as MainTab[]).map((t) => {
                const active = mainTab === t;
                return (
                  <button
                    key={t}
                    onClick={() => {
                      goTab(t);
                      if (t === "Dashboards") {
                        if (activeDash === "td") setActiveDash("lr");
                        setActiveCloneId(null);
                      }
                    }}
                    className={`relative flex shrink-0 items-center px-3.5 text-[13px] transition-colors xl:px-4 ${
                      active
                        ? "rounded-t-[4px] bg-[#3e434c] font-medium text-white shadow-[inset_0_2px_0_#38bdf8]"
                        : "border-r border-[#1d1f24] text-[#e2e6ec] hover:bg-[#32363e]"
                    } ${t === "Dashboards" ? "rounded-none" : ""}`}
                    style={t === "Dashboards" && active ? { borderTopLeftRadius: 4 } : undefined}
                  >
                    {t}
                  </button>
                );
              })}
            </nav>

            <div className="ml-auto flex items-center gap-2.5 pr-3.5">
              {demo ? (
                <span className="hidden items-center rounded-full border border-amber-400/40 bg-amber-400/10 px-2 py-0.5 text-[10px] font-medium text-amber-300 xl:inline-flex">mode démo — lecture seule</span>
              ) : health.data ? (
                <span className={`hidden items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium xl:inline-flex ${health.data.status === "ok" ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-300" : "border-red-400/40 bg-red-400/10 text-red-300"}`}>
                  <ShieldCheck size={11} /> API v{health.data.version} · audit {health.data.auditChain.valid ? "intègre" : "ROMPU"} · {health.data.dryRun ? "dry-run" : "armé"}
                </span>
              ) : (
                <span className="hidden items-center rounded-full border border-red-400/40 bg-red-400/10 px-2 py-0.5 text-[10px] font-medium text-red-300 xl:inline-flex">API injoignable</span>
              )}
              <div className="hidden items-center md:flex">
                <div className="relative">
                  <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[#9aa5b4]" />
                  <input
                    value={topSearch}
                    onChange={(e) => setTopSearch(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && topSearch.trim()) {
                        setSearchQuery(topSearch.trim());
                        navigate("/searches");
                        notify(`Running threat hunt for "${topSearch.trim()}"`);
                      }
                    }}
                    placeholder="Search..."
                    className="h-[29px] w-[120px] rounded-[4px] border border-[#484e5a] bg-[#333841] pl-7 pr-2 text-[12px] text-white placeholder-[#b2bac6] outline-none transition-all focus:w-[200px] focus:border-[#38bdf8]"
                  />
                </div>
              </div>

              <div className="relative">
                <button
                  onClick={() => setSettingsOpen(!settingsOpen)}
                  className="flex h-8 w-8 items-center justify-center rounded text-[#d5dce6] hover:bg-[#363b44]"
                  title="Display & live settings"
                >
                  <SlidersHorizontal size={15} />
                </button>
                {settingsOpen && (
                  <div className="absolute right-0 top-full z-50 mt-2 w-[235px] rounded border border-[#3b4350] bg-[#181d25] p-2 shadow-2xl">
                    <button onClick={() => setLive(!live)} className="flex w-full items-center justify-between rounded px-2.5 py-2 text-left text-[12px] text-[#dbe4ef] hover:bg-[#242c38]">
                      <span>Live Data Feed</span>
                      <span className={`h-3.5 w-6 rounded-full p-0.5 transition-colors ${live ? "bg-sky-500" : "bg-[#444]"}`}>
                        <span className={`block h-2.5 w-2.5 rounded-full bg-white transition-transform ${live ? "translate-x-2.5" : ""}`} />
                      </span>
                    </button>
                    <button onClick={() => { setSettingsOpen(false); setFilters([]); notify("All cross-filters cleared"); }} className="w-full rounded px-2.5 py-2 text-left text-[12px] text-[#dbe4ef] hover:bg-[#242c38]">
                      Clear all dashboard filters
                    </button>
                    <button onClick={() => { setSettingsOpen(false); setHelpOpen(true); }} className="w-full rounded px-2.5 py-2 text-left text-[12px] text-[#dbe4ef] hover:bg-[#242c38]">
                      Keyboard shortcuts & guide
                    </button>
                  </div>
                )}
              </div>

              <div className="relative">
                <button onClick={() => setProfileOpen(!profileOpen)} className="relative flex h-8 w-8 items-center justify-center rounded hover:bg-[#363b44]" title="Analyst profile & notifications">
                  <User size={17} className="text-[#e4eaf2]" />
                  <span className="absolute right-1 top-0.5 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-emerald-500 text-[8px] font-bold text-black ring-2 ring-[#24272d]">1</span>
                </button>
                {profileOpen && (
                  <div className="absolute right-0 top-full z-50 mt-2 w-[250px] rounded border border-[#3b4350] bg-[#181d25] p-3 shadow-2xl">
                    <div className="flex items-center gap-2 border-b border-[#28313d] pb-2.5">
                      <div className="flex h-8 w-8 items-center justify-center rounded-full bg-[#1e4976] text-[12px] font-bold text-sky-200">
                        {(user?.displayName ?? user?.email ?? "SO").split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((p) => p[0]?.toUpperCase()).join("") || "SO"}
                      </div>
                      <div>
                        <div className="text-[12.5px] font-semibold text-white">{user?.displayName ?? "SOC Analyst"}</div>
                        <div className="text-[10.5px] text-emerald-400">● {demo ? "Mode démonstration" : `${user?.role ?? ""}${user?.mfaEnabled ? " · MFA" : ""}`} · {user?.email ?? "SOC-East"}</div>
                      </div>
                    </div>
                    <button onClick={() => { setProfileOpen(false); navigate("/alarms"); }} className="mt-2 flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[11.5px] text-[#d2dce8] hover:bg-[#242d3b]">
                      <Bell size={12} /> 1 new Critical escalation awaiting review
                    </button>
                    <button onClick={() => { setProfileOpen(false); setExportOpen(true); }} className="mt-1 flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[11.5px] text-[#d2dce8] hover:bg-[#242d3b]">
                      <Download size={12} /> Export platform as HTML
                    </button>
                    <button onClick={() => { setProfileOpen(false); navigate("/compliance"); }} className="mt-1 flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[11.5px] text-[#d2dce8] hover:bg-[#242d3b]">
                      <ShieldCheck size={12} /> Conformité CMMC 2.0 (posture)
                    </button>
                    <button onClick={() => { setProfileOpen(false); void logout(); }} className="mt-1 flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[11.5px] text-[#d2dce8] hover:bg-[#242d3b]">
                      <LogOut size={12} /> Se déconnecter
                    </button>
                  </div>
                )}
              </div>

              <button
                onClick={() => setHelpOpen(true)}
                className="flex h-8 w-8 items-center justify-center rounded hover:bg-[#363b44]"
                title="Help & user guide"
              >
                <HelpCircle size={16} className="text-[#e4eaf2]" />
              </button>
            </div>
          </div>

          {/* ===== SECOND TOOLBAR (Live Data + Dashboard selector + actions) ===== */}
          <div className={`flex h-[38px] flex-wrap items-center justify-between gap-2 border-t border-[#1a1c20] px-3 ${themeBg}`}>
            <div className="flex items-center gap-3 text-[12px]">
              {onDashboardsPage ? (
                <>
                  <button onClick={() => setLive(!live)} className="flex items-center gap-1.5 text-[#d9e2ee]" title="Toggle live data">
                    <span className={`h-2.5 w-2.5 rounded-full ${live ? "live-dot bg-[#2ea8ff] shadow-[0_0_8px_#2ea8ff]" : "bg-[#55606e]"}`} />
                    <span className="font-medium">Live Data</span>
                  </button>
                  <button onClick={() => setLive(!live)} className="text-[#9aa6b5] hover:text-white" title={live ? "Pause live updates" : "Resume live updates"}>
                    {live ? <Pause size={14} /> : <Play size={14} />}
                  </button>
                  <div className="relative" ref={timeMenuRef}>
                    <button onClick={() => setTimeMenuOpen(!timeMenuOpen)} className="flex items-center gap-1.5 rounded px-1.5 py-1 text-[#aeb9c8] hover:bg-[#232830] hover:text-white">
                      <Clock size={14} />
                      <span className="hidden text-[11px] text-[#8e9bad] sm:inline">{timeframe}</span>
                      <ChevronDown size={10} />
                    </button>
                    {timeMenuOpen && (
                      <div className="absolute left-0 top-full z-50 mt-1 w-[170px] rounded border border-[#37404e] bg-[#181d25] py-1 shadow-2xl">
                        {["Last 9h 5m", "Last 1 day", "Last 24 hours", "Last 7 days", "Last 30 days"].map((tf) => (
                          <button
                            key={tf}
                            onClick={() => { setTimeframe(tf); setTimeMenuOpen(false); notify(`Global timeframe set to ${tf}`); }}
                            className={`flex w-full items-center justify-between px-3 py-1.5 text-left text-[11.5px] hover:bg-[#252d3a] ${timeframe === tf ? "text-[#6ec3ff]" : "text-[#d5dde8]"}`}
                          >
                            <span>{tf}</span>
                            {timeframe === tf && <Check size={12} />}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <span className="mx-0.5 h-4 w-px bg-[#2f3642]" />

                  {/* Dashboard selector */}
                  <div className="relative" ref={dashMenuRef}>
                    <button
                      onClick={() => setDashMenuOpen(!dashMenuOpen)}
                      className="flex items-center gap-2 rounded px-1.5 py-1 text-[#e5ebf3] hover:bg-[#232830]"
                    >
                      <List size={14} className="text-[#b7c4d4]" />
                      <span className="text-[12.5px] font-medium">{currentDashTitle}</span>
                      <ChevronDown size={12} className="text-[#8e9bad]" />
                    </button>
                    {dashMenuOpen && (
                      <div className="absolute left-0 top-full z-[130] mt-1.5 w-[310px] rounded border border-[#3a4556] bg-[#161c26] p-1.5 shadow-2xl">
                        <div className="px-2.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7d8da3]">Included Dashboards</div>
                        {(["lr", "sp", "td"] as ExportDashKey[]).map((k) => {
                          const sel = !activeCloneId && activeDash === k && mainTab === "Dashboards";
                          return (
                            <button
                              key={k}
                              onClick={() => {
                                setActiveDash(k);
                                setActiveCloneId(null);
                                navigate("/");
                                setDashMenuOpen(false);
                              }}
                              className={`flex w-full items-center justify-between rounded px-2.5 py-2 text-left text-[12px] ${sel ? "bg-[#1f3550] text-[#7cc4ff]" : "text-[#dbe4f0] hover:bg-[#222c3b]"}`}
                            >
                              <div>
                                <div className="font-medium">{DASH_INFO[k].label}</div>
                                <div className="text-[10px] text-[#8394ab]">
                                  {k === "lr" ? "LogRhythm Analyst UX — improved" : k === "sp" ? "Splunk ES Risk Analysis UX — improved" : "Analyst Console UX — improved"}
                                </div>
                              </div>
                              {sel && <Check size={13} />}
                            </button>
                          );
                        })}
                        {cloned.length > 0 && (
                          <>
                            <div className="mt-1 border-t border-[#273140] px-2.5 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[#7d8da3]">Cloned Dashboards</div>
                            {cloned.map((c) => (
                              <button
                                key={c.id}
                                onClick={() => {
                                  setActiveDash(c.base);
                                  setActiveCloneId(c.id);
                                  navigate("/");
                                  setDashMenuOpen(false);
                                }}
                                className={`flex w-full items-center justify-between rounded px-2.5 py-1.5 text-left text-[12px] ${activeCloneId === c.id ? "bg-[#1f3550] text-[#7cc4ff]" : "text-[#dbe4f0] hover:bg-[#222c3b]"}`}
                              >
                                {c.label}
                                {activeCloneId === c.id && <Check size={13} />}
                              </button>
                            ))}
                          </>
                        )}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="flex items-center gap-2 py-1">
                  <button onClick={() => { navigate("/"); setActiveCloneId(null); }} className="text-[#8ec2ff] hover:underline">← Back to Dashboards</button>
                  <span className="text-[#4b586b]">/</span>
                  <span className="font-medium text-white">{pageLabel}</span>
                </div>
              )}
            </div>

            <div className="flex items-center gap-2">
              <nav className="mr-1 hidden items-center gap-0.5 lg:flex" aria-label="Modules plateforme" ref={platformMenuRef}>
                {PLATFORM_GROUPS.map((g) => {
                  const groupActive = g.links.some((l) => pathname === l.to || pathname.startsWith(l.to + "/"));
                  const open = openGroup === g.label;
                  return (
                    <div key={g.label} className="relative">
                      <button
                        onClick={() => setOpenGroup(open ? null : g.label)}
                        aria-haspopup="menu"
                        aria-expanded={open}
                        className={`flex items-center gap-1 rounded px-1.5 py-1 text-[11px] transition-colors ${groupActive ? "bg-[#1f3550] text-[#7cc4ff]" : "text-[#9fb0c3] hover:bg-[#242b36] hover:text-white"}`}
                      >
                        {g.label}
                        <ChevronDown size={10} className={open ? "rotate-180 transition-transform" : "transition-transform"} />
                      </button>
                      {open && (
                        <div className="absolute right-0 top-full z-[130] mt-1.5 w-[215px] rounded border border-[#3a4556] bg-[#161c26] p-1.5 shadow-2xl" role="menu">
                          <div className="px-2.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#7d8da3]">{g.label}</div>
                          {g.links.map((l) => {
                            const linkActive = pathname === l.to || pathname.startsWith(l.to + "/");
                            return (
                              <Link
                                key={l.to}
                                to={l.to}
                                onClick={() => setOpenGroup(null)}
                                className={`flex w-full items-center justify-between rounded px-2.5 py-1.5 text-left text-[12px] ${linkActive ? "bg-[#1f3550] text-[#7cc4ff]" : "text-[#dbe4f0] hover:bg-[#222c3b]"}`}
                                role="menuitem"
                              >
                                {l.label}
                                {linkActive && <Check size={12} />}
                              </Link>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </nav>
              <button onClick={doRefresh} className="rounded p-1.5 text-[#b4c0d0] hover:bg-[#242b36] hover:text-white" title="Refresh dashboard">
                <RefreshCw size={14} className={refreshSpin ? "spin-once" : ""} />
              </button>
              <button onClick={() => setZenMode(!zenMode)} className="rounded p-1.5 text-[#b4c0d0] hover:bg-[#242b36] hover:text-white" title="Full screen (Zen mode)">
                <Maximize2 size={14} />
              </button>
              <button onClick={onShare} className="hidden rounded p-1.5 text-[#b4c0d0] hover:bg-[#242b36] hover:text-white sm:block" title="Share summary">
                <Share2 size={14} />
              </button>
              {/* Prominent Export HTML button */}
              <button
                onClick={() => setExportOpen(true)}
                className="ml-1 flex items-center gap-1.5 rounded-[3px] bg-[#0284c7] px-3 py-1.5 text-[11.5px] font-semibold text-white shadow-sm transition-colors hover:bg-[#0ea5e9]"
                title="Export entire Defense Ops Platform as standalone HTML (or .txt)"
              >
                <Download size={13} /> Export HTML
              </button>
            </div>
          </div>
        </header>
      )}

      {/* Zen mode floating exit button */}
      {zenMode && (
        <div className="no-print fixed top-3 right-4 z-[180] flex items-center gap-2">
          <button onClick={() => setZenMode(false)} className="flex items-center gap-1.5 rounded border border-[#3b4c63] bg-[#121923]/95 px-3 py-1.5 text-[11.5px] text-[#cde4ff] shadow-xl hover:bg-[#1d2a3d]">
            <Minimize2 size={13} /> Exit Full Screen
          </button>
        </div>
      )}

      {/* ===== FILTER BAR (+ Add filter) on dashboards ===== */}
      {onDashboardsPage && !zenMode && (effectiveDashKey === "lr" || (effectiveDashKey === "sp" && filters.length > 0)) && (
        <div className={`px-4 pt-2 pb-0 sm:px-5 ${effectiveDashKey === "sp" ? "bg-[#1d1f22]" : "bg-[#0e1013]"}`}>
          <FilterBarRow filters={filters} onToggleFilter={toggleFilter} onClear={() => setFilters([])} variant={effectiveDashKey} />
        </div>
      )}



      {/* ===== MAIN CONTENT VIEWS (dashboards intégrés ; le reste via Outlet) ===== */}
      <main>
        {onDashboardsPage ? (
          <>
            {effectiveDashKey === "lr" && <AnalystDashboard {...commonProps} />}
            {effectiveDashKey === "sp" && <RiskDashboard {...commonProps} />}
            {effectiveDashKey === "td" && <MySocDashboard {...commonProps} />}
          </>
        ) : isPlatformPage ? (
          <div className="mx-auto w-full max-w-[1440px] space-y-5 p-5 pb-28">
            <Outlet />
          </div>
        ) : (
          <Outlet />
        )}
      </main>

      {/* ===== SIDE RAILS & DRAWERS ===== */}
      {!zenMode && (
        <>
          <CaseDrawer
            open={caseDrawerOpen}
            onClose={() => setCaseDrawerOpen((v) => !v)}
            cases={cases}
            currentCase={currentCase}
            onSelectCase={setCurrentCaseId}
            onCreateCase={createCase}
            onUpdateCase={(updated) => setCases((cs) => cs.map((c) => (c.id === updated.id ? updated : c)))}
            notify={notify}
          />
          <InspectorDrawer
            target={freshInspectTarget}
            onClose={() => setInspectTarget(null)}
            onOpenInspector={() => {
              const first = alerts.find((a) => a.severity === "Critical" && a.status === "Open") || alerts[0];
              setInspectTarget({ type: "alert", alert: first });
            }}
            onSelectAlert={onInspectAlert}
            alerts={alerts}
            onAddEvidence={addEvidence}
            onOpenCase={() => setCaseDrawerOpen(true)}
            onUpdateAlertStatus={onUpdateAlertStatus}
            onFilter={toggleFilter}
            notify={notify}
          />
        </>
      )}

      <BottomDock live={live && !zenMode} forceTab={dockForce} onForceConsumed={() => setDockForce(null)} />

      {/* ===== MODALS ===== */}
      <ExportModal open={exportOpen} onClose={() => setExportOpen(false)} initialDefault={handleExportDashDefault} notify={notify} />

      <Modal open={investModalOpen} onClose={() => setInvestModalOpen(false)} title="Create Investigation" subtitle="Group risk objects, threat indicators and notable events into an active investigation." width={480}>
        <label className="mb-1.5 block text-[11.5px] font-medium text-[#b8c4d4]">Investigation Name</label>
        <input
          value={newInvName}
          onChange={(e) => setNewInvName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              const name = newInvName.trim() || `Investigation ${investigationsList.length + 1}`;
              const objs = currentCase.evidence.slice(0, 3);
              const inv = { name, objects: objs.length ? objs : ["fyodor@splunkshirtcompany.com"], count: objs.length || 1 };
              setInvestigation(inv);
              setInvestigationsList((l) => [{ id: `INV-${1050 + l.length}`, name, objects: inv.objects.length, owner: "me" }, ...l]);
              setInvestModalOpen(false);
              notify(`Investigation "${name}" is now loaded`);
            }
          }}
          placeholder="e.g. FYODOR PowerShell & Outbound Traffic Hunt"
          className="mb-4 h-10 w-full rounded border border-[#334155] bg-[#0d131c] px-3 text-[13px] text-white outline-none focus:border-[#a855f7]"
        />
        <div className="flex justify-end gap-2">
          <button onClick={() => setInvestModalOpen(false)} className="rounded border border-[#334155] px-3 py-1.5 text-[12px] text-[#b8c4d4] hover:bg-[#222b39]">Cancel</button>
          <button
            onClick={() => {
              const name = newInvName.trim() || `Investigation ${investigationsList.length + 1}`;
              const objs = currentCase.evidence.slice(0, 3);
              const inv = { name, objects: objs.length ? objs : ["fyodor@splunkshirtcompany.com"], count: objs.length || 1 };
              setInvestigation(inv);
              setInvestigationsList((l) => [{ id: `INV-${1050 + l.length}`, name, objects: inv.objects.length, owner: "me" }, ...l]);
              setInvestModalOpen(false);
              notify(`Investigation "${name}" is now loaded`);
            }}
            className="rounded bg-[#7c3aed] px-4 py-1.5 text-[12px] font-semibold text-white hover:bg-[#8b5cf6]"
          >
            Create & Load
          </button>
        </div>
      </Modal>

      <Modal open={helpOpen} onClose={() => setHelpOpen(false)} title="Defense Ops Platform — Quick Guide" subtitle="Unified Security Operations & Risk Analytics Platform" width={580}>
        <div className="space-y-3 text-[12px] leading-relaxed text-[#c6d1df]">
          <div className="rounded border border-[#283546] bg-[#121b28] p-3">
            <b className="text-white">Three flagship dashboards included:</b>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#aebdd0]">
              <li><b className="text-[#8ec2ff]">Security: Analyst Dashboard</b> — LogRhythm-style UX upgraded with SLA KPIs, Active Alarms Queue, Live Threat Map, MITRE Coverage and Log Source Health.</li>
              <li><b className="text-[#d3b3ff]">Risk Analysis</b> — Splunk ES Risk UX with exact risk score heatmap tables, annotation pies, dual-axis chart and working Investigation bar.</li>
              <li><b className="text-[#9cc8ff]">My SOC – All Detections</b> — Analyst Console layout with working filters, 13-page category table, Technique/Sub-Technique/MSP chart tabs, Edit mode and triage queue.</li>
            </ul>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded border border-[#26303e] p-2.5">
              <b className="text-white">Cross-filter anything</b>
              <p className="mt-0.5 text-[11px] text-[#9aa8ba]">Click chart slices, bars or funnel icons to add filter chips and highlight related data.</p>
            </div>
            <div className="rounded border border-[#26303e] p-2.5">
              <b className="text-white">Investigate & Respond</b>
              <p className="mt-0.5 text-[11px] text-[#9aa8ba]">Click alert rows or blue entities to open the Inspector. Pin evidence to Current Case on the left.</p>
            </div>
            <div className="rounded border border-[#26303e] p-2.5">
              <b className="text-white">LOGS & TASKS Dock</b>
              <p className="mt-0.5 text-[11px] text-[#9aa8ba]">Use the tabs at the bottom center to stream raw logs or manage response tasks.</p>
            </div>
            <div className="rounded border border-[#26303e] p-2.5">
              <b className="text-white">Esc Key</b>
              <p className="mt-0.5 text-[11px] text-[#9aa8ba]">Press Esc to exit Full Screen (Zen) mode or close popovers.</p>
            </div>
          </div>
          <button onClick={() => { setHelpOpen(false); setExportOpen(true); }} className="flex w-full items-center justify-center gap-2 rounded bg-[#0284c7] py-2.5 text-[12.5px] font-semibold text-white hover:bg-[#0ea5e9]">
            <Download size={15} /> Export Platform to HTML Now
          </button>
        </div>
      </Modal>

      {/* Toasts */}
      <div data-export-strip className="pointer-events-none fixed bottom-12 right-4 z-[300] flex flex-col items-end gap-2">
        {toasts.map((t) => (
          <div key={t.id} className="toast-in pointer-events-auto flex max-w-[360px] items-center gap-2 rounded-[3px] border border-[#38536e] bg-[#122030]/96 px-3.5 py-2.5 text-[12px] text-[#dff0ff] shadow-2xl backdrop-blur">
            <Check size={14} className="shrink-0 text-emerald-400" />
            <span className="leading-snug">{t.msg}</span>
          </div>
        ))}
      </div>
    </div>
    </SocCtx.Provider>
  );
}

function FilterBarRow({
  filters,
  onToggleFilter,
  onClear,
  variant,
}: {
  filters: FilterChip[];
  onToggleFilter: (field: string, value: string, color?: string) => void;
  onClear: () => void;
  variant: "lr" | "sp" | "td";
}) {
  const [open, setOpen] = React.useState(false);
  const [field, setField] = React.useState(FILTER_CATALOG[0].field);
  const ref = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);

  return (
    <div className="flex flex-wrap items-center gap-2 py-0.5">
      <div className="relative" ref={ref}>
        <button
          onClick={() => setOpen(!open)}
          className={"flex items-center gap-1 rounded-[2px] px-1 py-0.5 text-[11.5px] font-medium transition-colors " + (
            variant === "td" ? "text-[#5ea5e8] hover:bg-[#293342]" : variant === "sp" ? "text-[#b58cff] hover:bg-[#2c263d]" : "text-[#7cc4ff] hover:bg-[#172332]"
          )}
        >
          <Plus size={13} /> Add filter
        </button>
        {open && (
          <div className="absolute left-0 top-full z-[190] mt-1.5 flex w-[430px] max-w-[92vw] overflow-hidden rounded border border-[#3a4658] bg-[#141b25] shadow-2xl">
            <div className="w-[168px] shrink-0 border-r border-[#283344] bg-[#111720] py-1.5">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#7b8da4]">Field</div>
              {FILTER_CATALOG.map((f) => (
                <button
                  key={f.field}
                  onMouseEnter={() => setField(f.field)}
                  onClick={() => setField(f.field)}
                  className={"block w-full px-3 py-1.5 text-left font-mono text-[11px] " + (field === f.field ? "bg-[#1d3049] text-[#8fd0ff]" : "text-[#c4d0df]")}
                >
                  {f.label}
                </button>
              ))}
            </div>
            <div className="max-h-[260px] flex-1 overflow-y-auto py-1.5">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#7b8da4]">Value</div>
              {(FILTER_CATALOG.find((f) => f.field === field) || FILTER_CATALOG[0]).values.map((val) => {
                const on = filters.some((f) => f.field === field && f.value === val);
                return (
                  <button
                    key={val}
                    onClick={() => onToggleFilter(field, val)}
                    className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[11.5px] text-[#dce6f2] hover:bg-[#213149]"
                  >
                    <span className="truncate">{val}</span>
                    {on && <Check size={12} className="text-[#38bdf8]" />}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
      {filters.map((f) => (
        <span
          key={f.id}
          className={"inline-flex items-center gap-1.5 rounded-[3px] border px-2 py-0.5 text-[11px] " + (
            variant === "sp" ? "border-purple-500/45 bg-[#302344] text-[#e2d1ff]" : "border-[#2b5a88] bg-[#15304b] text-[#c4e5ff]"
          )}
        >
          {f.color && <span className="h-2 w-2 rounded-[1px]" style={{ background: f.color }} />}
          <span className="opacity-80">{f.field}:</span>
          <b className="max-w-[200px] truncate font-semibold">{f.value}</b>
          <button onClick={() => onToggleFilter(f.field, f.value)} className="ml-0.5 rounded hover:text-white" title="Remove filter">
            <X size={11} />
          </button>
        </span>
      ))}
      {filters.length > 0 && (
        <button onClick={onClear} className="text-[11px] text-[#8fa4bd] hover:text-white hover:underline">
          Clear all ({filters.length})
        </button>
      )}
    </div>
  );
}
