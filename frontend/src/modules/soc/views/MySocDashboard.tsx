import React, { useMemo, useState } from "react";
import { ArrowDownUp, Calendar, ChevronLeft, ChevronRight, Eye, RefreshCw, RotateCcw, Search, Share2, Copy, FileBarChart, Pencil } from "lucide-react";
import { FilterSelect, Panel, SeverityBadge } from "../components/Panel";
import { HBars, PieWithLeaders, StackedTimeline } from "../components/charts";
import {
  ADVERSARY_TECHNIQUES,
  AlertItem,
  AlertStatus,
  ALL_ALERT_CATEGORIES,
  ALERT_CATEGORIES_PAGE1,
  ASSETS_AT_RISK,
  DETECTION_TECH,
  TACTIC_LEGEND,
  TOP_INDICATORS,
  buildDetectionTimeline,
} from "../data/socData";
import { DashboardCommonProps, filterAlertsByChips, hasFilter } from "./common";

const legendShortMap: Record<string, string> = {};
TACTIC_LEGEND.forEach((t) => {
  legendShortMap[t.name] = t.short;
});

export const MySocDashboard: React.FC<DashboardCommonProps> = (props) => {
  const {
    filters,
    onToggleFilter,
    onSetFieldFilter,
    onTimeframeChange,
    alerts,
    onInspectAlert,
    onUpdateAlertStatus,
    onBulkStatus,
    onToggleZen,
    onShare,
    onCloneDashboard,
    onOpenReport,
    notify,
  } = props;

  const [page, setPage] = useState(1);
  const [timelineMode, setTimelineMode] = useState<"Technique" | "Sub Technique" | "MSPs">("Technique");
  const [techSortAsc, setTechSortAsc] = useState(false);
  const [showDates, setShowDates] = useState(false);
  const [mySocTf, setMySocTf] = useState("Last 1 day");
  const [search, setSearch] = useState("");
  const [editMode, setEditMode] = useState(false);
  const [hiddenPanels, setHiddenPanels] = useState<string[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [lastRefresh, setLastRefresh] = useState("12:30:04");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [queuePage, setQueuePage] = useState(1);
  const [statusMenu, setStatusMenu] = useState<string | null>(null);

  const getF = (field: string) => filters.find((f) => f.field === field)?.value || "";
  const setF = (field: string, val: string, color?: string) => {
    onSetFieldFilter(field, val, color);
    setQueuePage(1);
  };

  const filteredQueue = useMemo(() => {
    let list = filterAlertsByChips(alerts, filters);
    if (search.trim()) {
      const q = search.toLowerCase();
      list = list.filter((a) =>
        `${a.name} ${a.user} ${a.srcHost} ${a.dstHost} ${a.technique} ${a.tenant} ${a.id}`.toLowerCase().includes(q)
      );
    }
    return list;
  }, [alerts, filters, search]);

  const hasAnyFilter = filters.length > 0 || search.trim().length > 0;
  const allAlertsNum = hasAnyFilter ? Math.round((filteredQueue.length / Math.max(1, alerts.length)) * 1715) : 1715;
  const highNum = hasAnyFilter ? filteredQueue.filter((a) => a.severity === "High").length * 4 : 140;
  const critAssets = hasAnyFilter ? filteredQueue.filter((a) => a.severity === "Critical").length > 0 ? Math.min(9, filteredQueue.filter((a) => a.severity === "Critical").length) : 0 : 0;

  const pageRows = ALL_ALERT_CATEGORIES.slice((page - 1) * 12, page * 12);

  const timeline = useMemo(() => buildDetectionTimeline(timelineMode), [timelineMode]);
  const timelineGroups = timeline.groups.map((g, i) => ({
    label: g.label,
    color: g.color,
    values: g.values,
    legendShort: timelineMode === "Technique" ? legendShortMap[g.label] || g.label.slice(0, 16) : undefined,
    key: i,
  }));


  const techSorted = useMemo(() => {
    const arr = [...ADVERSARY_TECHNIQUES];
    arr.sort((a, b) => (techSortAsc ? a.count - b.count : b.count - a.count));
    return arr;
  }, [techSortAsc]);

  const queueSize = 10;
  const totalQueuePages = Math.max(1, Math.ceil(filteredQueue.length / queueSize));
  const safeQueuePage = Math.min(queuePage, totalQueuePages);
  const pageQueue = filteredQueue.slice((safeQueuePage - 1) * queueSize, safeQueuePage * queueSize);

  const handleRefresh = () => {
    setRefreshing(true);
    setTimeout(() => {
      setRefreshing(false);
      setLastRefresh(new Date().toTimeString().slice(0, 8));
      notify("Dashboard data refreshed — pipeline healthy");
    }, 550);
  };

  const vis = (id: string) => !hiddenPanels.includes(id);
  const editProps = (id: string) => ({
    editMode,
    onHide: () => {
      setHiddenPanels((p) => [...p, id]);
      notify("Widget hidden — click Edit to restore layout");
    },
  });

  const statuses: AlertStatus[] = ["Open", "In Progress", "Escalated", "Closed"];
  const alertNameOptions = Array.from(new Set([...ALERT_CATEGORIES_PAGE1.map((c) => c.name), ...alerts.map((a) => a.name)])).slice(0, 42);

  const toggleRowSelect = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const pageNumbers = Array.from(new Set([1, 2, 3, 4, 5, page > 5 && page < 13 ? page : -1, 13].filter((n) => n > 0))).sort((a, b) => a - b);

  return (
    <div className="bg-[#202329] px-2.5 pt-2.5 pb-24 text-[#d7dce4] sm:px-3">
      {/* td Console action bar */}
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 rounded-[3px] bg-[#282b32] px-3 py-1.5 shadow-sm">
        <div className="flex items-center gap-2">
          <span className="flex items-center gap-1.5 rounded bg-[#1f2228] px-2.5 py-1 text-[12px] font-semibold text-[#e8ecf2]">
            <span className="flex h-3.5 w-3.5 items-center justify-center rounded-[2px] bg-[#e11d48] text-[9px] font-black text-white">t</span>
            <span className="text-[11px] tracking-wider text-[#aeb8c6]">ANALYST CONSOLE</span>
          </span>
          <span className="border-l border-[#3c424d] pl-3 text-[12.5px] font-medium text-white">My SOC - All Detections</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button onClick={onToggleZen} className="rounded-[2px] border border-[#4a6fa5]/70 bg-[#262b35] px-2.5 py-1 text-[11px] text-[#8ab6ee] hover:bg-[#2f3746]">
            Full screen
          </button>
          <button onClick={onShare} className="rounded-[2px] border border-[#454d5c] bg-[#262b35] px-2.5 py-1 text-[11px] text-[#d2d9e3] hover:bg-[#323946]">
            <span className="inline-flex items-center gap-1"><Share2 size={11} /> Share</span>
          </button>
          <button onClick={() => onCloneDashboard("My SOC – All Detections (Copy)")} className="rounded-[2px] border border-[#454d5c] bg-[#262b35] px-2.5 py-1 text-[11px] text-[#d2d9e3] hover:bg-[#323946]">
            <span className="inline-flex items-center gap-1"><Copy size={11} /> Clone</span>
          </button>
          <button onClick={onOpenReport} className="rounded-[2px] border border-[#454d5c] bg-[#262b35] px-2.5 py-1 text-[11px] text-[#d2d9e3] hover:bg-[#323946]">
            <span className="inline-flex items-center gap-1"><FileBarChart size={11} /> Reporting</span>
          </button>
          <button
            onClick={() => {
              setEditMode(!editMode);
              if (editMode) setHiddenPanels([]);
            }}
            className={`rounded-[2px] border px-3 py-1 text-[11px] font-medium transition-colors ${
              editMode ? "border-[#60a5fa] bg-[#1e3a5f] text-white" : "border-[#4a6fa5] bg-[#233046] text-[#7cc4ff] hover:bg-[#2c3f5d]"
            }`}
          >
            <span className="inline-flex items-center gap-1"><Pencil size={11} /> {editMode ? "Done" : "Edit"}</span>
          </button>
        </div>
      </div>

      {/* Search / Tenant / Time / Refresh bar */}
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 rounded-[3px] bg-[#282b32] px-3 py-2">
        <div className="relative w-full max-w-[300px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[#7e8a9b]" />
          <input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setQueuePage(1);
            }}
            placeholder="Search detections, hosts, users..."
            className="h-8 w-full rounded-[2px] border border-[#363c48] bg-[#1b1e24] pl-8 pr-3 text-[11.5px] text-[#e2e8f0] placeholder-[#6d7785] focus:border-[#5b9bd5] focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11.5px]">
          <button
            onClick={() => setF("tenant", getF("tenant") === "KOL" ? "" : "KOL")}
            className={`flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] ${getF("tenant") === "KOL" ? "bg-[#26456e] text-[#9cd0ff]" : "bg-[#20242c] text-[#9ec2f0]"}`}
            title="Toggle KOL tenant filter"
          >
            KOL
          </button>
          <div className="relative flex items-center gap-1.5 text-[#c8d1dd]">
            <Calendar size={13} className="text-[#7ea8d8]" />
            <select
              value={mySocTf}
              onChange={(e) => { setMySocTf(e.target.value); onTimeframeChange(e.target.value); }}
              className="cursor-pointer appearance-none bg-transparent pr-4 text-[11.5px] text-[#cfd8e3] outline-none [&>option]:bg-[#22262e]"
            >
              {["Last 1 day", "Last 24 hours", "Last 7 days", "Last 30 days", "Last 9h 5m"].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <span className="pointer-events-none absolute right-0 text-[9px] text-[#8b96a6]">▾</span>
          </div>
          <button onClick={() => setShowDates(!showDates)} className={`hover:underline ${showDates ? "text-[#7cc4ff]" : "text-[#b8c3d1]"}`}>
            {showDates ? "Hide dates" : "Show dates"}
          </button>
          <button
            onClick={handleRefresh}
            className="flex items-center gap-1.5 rounded-[2px] border border-[#4a6fa5] bg-[#242c3b] px-2.5 py-1 text-[11.5px] text-[#8ec2ff] hover:bg-[#2c3a50]"
            title={`Last refreshed ${lastRefresh}`}
          >
            <RefreshCw size={12} className={refreshing ? "animate-spin" : ""} /> Refresh
          </button>
        </div>
      </div>

      {showDates && (
        <div className="mb-2 flex items-center justify-between rounded bg-[#1c2a3d] px-3 py-1.5 text-[11px] text-[#9fd0ff]">
          <span>UTC Range: 2026-03-30 12:30:00 → 2026-03-31 12:30:00 · Bucket interval: 1h · Timezone: UTC</span>
          <button onClick={() => setShowDates(false)}>×</button>
        </div>
      )}

      {editMode && (
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 rounded border border-[#3b82f6]/40 bg-[#1a2a40] px-3 py-2 text-[11.5px] text-[#bfdbfe]">
          <span>Edit mode is ON — use the <b>×</b> on any widget to hide it, or restore the default layout.</span>
          <button
            onClick={() => setHiddenPanels([])}
            className="flex items-center gap-1 rounded bg-[#244a7a] px-2 py-1 text-[11px] text-white hover:bg-[#2d5c96]"
          >
            <RotateCcw size={11} /> Restore {hiddenPanels.length > 0 ? `(${hiddenPanels.length})` : "layout"}
          </button>
        </div>
      )}

      {props.filterBarSlot}

      {/* KPI cards (left) + 4 Filters (right) — exact proportions */}
      <div className="flex flex-col gap-2 lg:flex-row">
        <div className="grid w-full grid-cols-3 gap-[3px] lg:w-[30.8%] lg:shrink-0">
          <div className="rounded-[2px] bg-[#32353d] px-3.5 py-3 shadow-sm">
            <div className="text-[11.5px] text-[#b4bcc8]">All Alerts</div>
            <div className="mt-1 tabular text-[26px] font-bold leading-tight tracking-tight text-[#7ea8d8]">{allAlertsNum.toLocaleString()}</div>
          </div>
          <div className="rounded-[2px] bg-[#32353d] px-3.5 py-3 shadow-sm">
            <div className="text-[11.5px] text-[#b4bcc8]">High Severity</div>
            <div className="mt-1 tabular text-[26px] font-bold leading-tight tracking-tight text-[#e07a5f]">{highNum}</div>
          </div>
          <div className="rounded-[2px] bg-[#32353d] px-3.5 py-3 shadow-sm">
            <div className="text-[11.5px] text-[#b4bcc8]">Critical Assets</div>
            <div className="mt-1 tabular text-[26px] font-bold leading-tight tracking-tight text-white">{critAssets}</div>
          </div>
        </div>

        <div className="grid flex-1 grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <FilterSelect label="Alert Name" options={alertNameOptions} value={getF("alertName")} onChange={(v) => setF("alertName", v)} dark="#2b2e35" border="#22252b" />
          <FilterSelect label="Alert Status" options={statuses} value={getF("status")} onChange={(v) => setF("status", v)} dark="#2b2e35" border="#22252b" />
          <FilterSelect label="Tenant" options={["KOL", "Northwind Group", "Contoso Financial", "Fabrikam Manufacturing"]} value={getF("tenant")} onChange={(v) => setF("tenant", v)} dark="#2b2e35" border="#22252b" />
          <FilterSelect
            label="Severity"
            options={["Critical", "High", "Medium", "Low"]}
            value={getF("severity")}
            onChange={(v) => setF("severity", v, v === "Critical" ? "#ef4444" : v === "High" ? "#f97316" : "#eab308")}
            dark="#2b2e35"
            border="#22252b"
          />
        </div>
      </div>

      {/* Original td grid — exact layout */}
      <div className="mt-2 flex flex-col gap-2 xl:flex-row">
        {/* Left ~30.8% */}
        <div className="flex w-full flex-col gap-2 xl:w-[30.8%] xl:shrink-0">
          {vis("as") && (
            <Panel title="Alerts By Severity" theme="td" bodyClassName="-mx-4 -mb-3" {...editProps("as")}>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11.5px]">
                  <thead>
                    <tr className="border-b border-[#22252b] text-[11px] text-[#c2cbd7]">
                      <th className="px-4 py-1.5 font-medium">Alert Category</th>
                      <th className="px-2 py-1.5 text-right font-medium">
                        <span className="inline-flex items-center gap-1">Severity <span className="text-[#9ab8e0]">↓</span></span>
                      </th>
                      <th className="px-4 py-1.5 text-right font-medium">Total</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pageRows.map((r, i) => {
                      const sel = hasFilter(filters, "alertName", r.name);
                      return (
                        <tr key={r.name + i} className={`border-b border-[#2f333c] last:border-0 ${sel ? "bg-[#31445c]" : "hover:bg-[#30343d]"}`}>
                          <td className="px-4 py-[6px]">
                            <button
                              onClick={() => setF("alertName", hasFilter(filters, "alertName", r.name) ? "" : r.name)}
                              className="text-left text-[#d9dfe8] hover:text-[#8ec2ff]"
                              title={`Filter by ${r.name}`}
                            >
                              {r.name}
                            </button>
                          </td>
                          <td className="px-2 py-[6px] text-right text-[#d3dae4]">{r.sev}</td>
                          <td className="px-4 py-[6px] text-right text-[#d3dae4]">{r.total}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="flex items-center justify-end gap-2 px-4 pt-2.5 pb-3 text-[11px] text-[#b5bfcc]">
                {pageNumbers.map((n, i, arr) => (
                  <React.Fragment key={n}>
                    {i > 0 && arr[i - 1] !== n - 1 && <span className="text-[#8d97a5]">...</span>}
                    <button
                      onClick={() => setPage(n)}
                      className={`px-1.5 py-0.5 ${page === n ? "rounded-[2px] border border-[#5b9bd5] text-white" : "hover:text-white"}`}
                    >
                      {n}
                    </button>
                  </React.Fragment>
                ))}
                <button
                  onClick={() => setPage((p) => Math.min(13, p + 1))}
                  className="px-1 text-[#b5bfcc] hover:text-white"
                  title="Next page"
                >
                  ›
                </button>
              </div>
            </Panel>
          )}

          {vis("ti") && (
            <Panel title="Top Indicators" theme="td" className="flex-1" bodyClassName="-mx-4 -mb-3 flex flex-col" {...editProps("ti")}>
              <div className="flex-1 px-4 pt-1">
                <HBars
                  data={TOP_INDICATORS}
                  labelWidth={144}
                  maxLabelChars={20}
                  showTicks
                  ticks={[50, 100, 150, 200]}
                  max={205}
                  formatValue={() => ""}
                  formatTick={(v) => String(Math.round(v))}
                  height={228}
                  barRatio={0.6}
                  onSelect={(d) => onToggleFilter("indicator", d.name.slice(0, 20))}
                  activeFilters={filters}
                />
                <div className="pb-2 text-center text-[10px] text-[#8d97a5]">Count</div>
              </div>
            </Panel>
          )}
        </div>

        {/* Right ~69% */}
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          {vis("timeline") && (
            <div className="dop-panel-td rounded-[3px] px-4 pt-2.5 pb-3">
              <div className="relative mb-1 flex items-center justify-between px-2 text-[11px]">
                <button
                  onClick={() => setTimelineMode("Technique")}
                  className={`font-medium ${timelineMode === "Technique" ? "text-white" : "text-[#8c96a5] hover:text-white"}`}
                >
                  Technique
                </button>
                <button
                  onClick={() => setTimelineMode("Sub Technique")}
                  className={`absolute left-1/2 -translate-x-1/2 font-medium ${timelineMode === "Sub Technique" ? "text-white" : "text-[#8c96a5] hover:text-white"}`}
                >
                  Sub Technique
                </button>
                <div className="flex items-center gap-3">
                  <button
                    onClick={() => setTimelineMode("MSPs")}
                    className={`font-medium ${timelineMode === "MSPs" ? "text-white" : "text-[#8c96a5] hover:text-white"}`}
                  >
                    MSPs
                  </button>
                  {editMode && (
                    <button onClick={() => editProps("timeline").onHide()} className="text-[#f87171]">×</button>
                  )}
                </div>
              </div>
              <StackedTimeline
                times={timeline.times}
                groups={timelineGroups}
                height={268}
                legendShortMap={timelineMode === "Technique" ? legendShortMap : {}}
                groupField={timelineMode === "Technique" ? "tactic" : timelineMode === "Sub Technique" ? "technique" : "tenant"}
                onSelectGroup={(label, field) => {
                  if (timelineMode === "MSPs") {
                    onToggleFilter("tenant", label);
                  } else {
                    onToggleFilter(field, label);
                  }
                }}
                activeFilters={filters}
              />
            </div>
          )}

          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
            {vis("dt") && (
              <Panel title="Detection Technology" theme="td" bodyClassName="-mx-4 -mb-3" {...editProps("dt")}>
                <div className="flex items-center px-2 pb-2">
                  <div className="w-[49%] shrink-0">
                    <PieWithLeaders
                      data={DETECTION_TECH}
                      inner={0.6}
                      leaders={false}
                      height={218}
                      startAngle={-75}
                      padAngle={0.8}
                      valueFormat={(v) => String(v)}
                      activeFilters={filters}
                      onSelect={(d) => onToggleFilter("tech", d.name, d.color)}
                    />
                  </div>
                  <div className="flex min-w-0 flex-1 flex-col justify-center gap-y-[5px] pl-1 pr-2">
                    {DETECTION_TECH.map((d) => {
                      const active = hasFilter(filters, "tech", d.name);
                      return (
                        <button
                          key={d.name}
                          onClick={() => onToggleFilter("tech", d.name, d.color)}
                          className={`flex w-full items-center gap-2 text-left text-[10px] leading-none hover:text-white ${active ? "font-semibold text-[#7cc4ff]" : "text-[#b9c3d0]"}`}
                          title={d.name}
                        >
                          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: d.color }} />
                          <span className="truncate">{d.name}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </Panel>
            )}

            {vis("adv") && (
              <Panel
                title="Adversary Techniques"
                theme="td"
                bodyClassName="-mx-4 -mb-3"
                {...editProps("adv")}
                headerExtra={
                  <button onClick={() => setTechSortAsc(!techSortAsc)} className="p-0.5 text-[#9ab8e0] hover:text-white" title="Sort by alert count">
                    <ArrowDownUp size={12} />
                  </button>
                }
              >
                <table className="w-full text-left text-[11px]">
                  <thead>
                    <tr className="border-b border-[#22252b] text-[10.5px] text-[#c2cbd7]">
                      <th className="px-4 py-1.5 font-medium">Sub Technique</th>
                      <th className="px-3 py-1.5 text-right font-medium">Alerts ↓</th>
                    </tr>
                  </thead>
                  <tbody>
                    {techSorted.map((t) => {
                      const sel = hasFilter(filters, "technique", t.sub);
                      return (
                        <tr key={t.sub} className={`border-b border-[#2f333c] last:border-0 ${sel ? "bg-[#31445c]" : "hover:bg-[#30343d]"}`}>
                          <td className="px-4 py-[6.5px]">
                            <button
                              onClick={() => onToggleFilter("technique", t.sub)}
                              className="block max-w-[185px] truncate text-left text-[#d6dde7] hover:text-[#8ec2ff]"
                              title={`${t.sub} (${t.id}) — ${t.count} alerts`}
                            >
                              {t.sub}
                            </button>
                          </td>
                          <td className="px-4 py-[6.5px] text-right font-medium text-[#d6dde7]">{t.count}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </Panel>
            )}

            {vis("assets") && (
              <Panel title="Assets at Risk" theme="td" {...editProps("assets")}>
                <div className="space-y-[3px] pt-1">
                  {ASSETS_AT_RISK.map((r) => {
                    const sel = hasFilter(filters, "dstHost", r.asset);
                    return (
                      <button
                        key={r.asset}
                        onClick={() => onToggleFilter("dstHost", r.asset)}
                        className={`relative flex h-[23px] w-full items-center justify-between rounded-[1px] px-2.5 transition-all hover:brightness-105 ${sel ? "ring-2 ring-sky-400" : ""}`}
                        style={{ background: r.color }}
                        title={`${r.asset} — ${r.count} high/critical risks`}
                      >
                        <span className="truncate text-[10.5px] font-medium" style={{ color: r.text, opacity: 0.9 }}>{r.asset}</span>
                        <span className="absolute left-1/2 -translate-x-1/2 font-mono text-[11px] font-semibold" style={{ color: r.text }}>{r.count}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="mt-2 flex justify-center gap-24 font-mono text-[9px] text-[#9aa4b2]">
                  <span>1</span>
                  <span>2</span>
                </div>
                <div className="pb-0.5 text-center text-[10px] text-[#8d97a5]">All docs</div>
              </Panel>
            )}
          </div>
        </div>
      </div>

      {/* Added Missing Thing: Actionable Detections Triage Queue */}
      <div className="mt-4 rounded-[3px] border border-[#1f2228] bg-[#292c33]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1e2128] px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <h3 className="text-[12.5px] font-semibold text-white">Detections Triage Queue</h3>
            <span className="rounded bg-[#1f2838] px-1.5 py-0.5 font-mono text-[10px] text-[#8ec2ff]">
              {filteredQueue.length} matching · added capability
            </span>
          </div>
          {selectedIds.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="text-[#b8c7db]">{selectedIds.length} selected</span>
              <button onClick={() => { onBulkStatus(selectedIds, "In Progress"); setSelectedIds([]); notify("Selected detections marked In Progress"); }} className="rounded border border-[#4a6fa5] bg-[#263850] px-2 py-1 text-[#9cc8ff] hover:bg-[#31496b]">
                Assign / Acknowledge
              </button>
              <button onClick={() => { onBulkStatus(selectedIds, "Closed"); setSelectedIds([]); notify("Selected detections closed"); }} className="rounded border border-[#3f6b52] bg-[#213a2d] px-2 py-1 text-[#8ee6b0] hover:bg-[#2b4c3b]">
                Close
              </button>
            </div>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11.5px]">
            <thead>
              <tr className="border-b border-[#22252b] bg-[#25282f] text-[10.5px] uppercase tracking-wider text-[#9aa6b6]">
                <th className="w-9 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={pageQueue.length > 0 && pageQueue.every((a) => selectedIds.includes(a.id))}
                    onChange={(e) => {
                      if (e.target.checked) setSelectedIds((p) => Array.from(new Set([...p, ...pageQueue.map((a) => a.id)])));
                      else setSelectedIds((p) => p.filter((id) => !pageQueue.some((a) => a.id === id)));
                    }}
                  />
                </th>
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Detection Name</th>
                <th className="px-3 py-2 font-medium">Adversary Technique</th>
                <th className="px-3 py-2 font-medium">Host / User</th>
                <th className="px-3 py-2 font-medium">Tenant</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Time</th>
                <th className="px-3 py-2 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {pageQueue.map((a: AlertItem) => (
                <tr key={a.id} className="border-b border-[#2c3038] last:border-0 hover:bg-[#30353f]">
                  <td className="px-3 py-2">
                    <input type="checkbox" checked={selectedIds.includes(a.id)} onChange={() => toggleRowSelect(a.id)} />
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap"><SeverityBadge severity={a.severity} small /></td>
                  <td className="px-3 py-2">
                    <button onClick={() => onInspectAlert(a)} className="text-left font-medium text-[#dce6f3] hover:text-[#8ec2ff] hover:underline">
                      {a.name}
                    </button>
                    <div className="font-mono text-[10px] text-[#7f8b9c]">{a.id}</div>
                  </td>
                  <td className="px-3 py-2">
                    <div className="text-[#c6d2e2]">{a.technique}</div>
                    <div className="font-mono text-[10px] text-[#8ab4e8]">{a.mitreId}</div>
                  </td>
                  <td className="px-3 py-2">
                    <div className="font-mono text-[#d0dae6]">{a.srcHost}</div>
                    <div className="text-[10.5px] text-[#8f9baa]">{a.user}</div>
                  </td>
                  <td className="px-3 py-2 text-[#b9c6d6]">{a.tenant}</td>
                  <td className="relative px-3 py-2">
                    <button
                      onClick={() => setStatusMenu(statusMenu === a.id ? null : a.id)}
                      className={`rounded px-2 py-0.5 text-[10.5px] font-medium ${
                        a.status === "Open" ? "bg-red-500/15 text-red-300" : a.status === "In Progress" ? "bg-sky-500/15 text-sky-300" : a.status === "Escalated" ? "bg-purple-500/20 text-purple-300" : "bg-emerald-500/15 text-emerald-300"
                      }`}
                    >
                      {a.status} ▾
                    </button>
                    {statusMenu === a.id && (
                      <div className="absolute left-2 top-full z-40 mt-1 w-[136px] rounded border border-[#434c5c] bg-[#191d25] py-1 shadow-2xl">
                        {statuses.map((s) => (
                          <button
                            key={s}
                            onClick={() => {
                              onUpdateAlertStatus(a.id, s);
                              setStatusMenu(null);
                            }}
                            className="block w-full px-3 py-1 text-left text-[11px] text-[#d5dde8] hover:bg-[#2a3342]"
                          >
                            {s}
                          </button>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-[#a7b3c2]">{a.time}</td>
                  <td className="px-3 py-2 text-right">
                    <button
                      onClick={() => onInspectAlert(a)}
                      className="inline-flex items-center gap-1 rounded border border-[#4a6fa5] bg-[#253244] px-2 py-1 text-[10.5px] text-[#8ec2ff] hover:bg-[#2f425c]"
                    >
                      <Eye size={11} /> Investigate
                    </button>
                  </td>
                </tr>
              ))}
              {pageQueue.length === 0 && (
                <tr>
                  <td colSpan={9} className="px-4 py-10 text-center text-[#93a0b2]">No detections match the selected filters.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="flex items-center justify-between px-4 py-2.5 text-[11px] text-[#9aa6b6]">
          <span>
            Showing {pageQueue.length === 0 ? 0 : (safeQueuePage - 1) * queueSize + 1}–{Math.min(filteredQueue.length, safeQueuePage * queueSize)} of {filteredQueue.length}
          </span>
          <div className="flex items-center gap-1.5">
            <button onClick={() => setQueuePage((p) => Math.max(1, p - 1))} disabled={safeQueuePage === 1} className="rounded border border-[#3a4250] p-1 disabled:opacity-35">
              <ChevronLeft size={13} />
            </button>
            <span className="px-2 font-mono text-[#d5dde8]">{safeQueuePage} / {totalQueuePages}</span>
            <button onClick={() => setQueuePage((p) => Math.min(totalQueuePages, p + 1))} disabled={safeQueuePage >= totalQueuePages} className="rounded border border-[#3a4250] p-1 disabled:opacity-35">
              <ChevronRight size={13} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
