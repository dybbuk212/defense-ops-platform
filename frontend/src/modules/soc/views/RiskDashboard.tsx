import React, { useMemo, useState } from "react";
import { ArrowUpDown, Download, FolderOpen, Plus, X, ChevronDown } from "lucide-react";
import { Panel } from "../components/Panel";
import { HBars, PieWithLeaders, RiskDualAxisChart } from "../components/charts";
import {
  MOST_ACTIVE_SOURCES,
  RISK_BY_THREAT_OBJ,
  RISK_MOD_BY_ANNOT,
  RISK_OBJECTS_TABLE,
  RISK_OVER_TIME,
  RISK_SCORE_BY_ANNOT,
} from "../data/socData";
import { DashboardCommonProps, hasFilter } from "./common";

// Bold bent arrow matching Splunk ES risk KPI trend arrows
function TrendArrow({ up = false, color }: { up?: boolean; color: string }) {
  return (
    <svg width="34" height="34" viewBox="0 0 32 32" className="shrink-0">
      <g transform={up ? "rotate(-45 16 16)" : "rotate(45 16 16)"}>
        <path d="M5 11h13V4l10 12-10 12v-7H5z" fill={color} />
      </g>
    </svg>
  );
}

function heatColor(val: number, maxVal: number, minVal: number) {
  const t = maxVal === minVal ? 1 : (val - minVal) / (maxVal - minVal);
  // Interpolate from soft salmon (#e5a3a4) to bright Splunk red (#ef3028)
  const c1 = [229, 163, 164];
  const c2 = [239, 48, 40];
  const c = c1.map((v, i) => Math.round(v + (c2[i] - v) * t));
  return `rgb(${c[0]},${c[1]},${c[2]})`;
}

export const RiskDashboard: React.FC<DashboardCommonProps> = (props) => {
  const {
    filters,
    onToggleFilter,
    alerts,
    onInspectEntity,
    onAddEvidence,
    onOpenCreateInvestigation,
    investigation,
    onCloseInvestigation,
    onLoadInvestigationById,
    investigationsList,
    notify,
  } = props;

  const [activePanel, setActivePanel] = useState<string>("");
  const [objSort, setObjSort] = useState<{ col: string; dir: 1 | -1 }>({ col: "riskScore", dir: -1 });
  const [srcSort, setSrcSort] = useState<{ col: string; dir: 1 | -1 }>({ col: "riskScore", dir: -1 });
  const [loadMenuOpen, setLoadMenuOpen] = useState(false);

  const sortedObjects = useMemo(() => {
    const arr = [...RISK_OBJECTS_TABLE];
    arr.sort((a, b) => {
      const col = objSort.col as keyof typeof a;
      const va = a[col];
      const vb = b[col];
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * objSort.dir;
      return String(va).localeCompare(String(vb)) * objSort.dir;
    });
    return arr;
  }, [objSort]);

  const sortedSources = useMemo(() => {
    const arr = [...MOST_ACTIVE_SOURCES];
    arr.sort((a, b) => {
      const col = srcSort.col as keyof typeof a;
      const va = a[col];
      const vb = b[col];
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * srcSort.dir;
      return String(va).localeCompare(String(vb)) * srcSort.dir;
    });
    return arr;
  }, [srcSort]);

  const maxObjScore = Math.max(...RISK_OBJECTS_TABLE.map((r) => r.riskScore));
  const minObjScore = Math.min(...RISK_OBJECTS_TABLE.map((r) => r.riskScore));
  const maxSrcScore = Math.max(...MOST_ACTIVE_SOURCES.map((r) => r.riskScore));
  const minSrcScore = Math.min(...MOST_ACTIVE_SOURCES.map((r) => r.riskScore));

  const toggleSortObj = (col: string) =>
    setObjSort((s) => (s.col === col ? { col, dir: (s.dir * -1) as 1 | -1 } : { col, dir: -1 }));
  const toggleSortSrc = (col: string) =>
    setSrcSort((s) => (s.col === col ? { col, dir: (s.dir * -1) as 1 | -1 } : { col, dir: -1 }));

  const exportInvestigationCsv = () => {
    if (!investigation) return;
    const header = "risk_object,risk_score,source_count,count\n";
    const rows = RISK_OBJECTS_TABLE.slice(0, Math.max(3, investigation.objects.length))
      .map((r) => `"${r.riskObject}",${r.riskScore},${r.sources},${r.count}`)
      .join("\n");
    const blob = new Blob([header + rows], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${investigation.name.replace(/\s+/g, "_")}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    notify("Investigation exported as CSV");
  };

  return (
    <div className="bg-[#1d1f22] px-4 pt-4 pb-24 text-[#d5d8dc] sm:px-5">
      {/* Risk KPI Strip — exact Splunk structure */}
      <div className="rounded-[3px] bg-[#232529] px-2 py-4 shadow-sm">
        <div className="grid grid-cols-1 gap-y-4 sm:grid-cols-2 lg:grid-cols-5 lg:gap-y-0">
          {[
            { title: "DISTINCT MODIFIER SOURCES", sub: "Source Count", big: filters.length ? String(Math.max(2, 9 - filters.length)) : "9", arrowColor: "#3aa675", down: true, delta: "-7", deltaColor: "#3aa675" },
            { title: "DISTINCT RISK OBJECTS", sub: "Object Count", big: filters.length ? String(Math.max(4, 34 - filters.length * 3)) : "34", arrowColor: "#3aa675", down: true, delta: "-11", deltaColor: "#3aa675" },
            { title: "MEDIAN RISK SCORE", sub: "Median risk", big: "minimal", arrowColor: "#3d4046", down: true, delta: "moderately", deltaColor: "#6d727a", bottom: "Currently is: 81" },
            { title: "AGGREGATED SYSTEM RISK", sub: "Total System Risk", big: "minimal", up: true, arrowColor: "#b01e2e", delta: "increasing", deltaColor: "#a82030", bottom: "Currently is: 17.5k" },
            { title: "AGGREGATED USER RISK", sub: "Total User Risk", big: "minimal", up: true, arrowColor: "#b01e2e", delta: "increasing", deltaColor: "#a82030", bottom: "Currently is: 5.7k" },
          ].map((k, idx) => (
            <div
              key={k.title}
              className={`px-4 ${idx > 0 ? "lg:border-l lg:border-[#3b3e44]" : ""} border-[#3b3e44]`}
            >
              <div className="text-[10px] text-[#7f858f]">{k.sub}</div>
              <div className="mt-0.5 text-[12px] font-bold uppercase tracking-wide text-[#e6e8eb]">{k.title}</div>
              <div className="mt-1.5 flex items-center gap-2.5">
                <span className={`font-semibold text-[#f5f6f7] ${k.big === "minimal" ? "text-[31px] leading-[1.05]" : "text-[38px] leading-[1.05]"}`}>
                  {k.big}
                </span>
                <div className="ml-0.5 flex flex-col items-center">
                  <TrendArrow up={!!k.up} color={k.arrowColor} />
                  {!k.bottom && (
                    <span className="text-[12px] font-semibold leading-none" style={{ color: k.deltaColor }}>
                      {k.delta}
                    </span>
                  )}
                </div>
                {k.bottom && (
                  <div className="ml-0.5 flex flex-col whitespace-nowrap">
                    <span className="text-[10.5px] font-semibold leading-tight" style={{ color: k.deltaColor === "#6d727a" ? "#6d727a" : "#b82030" }}>
                      {k.delta === "moderately" ? "moderate" : `risk ${k.delta}`}
                    </span>
                    <span className="text-[10px] leading-tight text-[#8a8f98]">moderately</span>
                  </div>
                )}
              </div>
              {k.bottom && <div className="mt-1.5 text-[11px] text-[#c5c9d0]">{k.bottom}</div>}
            </div>
          ))}
        </div>
      </div>

      <div className="mt-4 px-2 pb-3">
        <div className="text-[10px] text-[#7f858f]">Total Other Risk</div>
        <div className="text-[12px] font-bold uppercase tracking-wide text-[#e6e8eb]">AGGREGATED OTHER RISK</div>
        <div className="mt-1 text-[36px] font-semibold leading-none text-[#f5f6f7]">0</div>
      </div>

      {/* Four Splunk Charts */}
      <div className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Panel title="Risk Modifiers Over Time" theme="sp" active={activePanel === "r1"} onActivate={() => setActivePanel("r1")}>
          <RiskDualAxisChart data={RISK_OVER_TIME} height={236} />
        </Panel>

        <Panel
          title="Risk Modifiers By Annotations"
          theme="sp"
          active={activePanel === "r2"}
          onActivate={() => setActivePanel("r2")}
          filterItems={RISK_MOD_BY_ANNOT.map((d) => ({
            label: d.name,
            active: hasFilter(filters, "annotation", d.name),
            onClick: () => onToggleFilter("annotation", d.name, d.color),
          }))}
        >
          <PieWithLeaders
            data={RISK_MOD_BY_ANNOT.map((d) => (d.name === "other" ? { ...d, name: "other (34)" } : d))}
            inner={0}
            height={236}
            startAngle={-95}
            padAngle={1.1}
            labelColor="#c3c7ce"
            leaderColor="#8a8f98"
            labelFontSize={9.5}
            fixedSlots={{
              left: ["other (34)", "T1566.002 - Phishing Link", "T1059.001 - PowerShell", "T1030 - Data Transfer Size Limits"],
              right: ["Brand Monitoring", "CIS 7", "Delivery", "PUP", "Suspicious Emails", "T1021 - Remote Services"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("annotation", d.name.replace(/\s*\(\d+\)$/, ""), d.color)}
          />
        </Panel>

        <Panel
          title="Risk Score By Annotations"
          theme="sp"
          active={activePanel === "r3"}
          onActivate={() => setActivePanel("r3")}
          filterItems={RISK_SCORE_BY_ANNOT.map((d) => ({
            label: d.name,
            active: hasFilter(filters, "annotation", d.name),
            onClick: () => onToggleFilter("annotation", d.name, d.color),
          }))}
        >
          <PieWithLeaders
            data={RISK_SCORE_BY_ANNOT.map((d) => (d.name === "other" ? { ...d, name: "other (29)" } : d))}
            inner={0}
            height={236}
            startAngle={-78}
            padAngle={1.1}
            labelColor="#c3c7ce"
            leaderColor="#8a8f98"
            labelFontSize={9.5}
            fixedSlots={{
              left: ["other (29)", "T1566.002 - Phishing Link", "T1059.001 - PowerShell"],
              right: ["Brand Monitoring", "CIS 7", "Delivery", "T1030 - Data Transfer Size Limits"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("annotation", d.name.replace(/\s*\(\d+\)$/, ""), d.color)}
          />
        </Panel>

        <Panel
          title="Risk Modifiers By Threat Object"
          theme="sp"
          active={activePanel === "r4"}
          onActivate={() => setActivePanel("r4")}
          filterItems={RISK_BY_THREAT_OBJ.slice(0, 8).map((d) => ({
            label: d.name,
            active: hasFilter(filters, "threatObject", d.name),
            onClick: () => onToggleFilter("threatObject", d.name, d.color),
          }))}
        >
          <PieWithLeaders
            data={RISK_BY_THREAT_OBJ}
            inner={0}
            height={236}
            startAngle={-20}
            padAngle={1.2}
            labelColor="#c3c7ce"
            leaderColor="#8a8f98"
            labelFontSize={9}
            hideLabels={[RISK_BY_THREAT_OBJ[7].name]}
            fixedSlots={{
              left: ["OTHER", "172.16.3.197 (host)", "34.215.24.225 (host)", "52.84.235.102 (host)", "54.230.147.47 (host)", "54.230.147.59 (host)", "10.0.1.4 (host)"],
              right: ["185.192.69.97 (ip)", "107.77.211.7 (ip)", "586EF56F4...6507 (hash)"],
            }}
            footnote="*C:\Windows\SysWOW64\cmd.exe (process)"
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("threatObject", d.name, d.color)}
          />
        </Panel>
      </div>

      {/* Splunk Heatmap Tables */}
      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Risk Score By Object" theme="sp" bodyClassName="-mx-3.5 -mb-3" active={activePanel === "t1"} onActivate={() => setActivePanel("t1")}>
          <div className="overflow-x-auto bg-[#1c1d21]">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="border-b border-[#2b2d32] bg-[#212227]">
                  {[
                    ["riskObject", "risk_object"],
                    ["riskType", "risk_object_type"],
                    ["riskScore", "risk_score"],
                    ["sources", "source_count"],
                    ["count", "count"],
                  ].map(([k, label], i) => (
                    <th key={k} className={`px-3 py-2 font-normal text-[#aeb4be] ${i === 2 ? "text-right" : ""}`}>
                      <button onClick={() => toggleSortObj(k)} className="inline-flex items-center gap-1 hover:text-white">
                        <span>{label}</span>
                        <ArrowUpDown size={10} className={objSort.col === k ? "text-[#c58bff]" : "text-[#747982]"} />
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sortedObjects.slice(0, 9).map((r) => {
                  const sel = hasFilter(filters, "riskObject", r.riskObject);
                  return (
                    <tr key={r.riskObject} className={`border-b border-[#282a30] ${sel ? "bg-[#2c263d]" : ""}`}>
                      <td className="px-3 py-[9px]">
                        <button
                          onClick={() => onInspectEntity("object", r.riskObject)}
                          className="text-left text-[#d5d9df] hover:text-[#65b6ff] hover:underline"
                          title="Investigate risk object"
                        >
                          {r.riskObject}
                        </button>
                      </td>
                      <td className="px-3 py-[9px]">
                        <button onClick={() => onToggleFilter("riskType", r.riskType)} className="text-[#4ea3e8] hover:underline">
                          {r.riskType}
                        </button>
                      </td>
                      <td className="px-3 py-[9px] text-right font-semibold text-[#161618]" style={{ background: heatColor(r.riskScore, maxObjScore, minObjScore) }}>
                        {r.riskScoreLabel}
                      </td>
                      <td className="sp-heat-col px-3 py-[9px] text-right">{r.sources}</td>
                      <td className="sp-heat-col px-3 py-[9px] text-right">{r.count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Most Active Sources" theme="sp" bodyClassName="-mx-3.5 -mb-3" active={activePanel === "t2"} onActivate={() => setActivePanel("t2")}>
          <div className="overflow-x-auto bg-[#1c1d21]">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="border-b border-[#2b2d32] bg-[#212227]">
                  {[
                    ["source", "source"],
                    ["riskScore", "risk_score"],
                    ["objects", "risk_objects"],
                    ["count", "count"],
                  ].map(([k, label]) => (
                    <th key={k} className="px-3 py-2 font-normal text-[#aeb4be]">
                      <button onClick={() => toggleSortSrc(k)} className="inline-flex items-center gap-1 hover:text-white">
                        <span>{label}</span>
                        <ArrowUpDown size={10} className={srcSort.col === k ? "text-[#c58bff]" : "text-[#747982]"} />
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sortedSources.slice(0, 9).map((r) => (
                  <tr key={r.source} className="border-b border-[#282a30]">
                    <td className="max-w-[330px] px-3 py-[9px]">
                      <button
                        onClick={() => onInspectEntity("object", r.source)}
                        className="sp-link block max-w-full truncate text-left"
                        title={r.source}
                      >
                        {r.source}
                      </button>
                    </td>
                    <td className="px-3 py-[9px] text-right font-semibold text-[#161618]" style={{ background: heatColor(r.riskScore, maxSrcScore, minSrcScore) }}>
                      {r.riskScoreLabel}
                    </td>
                    <td className="sp-heat-col px-3 py-[9px] text-right">{r.objects}</td>
                    <td className="sp-heat-col px-3 py-[9px] text-right">{r.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {/* Added Missing Things: Live Risk Modifier Stream & Risk Breakdown */}
      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="rounded-[3px] border border-[#2b2e33] bg-[#232529] p-4 xl:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <h3 className="text-[13px] font-semibold text-[#f1f3f5]">Recent Risk Modifiers Stream</h3>
              <span className="rounded bg-[#32284a] px-1.5 py-0.5 text-[10px] font-medium text-[#c7a5ff]">Added capability</span>
            </div>
            <span className="text-[11px] text-[#9aa1ab]">{alerts.length} correlated rules</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11.5px]">
              <thead>
                <tr className="border-b border-[#34373d] text-[10.5px] uppercase tracking-wider text-[#8e949e]">
                  <th className="py-2 pr-3 font-medium">Time</th>
                  <th className="py-2 pr-3 font-medium">Risk Object</th>
                  <th className="py-2 pr-3 font-medium">Modifier</th>
                  <th className="py-2 pr-3 font-medium">Risk Source</th>
                  <th className="py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {alerts.slice(0, 6).map((a, i) => (
                  <tr key={a.id} className="border-b border-[#2d3036] last:border-0 hover:bg-[#292b30]">
                    <td className="py-2 pr-3 font-mono text-[#a4abb5]">{a.time}</td>
                    <td className="py-2 pr-3 font-mono text-[#d8dde5]">{i % 2 === 0 ? a.srcHost : a.user}</td>
                    <td className="py-2 pr-3">
                      <span className={`font-mono font-semibold ${i % 5 === 4 ? "text-[#34d399]" : "text-[#f87171]"}`}>
                        {i % 5 === 4 ? "-10" : `+${[40, 25, 60, 15][i % 4]}`}
                      </span>
                    </td>
                    <td className="max-w-[260px] truncate py-2 pr-3 text-[#4ea3e8]" title={MOST_ACTIVE_SOURCES[i % MOST_ACTIVE_SOURCES.length].source}>
                      {MOST_ACTIVE_SOURCES[i % MOST_ACTIVE_SOURCES.length].source}
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => {
                          onAddEvidence(i % 2 === 0 ? a.srcHost : a.user);
                        }}
                        className="rounded border border-[#4c366e] bg-[#2e2244] px-2 py-0.5 text-[10.5px] text-[#d1b5ff] hover:bg-[#3d2d59]"
                      >
                        + Investigation
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <Panel title="Risk Score Distribution by Band" theme="sp">
          <HBars
            data={[
              { name: "Critical (800+)", value: 7, color: "#e0322d", filterField: "sevBand" },
              { name: "High (400–799)", value: 11, color: "#f07a38", filterField: "sevBand" },
              { name: "Medium (150–399)", value: 19, color: "#d9b23c", filterField: "sevBand" },
              { name: "Low (1–149)", value: 42, color: "#3aa675", filterField: "sevBand" },
            ]}
            labelWidth={118}
            showTicks={false}
            max={48}
            formatValue={(v) => String(v)}
            onSelect={(d) => onToggleFilter("sevBand", d.name)}
            activeFilters={filters}
            height={156}
          />
          <div className="mt-1 flex items-center justify-between border-t border-[#32353b] pt-2 text-[11px] text-[#9aa1ab]">
            <span>Risky users: <b className="text-white">14</b></span>
            <span>Risky systems: <b className="text-white">20</b></span>
            <span>Other: <b className="text-white">0</b></span>
          </div>
        </Panel>
      </div>

      {/* Sticky Splunk Investigation Bar */}
      <div className="sticky bottom-[34px] z-40 -mx-4 mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-[#34373d] bg-[#141518] px-4 py-2.5 shadow-[0_-4px_16px_rgba(0,0,0,0.45)] sm:-mx-5 sm:px-5">
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <button
            onClick={onOpenCreateInvestigation}
            title="Create investigation"
            className="flex items-center gap-1 rounded-[2px] bg-[#2a2c32] px-2 py-1 text-[#d8dde5] hover:bg-[#3b2d5c] hover:text-white"
          >
            <Plus size={14} /> {investigation ? "Add" : ""}
          </button>
          {!investigation ? (
            <div className="flex flex-wrap items-center gap-1 text-[#b6bcc6]">
              <span>No investigation is currently loaded. Please create (+) or</span>
              <div className="relative">
                <button onClick={() => setLoadMenuOpen(!loadMenuOpen)} className="font-medium text-[#8e5cf6] hover:underline">
                  load an existing one
                </button>
                {loadMenuOpen && (
                  <div className="absolute bottom-full left-0 z-50 mb-2 w-[300px] rounded border border-[#3f4450] bg-[#1b1d22] py-1 shadow-2xl">
                    <div className="px-3 py-1 text-[10px] uppercase tracking-wider text-[#8a92a0]">Saved investigations</div>
                    {investigationsList.map((inv) => (
                      <button
                        key={inv.id}
                        onClick={() => {
                          onLoadInvestigationById(inv.id);
                          setLoadMenuOpen(false);
                        }}
                        className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[11.5px] text-[#dde3eb] hover:bg-[#2b243d]"
                      >
                        <span className="truncate">{inv.name}</span>
                        <span className="text-[10px] text-[#9c8ac9]">{inv.objects} obj</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <span>(<ChevronDown size={12} className="inline" />).</span>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <FolderOpen size={14} className="text-[#b185ff]" />
              <span className="font-semibold text-white">{investigation.name}</span>
              <span className="text-[#8f96a1]">|</span>
              <div className="flex flex-wrap items-center gap-1">
                {investigation.objects.map((o) => (
                  <span key={o} className="rounded bg-[#33264d] px-2 py-0.5 font-mono text-[10.5px] text-[#d8c5ff]">{o}</span>
                ))}
              </div>
            </div>
          )}
        </div>
        {investigation && (
          <div className="flex items-center gap-2">
            <button onClick={exportInvestigationCsv} className="flex items-center gap-1 rounded bg-[#2c2e35] px-2.5 py-1 text-[11px] text-[#d5d9e0] hover:bg-[#3b3e47]">
              <Download size={12} /> Export CSV
            </button>
            <button onClick={onCloseInvestigation} className="flex items-center gap-1 rounded bg-[#2c2e35] px-2.5 py-1 text-[11px] text-[#d5d9e0] hover:bg-[#4a2d32]">
              <X size={12} /> Close
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
