import React, { useMemo, useState } from "react";
import { ArrowUpRight, Crosshair, Plus, ShieldAlert } from "lucide-react";
import { Panel, SeverityBadge, StatusPill } from "../components/Panel";
import { HBars, MultiLineChart, PieWithLeaders, WorldThreatMap } from "../components/charts";
import {
  ALARMS_30D,
  LOG_SOURCE_HEALTH,
  MITRE_MATRIX,
  TOP_ALARMS_LABELS,
  TOP_ALARMS_SERIES,
  TOP_APPLICATIONS,
  TOP_CLASSIFICATIONS,
  TOP_COMMON_EVENTS,
  TOP_COUNTRIES_IMPACTED,
  TOP_COUNTRIES_ORIGIN,
  TOP_ENTITY_LABELS,
  TOP_ENTITY_SERIES,
  TOP_IMPACTED_HOSTS,
  TOP_LOG_SOURCES,
  TOP_ORIGIN_HOSTS,
  TOP_ORIGIN_USERS,
} from "../data/socData";
import { DashboardCommonProps, filterAlertsByChips, hasFilter } from "./common";

export const AnalystDashboard: React.FC<DashboardCommonProps> = (props) => {
  const { filters, onToggleFilter, timeframe, alerts, onInspectAlert, onInspectEntity, onAddEvidence, notify, onGoAlarms } = props;
  const [activePanel, setActivePanel] = useState<string>("user"); // matches glowing Top User panel in reference
  const [hiddenAlarms, setHiddenAlarms] = useState<string[]>([]);

  const filteredAlerts = useMemo(() => filterAlertsByChips(alerts, filters), [alerts, filters]);
  const criticalCount = filteredAlerts.filter((a) => a.severity === "Critical").length;

  const mkFilterItems = (field: string, items: { name: string }[]) =>
    items.map((it) => ({
      label: it.name,
      active: hasFilter(filters, field, it.name),
      onClick: () => onToggleFilter(field, it.name),
    }));

  const pProps = (id: string) => ({
    active: activePanel === id,
    onActivate: () => setActivePanel((p) => (p === id ? "" : id)),
  });

  return (
    <div className="bg-[#0e1013] px-4 pt-3 pb-24 sm:px-5">
      {/* Added Missing Thing: Executive Triage & SLA KPI strip */}
      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {[
          { label: "Total Alarms", val: filters.length ? String(filteredAlerts.length) : "1,428", sub: "-4.2% vs prev 9h", tone: "#4ade80", accent: "#38bdf8" },
          { label: "Critical Alarms", val: String(Math.max(criticalCount, filters.length ? 0 : 24)), sub: "Needs Tier-2 review", tone: "#f87171", accent: "#ef4444" },
          { label: "High Severity", val: String(filters.length ? filteredAlerts.filter((a) => a.severity === "High").length : 140), sub: "9.8% of volume", tone: "#fb923c", accent: "#f97316" },
          { label: "Mean Time to Acknowledge", val: "3m 41s", sub: "-38s faster", tone: "#4ade80", accent: "#22c55e" },
          { label: "Mean Time to Resolve", val: "27m 14s", sub: "Target < 45m", tone: "#4ade80", accent: "#22c55e" },
          { label: "SLA Compliance", val: "96.8%", sub: "1,382 / 1,428 met", tone: "#4ade80", accent: "#00a3ff" },
        ].map((k) => (
          <div key={k.label} className="rounded-[2px] border border-[#232932] bg-[#15181d] px-3.5 py-2.5 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="truncate text-[11px] font-medium text-[#96a1af]">{k.label}</span>
              <span className="h-4 w-[2px]" style={{ background: k.accent }} />
            </div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span className="tabular text-[24px] font-bold tracking-tight text-white">{k.val}</span>
              <span className="truncate text-[10px]" style={{ color: k.tone }}>
                {k.sub}
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* Row 1 — Alarms by Day Past 30 Days & Top Alarms */}
      <div className="mb-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel
          title="Alarms by Day Past 30 Days"
          subtitle="Last 30 Days"
          theme="lr"
          {...pProps("alarms30")}
        >
          <MultiLineChart
            series={[{ name: "Alarms", color: "#c42121", values: ALARMS_30D.map((d) => d.value) }]}
            labels={ALARMS_30D.map((d) => d.label)}
            yTicks={[10, 100, 1000]}
            logScale
            minValue={10}
            maxDomain={1150}
            formatTick={(v) => (v === 1000 ? "1.0k" : String(v))}
            height={204}
            lineWidth={2}
            xTicks={[
              { index: 1, text: "Mar 03" },
              { index: 8, text: "Mar 10" },
              { index: 15, text: "Mar 17" },
              { index: 22, text: "Mar 24" },
              { index: 29, text: "Mar 31" },
            ]}
            rightLabels={[{ text: "Alarms", color: "#c42121", value: 64 }]}
            rightLabelWidth={48}
            endColor="#c42121"
          />
        </Panel>

        <Panel
          title="Top Alarms"
          subtitle={timeframe}
          theme="lr"
          {...pProps("topAlarms")}
          filterItems={mkFilterItems("alarmName", TOP_ALARMS_SERIES.map((s) => ({ name: s.name })))}
        >
          <div className="flex items-stretch gap-2">
            <div className="min-w-0 flex-1">
              <MultiLineChart
                series={TOP_ALARMS_SERIES}
                labels={TOP_ALARMS_LABELS}
                yTicks={[0, 7, 14, 21, 28, 35]}
                maxDomain={36}
                minValue={0}
                formatTick={(v) => String(Math.round(v))}
                height={204}
                xTicks={[
                  { index: 0, text: "03 AM" },
                  { index: 12, text: "06 AM" },
                  { index: 24, text: "09 AM" },
                ]}
                activeFilters={filters}
                onSelectSeries={(s) => onToggleFilter("alarmName", s.name)}
                hiddenSeries={hiddenAlarms}
              />
            </div>
            {/* Right-hand colored legend exactly like LogRhythm */}
            <div className="flex w-[164px] shrink-0 flex-col justify-center gap-[5px] py-1">
              {TOP_ALARMS_SERIES.map((s) => {
                const activeF = hasFilter(filters, "alarmName", s.name);
                return (
                  <div key={s.name} className="flex items-center justify-between gap-1">
                    <button
                      type="button"
                      title={`${s.fullName || s.name} — click to filter`}
                      onClick={() => onToggleFilter("alarmName", s.name)}
                      onDoubleClick={() => setHiddenAlarms((prev) => (prev.includes(s.name) ? prev.filter((x) => x !== s.name) : [...prev, s.name]))}
                      className={`truncate text-left text-[10.5px] font-medium leading-tight transition-all hover:underline ${
                        activeF ? "underline decoration-white" : ""
                      }`}
                      style={{ color: s.color, opacity: hiddenAlarms.includes(s.name) ? 0.35 : 1 }}
                    >
                      {s.name}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        </Panel>
      </div>

      {/* Row 2 — Top Classification, Top Common Event, Top User (Origin) Ident... */}
      <div className="mb-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        <Panel
          title="Top Classification"
          subtitle={timeframe}
          theme="lr"
          {...pProps("classification")}
          filterItems={mkFilterItems("classification", TOP_CLASSIFICATIONS)}
        >
          <PieWithLeaders
            data={TOP_CLASSIFICATIONS}
            inner={0.52}
            height={240}
            startAngle={-90}
            labelColor="#d2dae4"
            leaderColor="#6c7684"
            labelFontSize={11}
            fixedSlots={{
              left: ["Denial of Service", "Attack", "Authentication Failure", "Access Failure", "Malware", "Account Created", "Suspicious Vulnerability"],
              right: ["Reconnaissance", "Access Granted"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("classification", d.name, d.color)}
          />
        </Panel>

        <Panel
          title="Top Common Event"
          subtitle={timeframe}
          theme="lr"
          {...pProps("commonEvent")}
          filterItems={mkFilterItems("commonEvent", TOP_COMMON_EVENTS)}
        >
          <HBars
            data={TOP_COMMON_EVENTS}
            labelWidth={170}
            ticks={[0, 5000, 10000, 15000]}
            max={17200}
            height={240}
            labelColor="#d5dde8"
            onSelect={(d) => onToggleFilter("commonEvent", d.name, d.color)}
            activeFilters={filters}
          />
        </Panel>

        <Panel
          title="Top User (Origin) Ident..."
          subtitle={timeframe}
          theme="lr"
          {...pProps("user")}
          filterItems={mkFilterItems("user", TOP_ORIGIN_USERS)}
          headerExtra={
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onInspectEntity("user", "(administrator)");
              }}
              className="mr-1 flex items-center gap-1 rounded border border-[#2e3c4f] bg-[#152130] px-1.5 py-0.5 text-[10px] text-[#7cc4ff] hover:bg-[#1d3047]"
              title="Open privileged user in Inspector"
            >
              <Crosshair size={11} /> Investigate
            </button>
          }
        >
          <HBars
            data={TOP_ORIGIN_USERS}
            labelWidth={122}
            ticks={[0, 5000, 10000]}
            max={15200}
            height={240}
            barRatio={0.32}
            labelColor="#d8e2ee"
            onSelect={(d) => onToggleFilter("user", d.name)}
            activeFilters={filters}
          />
        </Panel>
      </div>

      {/* Row 3 — Top Host (Origin), Top Host (Impacted), Top Application, Top Log Source Type */}
      <div className="mb-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Panel
          title="Top Host (Origin)"
          subtitle={timeframe}
          theme="lr"
          {...pProps("srcHost")}
          filterItems={mkFilterItems("srcHost", TOP_ORIGIN_HOSTS)}
        >
          <HBars
            data={TOP_ORIGIN_HOSTS}
            labelWidth={86}
            ticks={[0, 100, 200, 300, 400]}
            max={505}
            formatValue={(v) => String(v)}
            formatTick={(v) => String(Math.round(v))}
            height={246}
            onSelect={(d) => onToggleFilter("srcHost", d.name)}
            activeFilters={filters}
          />
        </Panel>

        <Panel
          title="Top Host (Impacted)"
          subtitle={timeframe}
          theme="lr"
          {...pProps("dstHost")}
          filterItems={mkFilterItems("dstHost", TOP_IMPACTED_HOSTS)}
        >
          <PieWithLeaders
            data={TOP_IMPACTED_HOSTS}
            inner={0.5}
            height={246}
            startAngle={-50}
            padAngle={1}
            labelColor="#e4dcc8"
            leaderColor="#6f6852"
            labelFontSize={9.5}
            fixedSlots={{
              left: ["webserver2", "ftpserver01", "erp-app-01", "db-prod-02"],
              right: ["mailserver.a", "10.10.8.14", "vpn-gw-01", "dc02.corp"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("dstHost", d.name)}
          />
        </Panel>

        <Panel
          title="Top Application"
          subtitle={timeframe}
          theme="lr"
          {...pProps("application")}
          filterItems={mkFilterItems("application", TOP_APPLICATIONS)}
        >
          <HBars
            data={TOP_APPLICATIONS}
            labelWidth={154}
            ticks={[0, 1000, 2000]}
            max={2260}
            height={246}
            onSelect={(d) => onToggleFilter("application", d.name)}
            activeFilters={filters}
          />
        </Panel>

        <Panel
          title="Top Log Source Type"
          subtitle={timeframe}
          theme="lr"
          {...pProps("logSource")}
          filterItems={mkFilterItems("logSource", TOP_LOG_SOURCES)}
        >
          <HBars
            data={TOP_LOG_SOURCES}
            labelWidth={154}
            ticks={[0, 20000, 40000, 60000, 80000]}
            max={86500}
            height={246}
            onSelect={(d) => onToggleFilter("logSource", d.name)}
            activeFilters={filters}
          />
        </Panel>
      </div>

      {/* Row 4 — Top Country (Origin), Top Country (Impacted), Top Entity (Impacted) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <Panel
          title="Top Country (Origin)"
          subtitle={timeframe}
          theme="lr"
          {...pProps("cOrigin")}
          filterItems={mkFilterItems("countryOrigin", TOP_COUNTRIES_ORIGIN)}
        >
          <PieWithLeaders
            data={TOP_COUNTRIES_ORIGIN}
            inner={0.52}
            height={222}
            startAngle={-85}
            labelColor="#cdd9d9"
            leaderColor="#587173"
            labelFontSize={10}
            fixedSlots={{
              left: ["Netherlands", "Canada", "Brazil", "France", "South Korea", "Germany", "Japan", "United Kingdom", "China"],
              right: ["United States"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("countryOrigin", d.name)}
          />
        </Panel>

        <Panel
          title="Top Country (Impacted)"
          subtitle={timeframe}
          theme="lr"
          {...pProps("cImpacted")}
          filterItems={mkFilterItems("countryImpacted", TOP_COUNTRIES_IMPACTED)}
        >
          <PieWithLeaders
            data={TOP_COUNTRIES_IMPACTED}
            inner={0.52}
            height={222}
            startAngle={-90}
            labelColor="#cdd9d9"
            leaderColor="#587173"
            labelFontSize={10}
            fixedSlots={{
              left: ["Hong Kong", "Germany", "Netherlands", "France", "Singapore", "Ireland", "Australia", "Thailand"],
              right: ["United Kingdom", "United States"],
            }}
            activeFilters={filters}
            onSelect={(d) => onToggleFilter("countryImpacted", d.name)}
          />
        </Panel>

        <Panel
          title="Top Entity (Impacted)"
          subtitle={timeframe}
          theme="lr"
          className="lg:col-span-2"
          {...pProps("entity")}
          filterItems={mkFilterItems("entity", TOP_ENTITY_SERIES)}
        >
          <MultiLineChart
            series={TOP_ENTITY_SERIES}
            labels={TOP_ENTITY_LABELS}
            yTicks={[0, 163, 326, 489, 652, 815]}
            maxDomain={815}
            minValue={0}
            formatTick={(v) => String(v)}
            height={222}
            xTicks={[
              { index: 0, text: "03 AM" },
              { index: 18, text: "06 AM" },
              { index: 36, text: "09 AM" },
            ]}
            rightLabels={[
              { text: "Global Entity", color: "#9fa936", value: 605 },
              { text: "Primary Site", color: "#c6a983", value: 195 },
              { text: "EchoTestEntity", color: "#7b8c42", value: 20 },
            ]}
            rightLabelWidth={96}
            activeFilters={filters}
            onSelectSeries={(s) => onToggleFilter("entity", s.name)}
          />
        </Panel>
      </div>

      {/* ================= Missing Things Added Below ================= */}
      <div className="mt-6 mb-3 flex items-center gap-2.5 px-1">
        <ShieldAlert size={15} className="text-[#38bdf8]" />
        <h2 className="text-[12.5px] font-semibold uppercase tracking-wider text-[#cbd5e1]">Operational Response & Threat Coverage</h2>
        <span className="h-px flex-1 bg-[#232b36]" />
        <span className="text-[11px] text-[#6e7d8f]">Added to Defense Ops Platform</span>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-5">
        {/* Live Alarms Triage Queue */}
        <div className="rounded-[2px] border border-[#242b36] bg-[#13171d] xl:col-span-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#262e3a] px-4 py-3">
            <div className="flex items-center gap-2.5">
              <h3 className="text-[13px] font-semibold text-white">Active Alarms Triage Queue</h3>
              <span className="rounded bg-[#1e2d40] px-1.5 py-0.5 font-mono text-[10px] text-[#6ec3ff]">{filteredAlerts.length} matching</span>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={onGoAlarms}
                className="flex items-center gap-1 rounded border border-[#2e4d6e] bg-[#152438] px-2 py-1 text-[11px] text-[#7cc4ff] hover:bg-[#1c314d]"
              >
                Open Alarm Workbench <ArrowUpRight size={12} />
              </button>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11.5px]">
              <thead>
                <tr className="border-b border-[#232b36] bg-[#161b23] text-[10.5px] uppercase tracking-wider text-[#8491a1]">
                  <th className="px-3 py-2 font-medium">Severity</th>
                  <th className="px-3 py-2 font-medium">Alarm Rule</th>
                  <th className="px-3 py-2 font-medium">Origin Host</th>
                  <th className="px-3 py-2 font-medium">User</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Time</th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.slice(0, 7).map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onInspectAlert(a)}
                    className="cursor-pointer border-b border-[#1c232d] transition-colors last:border-0 hover:bg-[#1a2433]"
                  >
                    <td className="px-3 py-2 whitespace-nowrap"><SeverityBadge severity={a.severity} small /></td>
                    <td className="max-w-[230px] truncate px-3 py-2 font-medium text-[#e2e8f0]" title={a.name}>{a.name}</td>
                    <td className="px-3 py-2 font-mono text-[#9cc8f2]">{a.srcHost}</td>
                    <td className="max-w-[120px] truncate px-3 py-2 text-[#b9c5d3]">{a.user}</td>
                    <td className="px-3 py-2 whitespace-nowrap"><StatusPill status={a.status} /></td>
                    <td className="px-3 py-2 font-mono text-[#8c99a8]">{a.time}</td>
                  </tr>
                ))}
                {filteredAlerts.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-[#8b98a8]">No alarms match current filters. Clear filters to restore.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Live Global Threat Map */}
        <Panel title="Live Global Threat Origins" subtitle="GeoIP Attribution" theme="lr" className="xl:col-span-2" {...pProps("map")}>
          <WorldThreatMap
            activeFilters={filters}
            onSelect={(c) => onToggleFilter("countryOrigin", c, "#38bdf8")}
          />
        </Panel>
      </div>

      {/* MITRE ATT&CK Coverage Heatmap + Log Source Health */}
      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel
          title="MITRE ATT&CK Tactic & Technique Coverage"
          subtitle="Observed detections by kill-chain phase"
          theme="lr"
          className="xl:col-span-2"
          {...pProps("mitre")}
          headerExtra={
            <button
              onClick={() => { onAddEvidence("MITRE ATT&CK coverage snapshot"); notify("MITRE coverage snapshot pinned to Current Case"); }}
              className="flex items-center gap-1 rounded border border-[#2e3c4f] px-1.5 py-0.5 text-[10px] text-[#9cc8f2] hover:bg-[#1a2534]"
            >
              <Plus size={11} /> Pin evidence
            </button>
          }
        >
          <div className="pb-1">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {MITRE_MATRIX.map((col) => {
                const maxC = Math.max(...col.techniques.map((t) => t.count));
                const activeT = hasFilter(filters, "tactic", col.tactic);
                return (
                  <div key={col.id} className="flex flex-col gap-1.5">
                    <button
                      type="button"
                      onClick={() => onToggleFilter("tactic", col.tactic)}
                      className={`rounded-[2px] border px-1.5 py-1.5 text-left transition-all hover:border-[#38bdf8] ${
                        activeT ? "border-[#38bdf8] bg-[#173049]" : "border-[#2c3746] bg-[#1b2431]"
                      }`}
                    >
                      <div className="font-mono text-[9px] text-[#6ea8d8]">{col.id}</div>
                      <div className="mt-0.5 truncate text-[10px] font-semibold text-[#e2e8f0]" title={col.tactic}>{col.tactic}</div>
                    </button>
                    {col.techniques.map((t) => {
                      const alpha = 0.12 + (t.count / maxC) * 0.42;
                      return (
                        <button
                          key={t.name}
                          type="button"
                          onClick={() => onInspectEntity("technique", t.name)}
                          className="rounded-[2px] border border-[#253140] px-1.5 py-1.5 text-left transition-transform hover:scale-[1.03] hover:border-[#38bdf8]"
                          style={{ background: `rgba(0, 148, 225, ${alpha})` }}
                          title={`${t.name} — ${t.count} detections (click to investigate)`}
                        >
                          <div className="truncate text-[10px] font-medium text-[#eef6ff]">{t.name}</div>
                          <div className="mt-0.5 font-mono text-[10px] font-bold text-[#bfe3ff]">{t.count}</div>
                        </button>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          </div>
        </Panel>

        <Panel
          title="Log Source Ingestion Health"
          subtitle="Live pipeline telemetry"
          theme="lr"
          {...pProps("health")}
        >
          <div className="space-y-2.5 pt-1">
            {LOG_SOURCE_HEALTH.map((s) => {
              const isSel = hasFilter(filters, "logSource", s.name);
              return (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => onToggleFilter("logSource", s.name)}
                  className={`w-full rounded-[2px] border px-3 py-2 text-left transition-colors ${
                    isSel ? "border-[#38bdf8] bg-[#152636]" : "border-[#252e3a] bg-[#151a22] hover:border-[#36475c]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[11px] font-medium text-[#dfe7f1]" title={s.name}>{s.name}</span>
                    <span className="flex shrink-0 items-center gap-1 text-[10px]" style={{ color: s.color }}>
                      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.color }} />
                      {s.status}
                    </span>
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-[#8b98a8]">
                    <span>Rate <b className="font-mono text-[#cbd5e1]">{s.eps} EPS</b></span>
                    <span>Lag <b className="font-mono text-[#cbd5e1]">{s.lag}</b></span>
                  </div>
                  <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-[#222b37]">
                    <div className="h-full rounded-full" style={{ width: `${s.pct}%`, background: s.color }} />
                  </div>
                </button>
              );
            })}
          </div>
        </Panel>
      </div>
    </div>
  );
};
