import React, { useMemo, useState } from "react";
import {
  ChevronDown, ChevronRight, Download, FileBarChart, FilePlus2, FolderOpen, Plus, Search, ShieldCheck, Terminal,
} from "lucide-react";
import { FilterSelect, SeverityBadge, StatusPill } from "../components/Panel";
import {
  ADVERSARY_TECHNIQUES,
  ALARMS_30D,
  AlertItem,
  AlertStatus,
  CaseItem,
  LOG_DATASET,
  LogLine,
  MOST_ACTIVE_SOURCES,
  RISK_OBJECTS_TABLE,
  Severity,
  TOP_COMMON_EVENTS,
} from "../data/socData";

/* ===================== ALARMS WORKBENCH ===================== */
export const AlarmsView: React.FC<{
  alerts: AlertItem[];
  onInspectAlert: (a: AlertItem) => void;
  onUpdateAlertStatus: (id: string, s: AlertStatus) => void;
  onBulkStatus: (ids: string[], s: AlertStatus) => void;
  onAddEvidence: (e: string) => void;
  notify: (m: string) => void;
}> = ({ alerts, onInspectAlert, onUpdateAlertStatus, onBulkStatus, onAddEvidence, notify }) => {
  const [sevFilter, setSevFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("");
  const [clsFilter, setClsFilter] = useState("");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [page, setPage] = useState(1);

  const counts = useMemo(() => ({
    All: alerts.length,
    Critical: alerts.filter((a) => a.severity === "Critical").length,
    High: alerts.filter((a) => a.severity === "High").length,
    Medium: alerts.filter((a) => a.severity === "Medium").length,
    Low: alerts.filter((a) => a.severity === "Low").length,
  }), [alerts]);

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (sevFilter !== "All" && a.severity !== sevFilter) return false;
      if (statusFilter && a.status !== statusFilter) return false;
      if (clsFilter && a.classification !== clsFilter) return false;
      if (q && !`${a.name} ${a.srcHost} ${a.user} ${a.dstHost} ${a.id}`.toLowerCase().includes(q.toLowerCase())) return false;
      return true;
    });
  }, [alerts, sevFilter, statusFilter, clsFilter, q]);

  const pageSize = 14;
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const cur = Math.min(page, pages);
  const rows = filtered.slice((cur - 1) * pageSize, cur * pageSize);
  const classes = Array.from(new Set(alerts.map((a) => a.classification)));

  return (
    <div className="min-h-[calc(100vh-150px)] bg-[#0e1013] px-5 pt-4 pb-24">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold text-white">Alarms Workbench</h1>
          <p className="text-[12px] text-[#8d98a6]">Triage correlated alarms, bulk assign and escalate to investigations.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {selected.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 rounded border border-[#2e4159] bg-[#132031] px-2.5 py-1.5 text-[11px] text-[#9cc8ff]">
              <span>{selected.length} selected:</span>
              <button onClick={() => { onBulkStatus(selected, "In Progress"); setSelected([]); }} className="rounded bg-[#213c5c] px-2 py-0.5 hover:bg-[#2b4d77]">Acknowledge</button>
              <button onClick={() => { onBulkStatus(selected, "Escalated"); setSelected([]); }} className="rounded bg-[#392c58] px-2 py-0.5 text-[#d5b8ff] hover:bg-[#4a3970]">Escalate</button>
              <button onClick={() => { onBulkStatus(selected, "Closed"); setSelected([]); }} className="rounded bg-[#1f3f2f] px-2 py-0.5 text-[#8ee6b0] hover:bg-[#285440]">Close</button>
            </div>
          )}
        </div>
      </div>

      <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
        {(["All", "Critical", "High", "Medium", "Low"] as const).map((s) => {
          const colors: Record<string, string> = { All: "#38bdf8", Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#3b82f6" };
          const on = sevFilter === s;
          return (
            <button
              key={s}
              onClick={() => { setSevFilter(s); setPage(1); }}
              className={`flex items-center justify-between rounded-[2px] border px-4 py-3 text-left transition-all ${on ? "border-[#38bdf8] bg-[#17283b]" : "border-[#252d38] bg-[#151920] hover:border-[#3a485c]"}`}
            >
              <span className="text-[12px] font-medium text-[#d2dbe6]">{s === "All" ? "All Alarms" : `${s} Severity`}</span>
              <span className="font-mono text-[20px] font-bold" style={{ color: colors[s] }}>{counts[s]}</span>
            </button>
          );
        })}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-3 rounded border border-[#252d38] bg-[#151920] px-3 py-2.5">
        <div className="relative min-w-[220px] flex-1 max-w-md">
          <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#7d8a9b]" />
          <input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search rule, host, user, ID..." className="h-8 w-full rounded border border-[#2e3745] bg-[#0f1319] pl-8 pr-3 text-[12px] text-white outline-none focus:border-[#38bdf8]" />
        </div>
        <div className="w-[200px]">
          <FilterSelect options={classes} value={clsFilter} onChange={(v) => { setClsFilter(v); setPage(1); }} placeholder="All Classifications" dark="#0f1319" />
        </div>
        <div className="w-[180px]">
          <FilterSelect options={["Open", "In Progress", "Escalated", "Closed"]} value={statusFilter} onChange={(v) => { setStatusFilter(v); setPage(1); }} placeholder="All Statuses" dark="#0f1319" />
        </div>
      </div>

      <div className="overflow-x-auto rounded border border-[#252d38] bg-[#13171d]">
        <table className="w-full text-left text-[11.5px]">
          <thead>
            <tr className="border-b border-[#28313e] bg-[#171c24] text-[10.5px] uppercase tracking-wider text-[#8e9bad]">
              <th className="px-3 py-2.5">
                <input
                  type="checkbox"
                  checked={rows.length > 0 && rows.every((r) => selected.includes(r.id))}
                  onChange={(e) => {
                    if (e.target.checked) setSelected((s) => Array.from(new Set([...s, ...rows.map((r) => r.id)])));
                    else setSelected((s) => s.filter((id) => !rows.some((r) => r.id === id)));
                  }}
                />
              </th>
              <th className="px-3 py-2.5 font-medium">Severity</th>
              <th className="px-3 py-2.5 font-medium">Alarm Rule</th>
              <th className="px-3 py-2.5 font-medium">Classification</th>
              <th className="px-3 py-2.5 font-medium">Origin Host</th>
              <th className="px-3 py-2.5 font-medium">Origin User</th>
              <th className="px-3 py-2.5 font-medium">Impacted</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 font-medium">Time</th>
              <th className="px-3 py-2.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className="border-b border-[#1e2530] last:border-0 hover:bg-[#1a2332]">
                <td className="px-3 py-2"><input type="checkbox" checked={selected.includes(a.id)} onChange={() => setSelected((s) => (s.includes(a.id) ? s.filter((x) => x !== a.id) : [...s, a.id]))} /></td>
                <td className="px-3 py-2"><SeverityBadge severity={a.severity} small /></td>
                <td className="max-w-[230px] px-3 py-2">
                  <button onClick={() => onInspectAlert(a)} className="block max-w-full truncate text-left font-medium text-[#e3eaf3] hover:text-[#5eb8ff] hover:underline">{a.name}</button>
                  <span className="font-mono text-[10px] text-[#748296]">{a.id}</span>
                </td>
                <td className="px-3 py-2 text-[#b7c4d4]">{a.classification}</td>
                <td className="px-3 py-2 font-mono text-[#9cc8f2]">{a.srcHost}</td>
                <td className="max-w-[130px] truncate px-3 py-2 text-[#cbd5e1]">{a.user}</td>
                <td className="px-3 py-2 text-[#b7c4d4]">{a.dstHost}</td>
                <td className="px-3 py-2"><StatusPill status={a.status} /></td>
                <td className="px-3 py-2 font-mono text-[#8e9bad]">{a.time}</td>
                <td className="px-3 py-2 text-right whitespace-nowrap">
                  <button onClick={() => onInspectAlert(a)} className="mr-2 text-[#5eb8ff] hover:underline">Investigate</button>
                  {a.status !== "Closed" ? (
                    <button onClick={() => { onUpdateAlertStatus(a.id, "Closed"); notify(`${a.id} closed`); }} className="text-[#7ee2a8] hover:underline">Close</button>
                  ) : (
                    <button onClick={() => onAddEvidence(a.name)} className="text-[#b79cff] hover:underline">+ Case</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-3 flex items-center justify-between text-[12px] text-[#93a0b2]">
        <span>Showing {rows.length === 0 ? 0 : (cur - 1) * pageSize + 1}–{Math.min(filtered.length, cur * pageSize)} of {filtered.length} alarms</span>
        <div className="flex items-center gap-2">
          <button disabled={cur === 1} onClick={() => setPage(cur - 1)} className="rounded border border-[#2e3745] px-2.5 py-1 disabled:opacity-40">Previous</button>
          <span className="font-mono text-white">{cur} / {pages}</span>
          <button disabled={cur === pages} onClick={() => setPage(cur + 1)} className="rounded border border-[#2e3745] px-2.5 py-1 disabled:opacity-40">Next</button>
        </div>
      </div>
    </div>
  );
};

/* ===================== CASES ===================== */
export const CasesView: React.FC<{
  cases: CaseItem[];
  currentCaseId: string;
  onSelectCase: (id: string) => void;
  onCreateCase: (title: string, priority: CaseItem["priority"], notes: string) => void;
  onOpenCaseDrawer: () => void;
}> = ({ cases, currentCaseId, onSelectCase, onCreateCase, onOpenCaseDrawer }) => {
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState("");
  const [priority, setPriority] = useState<CaseItem["priority"]>("High");
  const [notes, setNotes] = useState("");
  const [filter, setFilter] = useState("All");

  const shown = cases.filter((c) => filter === "All" || c.status === filter);

  return (
    <div className="min-h-[calc(100vh-150px)] bg-[#0e1013] px-5 pt-5 pb-24">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[18px] font-semibold text-white">Cases & Investigations</h1>
          <p className="text-[12px] text-[#8d98a6]">Track evidence, investigation notes and response tasks linked to Current Case.</p>
        </div>
        <div className="flex items-center gap-2">
          <FilterSelect options={["New", "In Progress", "On Hold", "Resolved"]} value={filter === "All" ? "" : filter} onChange={(v) => setFilter(v || "All")} placeholder="All statuses" />
          <button onClick={() => setShowForm(!showForm)} className="flex items-center gap-1.5 rounded bg-[#0284c7] px-3 py-2 text-[12px] font-medium text-white hover:bg-[#0ea5e9]">
            <Plus size={14} /> New Case
          </button>
        </div>
      </div>

      {showForm && (
        <div className="mb-5 rounded border border-[#2c3b52] bg-[#151d29] p-4">
          <h3 className="mb-3 text-[13px] font-semibold text-white">Create New Case</h3>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Case title..." className="h-9 rounded border border-[#334155] bg-[#0d1219] px-3 text-[12px] text-white outline-none focus:border-[#38bdf8] md:col-span-2" />
            <select value={priority} onChange={(e) => setPriority(e.target.value as CaseItem["priority"])} className="h-9 rounded border border-[#334155] bg-[#0d1219] px-3 text-[12px] text-white outline-none">
              {["Critical", "High", "Medium", "Low"].map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <div className="flex items-end justify-end gap-2">
              <button onClick={() => setShowForm(false)} className="h-9 rounded border border-[#334155] px-3 text-[12px] text-[#b0bccb]">Cancel</button>
              <button
                onClick={() => {
                  if (!title.trim()) return;
                  onCreateCase(title.trim(), priority, notes);
                  setTitle(""); setNotes(""); setShowForm(false);
                }}
                className="h-9 rounded bg-[#0284c7] px-4 text-[12px] font-medium text-white hover:bg-[#0ea5e9]"
              >
                Create
              </button>
            </div>
            <textarea value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Initial notes..." className="rounded border border-[#334155] bg-[#0d1219] px-3 py-2 text-[12px] text-white outline-none md:col-span-4" rows={2} />
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {shown.map((c) => {
          const isCur = c.id === currentCaseId;
          return (
            <div key={c.id} className={`flex flex-col justify-between rounded-[3px] border p-4 transition-all ${isCur ? "border-[#38bdf8] bg-[#142030]" : "border-[#252d38] bg-[#141920] hover:border-[#3b495c]"}`}>
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="font-mono text-[11px] text-[#7ec8ff]">{c.id}</span>
                  <StatusPill status={c.status} />
                </div>
                <h3 className="mb-2 text-[13.5px] font-semibold leading-snug text-white">{c.title}</h3>
                <p className="mb-3 line-clamp-3 text-[11.5px] leading-relaxed text-[#98a5b5]">{c.notes}</p>
                <div className="mb-3 flex flex-wrap gap-1">
                  {c.evidence.map((ev) => (
                    <span key={ev} className="max-w-full truncate rounded bg-[#1f2a38] px-1.5 py-0.5 font-mono text-[10px] text-[#a8d3ff]">{ev}</span>
                  ))}
                </div>
              </div>
              <div className="flex items-center justify-between border-t border-[#232b37] pt-3 text-[11px] text-[#8b98a8]">
                <span>{c.owner} · {c.priority}</span>
                <button
                  onClick={() => {
                    onSelectCase(c.id);
                    onOpenCaseDrawer();
                  }}
                  className="flex items-center gap-1 font-medium text-[#5eb8ff] hover:underline"
                >
                  <FolderOpen size={12} /> Open
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

/* ===================== SEARCHES / THREAT HUNT ===================== */
export const SearchesView: React.FC<{ initialQuery: string; onInspectEntity: (kind: "user" | "host" | "ip", val: string) => void; notify: (m: string) => void }> = ({
  initialQuery, onInspectEntity, notify,
}) => {
  const [query, setQuery] = useState(initialQuery);
  const [applied, setApplied] = useState(initialQuery);
  const [mode, setMode] = useState<"SPL" | "KQL">("SPL");
  const [expanded, setExpanded] = useState<string | null>(null);

  React.useEffect(() => {
    setQuery(initialQuery);
    setApplied(initialQuery);
  }, [initialQuery]);

  const presets = [
    { label: "PowerShell encoded commands", q: 'PowerShell OR encoded' },
    { label: "Authentication failures", q: "status=Failure" },
    { label: "Malware detections", q: "classification=Malware" },
    { label: "Admin activity", q: 'user="(administrator)"' },
    { label: "Reconnaissance sweeps", q: "classification=Reconnaissance" },
  ];

  const results = useMemo(() => {
    const q = applied.trim();
    if (!q) return LOG_DATASET;
    const orParts = q.split(/\s+OR\s+/i);
    return LOG_DATASET.filter((l) => {
      const rec = l as unknown as Record<string, string>;
      return orParts.some((part) => {
        const andParts = part.trim().split(/\s+AND\s+|\s+/i).filter(Boolean);
        return andParts.every((token) => {
          const cleanTok = token.replace(/^['"]|['"]$/g, "");
          if (cleanTok.includes("=")) {
            const [kRaw, ...rest] = cleanTok.split("=");
            const v = rest.join("=").replace(/^["']|["']$/g, "").toLowerCase();
            const k = kRaw.toLowerCase().replace("src_ip", "srcip").replace("_ip", "ip");
            const fieldMap: Record<string, string> = {
              user: "user", host: "host", srcip: "srcip", src: "srcip", status: "status", classification: "classification",
              class: "classification", action: "action", technique: "technique", sourcetype: "logsource", logsource: "logsource",
            };
            const key = fieldMap[k] || k;
            const val = rec[key];
            return val ? val.toLowerCase().includes(v) : false;
          }
          const word = cleanTok.toLowerCase();
          if (!word || word.startsWith("index")) return true;
          return `${l.message} ${l.action} ${l.classification} ${l.host} ${l.user} ${l.srcIp} ${l.technique}`.toLowerCase().includes(word);
        });
      });
    });
  }, [applied]);

  const addTermToQuery = (field: string, val: string) => {
    const term = `${field}="${val}"`;
    const next = applied ? `${applied} AND ${term}` : term;
    setQuery(next);
    setApplied(next);
  };

  const histogram: [string, number][] = useMemo(() => {
    const buckets: Record<string, number> = {};
    results.forEach((r) => {
      const hh = r.time.split(" ")[1]?.slice(0, 2) + ":00";
      buckets[hh] = (buckets[hh] || 0) + 1;
    });
    return Object.entries(buckets).sort((a, b) => a[0].localeCompare(b[0]));
  }, [results]);

  const topField = (field: keyof LogLine, n = 6) => {
    const c: Record<string, number> = {};
    LOG_DATASET.forEach((l) => { c[l[field]] = (c[l[field]] || 0) + 1; });
    return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, n);
  };

  const exportCsv = () => {
    const rows = ["time,host,user,src_ip,classification,status,action,message"];
    results.forEach((r) => rows.push(`"${r.time}","${r.host}","${r.user}","${r.srcIp}","${r.classification}","${r.status}","${r.action}","${r.message.replace(/"/g, '""')}"`));
    const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "defense-ops-hunt-results.csv";
    a.click();
    URL.revokeObjectURL(url);
    notify(`Exported ${results.length} events to CSV`);
  };

  return (
    <div className="min-h-[calc(100vh-150px)] bg-[#17191d] px-5 pt-4 pb-24 text-[#d5dae2]">
      {/* Search header like Splunk/LogRhythm */}
      <div className="rounded border border-[#2d3138] bg-[#202226] p-3.5">
        <div className="mb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <h1 className="flex items-center gap-2 text-[15px] font-semibold text-white"><Terminal size={16} className="text-[#4ea3e8]" /> Threat Hunt & Log Search</h1>
            <div className="flex rounded border border-[#3b4048] bg-[#16181c] p-0.5 text-[11px]">
              {(["SPL", "KQL"] as const).map((m) => (
                <button key={m} onClick={() => setMode(m)} className={`rounded px-2.5 py-0.5 ${mode === m ? "bg-[#383d48] text-white" : "text-[#8f98a6]"}`}>{m}</button>
              ))}
            </div>
          </div>
          <span className="text-[11px] text-[#8d96a3]">Dataset: 180 indexed security events · Mar 30 – Mar 31, 2026 (UTC)</span>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && setApplied(query)}
            placeholder={mode === "SPL" ? 'index=security status=Failure user="admin" OR "PowerShell"' : 'classification == "Malware" or status == "Failure"'}
            className="h-10 flex-1 rounded border border-[#3a404c] bg-[#121418] px-3 font-mono text-[12.5px] text-[#7ee2ff] outline-none focus:border-[#4ea3e8]"
          />
          <button onClick={() => setApplied(query)} className="flex h-10 items-center justify-center gap-2 rounded bg-[#0b7fd4] px-5 text-[12.5px] font-semibold text-white hover:bg-[#1098f5]">
            <Search size={14} /> Search
          </button>
        </div>
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="text-[#8f98a6]">Quick hunts:</span>
          {presets.map((p) => (
            <button
              key={p.label}
              onClick={() => { setQuery(p.q); setApplied(p.q); }}
              className="rounded border border-[#353a44] bg-[#282b32] px-2 py-0.5 text-[#9fd0ff] hover:border-[#4ea3e8]"
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-[240px_1fr]">
        {/* Field sidebar */}
        <div className="space-y-3">
          <div className="rounded border border-[#2d3138] bg-[#202226] p-3">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#9aa3b0]">Selected Fields</div>
            {(["classification", "status"] as const).map((f) => (
              <div key={f} className="mb-3">
                <div className="mb-1 text-[11px] font-medium text-[#4ea3e8]">{f}</div>
                {topField(f, 5).map(([val, cnt]) => (
                  <button key={val} onClick={() => addTermToQuery(f, val)} className="flex w-full items-center justify-between rounded px-1.5 py-1 text-left text-[11px] text-[#d5dae2] hover:bg-[#2c3038]">
                    <span className="truncate">{val}</span>
                    <span className="font-mono text-[10px] text-[#8f98a6]">{cnt}</span>
                  </button>
                ))}
              </div>
            ))}
          </div>
          <div className="rounded border border-[#2d3138] bg-[#202226] p-3">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#9aa3b0]">Interesting Fields</div>
            {(["logSource", "host"] as const).map((f) => (
              <div key={f} className="mb-3">
                <div className="mb-1 text-[11px] font-medium text-[#4ea3e8]">{f === "logSource" ? "sourcetype" : "host"}</div>
                {topField(f, 5).map(([val, cnt]) => (
                  <button key={val} onClick={() => addTermToQuery(f, val)} className="flex w-full items-center justify-between gap-2 rounded px-1.5 py-1 text-left text-[11px] text-[#d5dae2] hover:bg-[#2c3038]">
                    <span className="truncate">{val}</span>
                    <span className="font-mono text-[10px] text-[#8f98a6]">{cnt}</span>
                  </button>
                ))}
              </div>
            ))}
          </div>
        </div>

        {/* Timeline + events */}
        <div className="min-w-0 rounded border border-[#2d3138] bg-[#202226]">
          <div className="border-b border-[#2d3138] p-3">
            <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#aab3bf]">
              <span><b className="text-white">{results.length}</b> events matching <span className="font-mono text-[#7ee2ff]">{applied || "*"}</span></span>
              <button onClick={exportCsv} className="flex items-center gap-1 rounded bg-[#2d313a] px-2 py-1 text-[11px] text-[#d5dae2] hover:bg-[#3a404c]">
                <Download size={11} /> Export CSV
              </button>
            </div>
            <div className="flex h-[76px] items-end gap-[2px]">
              {(histogram.length ? histogram : ([["12:00", 0]] as [string, number][])).map(([lbl, v]) => {
                const max = Math.max(...histogram.map((h) => h[1]), 1);
                return (
                  <div key={lbl} className="group relative flex h-full flex-1 flex-col justify-end">
                    <div className="w-full bg-[#2f8ef5] transition-colors group-hover:bg-[#64b5ff]" style={{ height: `${Math.max(2, (v / max) * 100)}%` }} title={`${lbl}: ${v} events`} />
                  </div>
                );
              })}
            </div>
          </div>
          <div className="divide-y divide-[#292d35]">
            {results.slice(0, 60).map((r) => (
              <div key={r.id} className="hover:bg-[#262a32]">
                <div
                  className="flex cursor-pointer items-center gap-3 px-3 py-2 text-[11.5px]"
                  onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                >
                  {expanded === r.id ? <ChevronDown size={13} className="shrink-0 text-[#7ee2ff]" /> : <ChevronRight size={13} className="shrink-0 text-[#7ee2ff]" />}
                  <span className="shrink-0 font-mono text-[#4ea3e8]">{r.time}</span>
                  <span className="shrink-0 font-mono text-[#c9d2dd]">{r.host}</span>
                  <span className={`shrink-0 rounded px-1.5 py-0 font-mono text-[10px] ${r.status === "Failure" ? "bg-red-500/15 text-red-300" : "bg-emerald-500/10 text-emerald-300"}`}>{r.classification}</span>
                  <span className="truncate text-[#d8dee8]">{r.message}</span>
                </div>
                {expanded === r.id && (
                  <div className="border-t border-[#2c313b] bg-[#16181c] px-4 py-3 font-mono text-[11px]">
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <div><span className="text-[#8a94a3]">user:</span> <button onClick={() => onInspectEntity("user", r.user)} className="text-[#4ea3e8] hover:underline">{r.user}</button></div>
                      <div><span className="text-[#8a94a3]">src_ip:</span> <button onClick={() => onInspectEntity("ip", r.srcIp)} className="text-[#4ea3e8] hover:underline">{r.srcIp}</button></div>
                      <div><span className="text-[#8a94a3]">action:</span> <span className="text-white">{r.action}</span></div>
                      <div><span className="text-[#8a94a3]">status:</span> <span className="text-white">{r.status}</span></div>
                      <div><span className="text-[#8a94a3]">sourcetype:</span> <span className="text-white">{r.logSource}</span></div>
                      <div><span className="text-[#8a94a3]">technique:</span> <span className="text-white">{r.technique}</span></div>
                    </div>
                    <div className="mt-2.5 rounded bg-[#0e1014] p-2.5 text-[#c6d0dc] break-all">
                      _raw: {r.time} {r.logSource} src={r.srcIp} host={r.host} user="{r.user}" action="{r.action}" classification="{r.classification}" status={r.status} msg="{r.message}"
                    </div>
                  </div>
                )}
              </div>
            ))}
            {results.length === 0 && <div className="px-5 py-12 text-center text-[#8d96a3]">0 events returned. Try one of the Quick hunts or a broader query such as <span className="font-mono text-[#7ee2ff]">*Failure*</span>.</div>}
          </div>
        </div>
      </div>
    </div>
  );
};

/* ===================== REPORTS ===================== */
function downloadBlob(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const ReportsView: React.FC<{ notify: (m: string) => void; alerts: AlertItem[] }> = ({ notify, alerts }) => {
  const cards = [
    { title: "Executive Risk & Alarm Summary", desc: "30-day alarm trajectory, risk KPIs, severity mix and SLA performance for CISO briefings.", tag: "Executive", file: "executive_summary.csv", gen: () => "Day,Alarms\n" + ALARMS_30D.map((d) => `${d.label},${d.value}`).join("\n") },
    { title: "Risk Score By Object Register", desc: "Highest scoring user and system risk objects with modifier source and event counts.", tag: "Risk Analysis", file: "risk_objects.csv", gen: () => "risk_object,type,risk_score,sources,count\n" + RISK_OBJECTS_TABLE.map((r) => `${r.riskObject},${r.riskType},${r.riskScore},${r.sources},${r.count}`).join("\n") },
    { title: "Most Active Detection Sources", desc: "Detection rules ranked by aggregated risk score and distinct risk objects impacted.", tag: "Risk Analysis", file: "active_sources.csv", gen: () => "source,risk_score,objects,count\n" + MOST_ACTIVE_SOURCES.map((r) => `"${r.source}",${r.riskScore},${r.objects},${r.count}`).join("\n") },
    { title: "Adversary Techniques Matrix", desc: "Sub-technique frequency mapped to MITRE ATT&CK identifiers for threat coverage review.", tag: "Threat Intel", file: "adversary_techniques.csv", gen: () => "technique_id,sub_technique,alerts\n" + ADVERSARY_TECHNIQUES.map((r) => `${r.id},"${r.sub}",${r.count}`).join("\n") },
    { title: "Top Common Log Events", desc: "High-volume event categories, reconnaissance noise and suspicious activity counts.", tag: "Operations", file: "common_events.csv", gen: () => "event,count\n" + TOP_COMMON_EVENTS.map((r) => `"${r.name}",${r.value}`).join("\n") },
    { title: "SOC Detections Triage Log", desc: "Complete export of current detections with status, assignee, tenant and risk score.", tag: "SOC Queue", file: "detections_triage.csv", gen: () => "id,name,severity,status,user,host,mitre,tenant,time\n" + alerts.map((a) => `${a.id},"${a.name}",${a.severity},${a.status},"${a.user}",${a.srcHost},${a.mitreId},"${a.tenant}",${a.time}`).join("\n") },
  ];

  return (
    <div className="min-h-[calc(100vh-150px)] bg-[#0e1013] px-5 pt-5 pb-24">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-[18px] font-semibold text-white"><FileBarChart size={19} className="text-[#5eb8ff]" /> Security & Compliance Reporting</h1>
          <p className="text-[12px] text-[#8d98a6]">Generate share-ready CSV datasets or standalone HTML executive briefs — works fully offline.</p>
        </div>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {cards.map((c) => (
          <div key={c.title} className="flex flex-col justify-between rounded-[3px] border border-[#252d38] bg-[#151a22] p-5">
            <div>
              <span className="inline-block rounded bg-[#1d2f44] px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-[#7ec8ff]">{c.tag}</span>
              <h3 className="mt-3 text-[15px] font-semibold text-white">{c.title}</h3>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[#97a4b5]">{c.desc}</p>
            </div>
            <div className="mt-5 flex flex-wrap gap-2 border-t border-[#232b37] pt-4">
              <button
                onClick={() => { downloadBlob(c.gen(), c.file, "text/csv;charset=utf-8;"); notify(`Downloaded ${c.file}`); }}
                className="flex items-center gap-1.5 rounded bg-[#0284c7] px-3 py-1.5 text-[11.5px] font-medium text-white hover:bg-[#0ea5e9]"
              >
                <Download size={12} /> Download CSV
              </button>
              <button
                onClick={() => {
                  const rowsHtml = c.gen().split("\n").filter(Boolean).map((line, i) => {
                    const cells = line.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/).map((x) => x.replace(/^"|"$/g, ""));
                    return `<tr>${cells.map((cell) => (i === 0 ? `<th>${cell}</th>` : `<td>${cell}</td>`)).join("")}</tr>`;
                  }).join("");
                  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${c.title} - Defense Ops Platform</title><style>body{font-family:Arial,sans-serif;background:#0f131a;color:#e5e7eb;padding:32px}h1{font-size:22px;margin-bottom:4px}p{color:#94a3b8}table{border-collapse:collapse;width:100%;margin-top:20px;background:#161b24}th,td{border:1px solid #2b3444;padding:8px 12px;font-size:13px;text-align:left}th{background:#1e293b;color:#93c5fd}</style></head><body><h1>Defense Ops Platform — ${c.title}</h1><p>Generated ${new Date().toLocaleString()} · Confidential SOC Intelligence</p><table>${rowsHtml}</table></body></html>`;
                  downloadBlob(html, c.file.replace(".csv", ".html"), "text/html;charset=utf-8");
                  notify(`Downloaded ${c.file.replace(".csv", ".html")} report`);
                }}
                className="flex items-center gap-1.5 rounded border border-[#334155] bg-[#1b2432] px-3 py-1.5 text-[11.5px] text-[#cbd5e1] hover:bg-[#263348]"
              >
                <ShieldCheck size={12} /> Export HTML Brief
              </button>
            </div>
          </div>
        ))}
      </div>
      <div className="mt-6 flex items-center gap-2 text-[11px] text-[#6f7e91]">
        <FilePlus2 size={13} /> Tip: use the top-right <b>Export HTML</b> button to export the entire interactive Defense Ops Platform as a single portable file.
      </div>
    </div>
  );
};

export type { Severity };
