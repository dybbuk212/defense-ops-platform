import React, { useEffect, useMemo, useState } from "react";
import {
  Ban, CheckCircle2, ChevronLeft, ChevronRight, Clock, Copy, Download, FolderPlus, ListChecks,
  Pin, Plus, Save, ShieldAlert, ShieldCheck, Terminal, Trash2, UserX, X,
} from "lucide-react";
import { AlertItem, AlertStatus, CaseItem, INITIAL_TASKS, LOG_DATASET } from "../data/socData";
import { SeverityBadge, StatusPill } from "./Panel";

export interface InspectorTarget {
  type: "alert" | "entity";
  alert?: AlertItem;
  entityKind?: string;
  entityValue?: string;
}

/* ==================================
   RIGHT INSPECTOR (LogRhythm INSPECTOR rail)
================================== */
export const InspectorDrawer: React.FC<{
  target: InspectorTarget | null;
  onClose: () => void;
  onOpenInspector: () => void;
  onSelectAlert: (a: AlertItem) => void;
  alerts: AlertItem[];
  onAddEvidence: (ev: string) => void;
  onOpenCase: () => void;
  onUpdateAlertStatus: (id: string, s: AlertStatus) => void;
  onFilter: (field: string, value: string) => void;
  notify: (msg: string) => void;
}> = ({ target, onClose, onOpenInspector, onSelectAlert, alerts, onAddEvidence, onOpenCase, onUpdateAlertStatus, notify }) => {
  const open = !!target;
  const [tab, setTab] = useState<"overview" | "activity" | "related">("overview");
  const [doneActions, setDoneActions] = useState<string[]>([]);
  const [timeline, setTimeline] = useState<{ time: string; text: string }[]>([]);

  useEffect(() => {
    setTab("overview");
    setDoneActions([]);
    if (target?.alert) {
      const a = target.alert;
      setTimeline([
        { time: a.time, text: `Detection triggered on ${a.srcHost} — risk score ${a.riskScore}` },
        { time: a.time, text: `Correlated with technique ${a.technique} (${a.mitreId})` },
      ]);
    } else if (target?.entityValue) {
      setTimeline([{ time: "Now", text: `Entity ${target.entityValue} loaded into Inspector` }]);
    }
  }, [target]);

  const related = useMemo(() => {
    if (!target) return [];
    if (target.type === "alert" && target.alert) {
      const a = target.alert;
      return alerts.filter((x) => x.id !== a.id && (x.user === a.user || x.srcHost === a.srcHost || x.tactic === a.tactic)).slice(0, 6);
    }
    const v = (target.entityValue || "").toLowerCase();
    return alerts.filter(
      (x) =>
        x.user.toLowerCase().includes(v) ||
        x.srcHost.toLowerCase().includes(v) ||
        x.srcIp.toLowerCase().includes(v) ||
        x.dstHost.toLowerCase().includes(v) ||
        x.technique.toLowerCase().includes(v) ||
        x.name.toLowerCase().includes(v) ||
        x.category.toLowerCase().includes(v)
    ).slice(0, 8);
  }, [target, alerts]);

  const runAction = (label: string, detail: string) => {
    if (doneActions.includes(label)) return;
    setDoneActions((d) => [...d, label]);
    const now = new Date().toTimeString().slice(0, 8);
    setTimeline((t) => [{ time: now, text: `${detail}` }, ...t]);
    notify(detail);
  };

  const entityAlerts = target?.type === "entity" ? related : [];
  const title = target?.type === "alert" ? target.alert?.name || "" : target?.entityValue || "";

  return (
    <>
      {/* Fixed right rail tab */}
      <div
        className="fixed z-[110] flex flex-col items-center border-y border-l border-[#34404f] bg-[#1d232d] transition-all duration-200"
        style={{ right: open ? 380 : 0, top: 185, width: 22, height: 196, borderTopLeftRadius: 3, borderBottomLeftRadius: 3 }}
      >
        <button
          onClick={onClose}
          className="mt-1 flex w-full flex-col items-center py-1 text-[#8fa0b5] hover:text-[#5ec2ff]"
          title={open ? "Close Inspector" : "Open Inspector"}
        >
          {open ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
        </button>
        <button
          onClick={() => {
            if (!open) onOpenInspector();
          }}
          className="flex flex-1 items-center justify-center"
          style={{ cursor: open ? "default" : "pointer" }}
        >
          <span className="rail-vertical-flip text-[9.5px] font-semibold tracking-[0.18em] text-[#9aa9bc]">INSPECTOR</span>
        </button>
      </div>

      {open && (
        <div
          className="fixed top-[84px] right-0 bottom-[34px] z-[120] flex w-[380px] max-w-[94vw] flex-col border-l border-[#344154] bg-[#11161e] shadow-[-12px_0_32px_rgba(0,0,0,0.55)]"
          style={{ transition: "transform 0.2s ease" }}
        >
          {/* Header */}
          <div className="flex items-center justify-between border-b border-[#263140] bg-[#17202c] px-4 py-3">
            <div className="flex items-center gap-2">
              <ShieldAlert size={15} className="text-[#38bdf8]" />
              <span className="text-[12px] font-bold uppercase tracking-wider text-white">Inspector</span>
              {target?.type === "alert" && target.alert && <SeverityBadge severity={target.alert.severity} small />}
            </div>
            <button onClick={onClose} className="rounded p-1 text-[#94a3b8] hover:bg-[#253142] hover:text-white">
              <X size={15} />
            </button>
          </div>

          <div className="flex border-b border-[#232d3a] bg-[#141b25] px-3 text-[11.5px]">
            {(["overview", "activity", "related"] as const).map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`mr-1 border-b-2 px-3 py-2 capitalize ${tab === t ? "border-[#38bdf8] font-semibold text-white" : "border-transparent text-[#8f9eb0] hover:text-white"}`}
              >
                {t}
                {t === "related" && <span className="ml-1 font-mono text-[10px] text-[#5eb8ff]">({related.length})</span>}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto px-4 py-4">
            <div className="mb-3 text-[14px] font-semibold leading-snug text-white break-words">{title}</div>
            {target?.type === "alert" && target.alert && (
              <div className="mb-4 flex flex-wrap items-center gap-2 text-[11px] text-[#9fb0c4]">
                <span className="font-mono">{target.alert.id}</span>
                <StatusPill status={target.alert.status} />
                <span>· {target.alert.tenant}</span>
              </div>
            )}
            {target?.type === "entity" && (
              <div className="mb-4 flex items-center gap-2 text-[11px]">
                <span className="rounded bg-[#1e3a56] px-2 py-0.5 uppercase text-[#7cc4ff]">{target.entityKind || "entity"}</span>
                <span className="font-mono text-[#cbd5e1]">{entityAlerts.length} related detections</span>
              </div>
            )}

            {tab === "overview" && (
              <>
                {target?.type === "alert" && target.alert && (
                  <>
                    <p className="mb-4 rounded border border-[#232e3d] bg-[#151d28] p-3 text-[12px] leading-relaxed text-[#b8c5d6]">{target.alert.description}</p>

                    <div className="mb-4 rounded border border-[#262f3d] bg-[#131a23] p-3">
                      <div className="mb-1.5 flex items-center justify-between text-[11px]">
                        <span className="text-[#9aa8ba]">Composite Risk Score</span>
                        <span className="font-mono text-[14px] font-bold text-[#fb923c]">{target.alert.riskScore}</span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded bg-[#222b38]">
                        <div className="h-full bg-gradient-to-r from-sky-500 via-amber-500 to-red-500" style={{ width: `${Math.min(100, target.alert.riskScore / 16)}%` }} />
                      </div>
                    </div>

                    <div className="mb-4 rounded border border-purple-500/25 bg-purple-950/15 p-3">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-purple-300">MITRE ATT&CK Mapping</div>
                      <div className="mt-1 flex items-center justify-between">
                        <span className="text-[12.5px] font-semibold text-white">{target.alert.technique}</span>
                        <span className="rounded bg-purple-500/20 px-1.5 py-0.5 font-mono text-[10.5px] text-purple-200">{target.alert.mitreId}</span>
                      </div>
                      <div className="mt-1 text-[11px] text-purple-300/80">Tactic: {target.alert.tactic}</div>
                    </div>

                    <SectionTitle>Observed Entities</SectionTitle>
                    <div className="mb-4 grid grid-cols-2 gap-2 text-[11px]">
                      <Kv label="Origin Host" value={target.alert.srcHost} mono />
                      <Kv label="Origin User" value={target.alert.user} />
                      <Kv label="Impacted Host" value={target.alert.dstHost} />
                      <Kv label="Source IP" value={target.alert.srcIp} mono />
                      <Kv label="Classification" value={target.alert.classification} />
                      <Kv label="Log Source" value={target.alert.logSource.slice(0, 24)} />
                    </div>

                    <SectionTitle>Command Line</SectionTitle>
                    <div className="relative mb-4 rounded border border-[#283445] bg-[#0b0f16] p-2.5 font-mono text-[10.5px] leading-relaxed text-[#8ee6ff] break-all">
                      {target.alert.commandLine}
                      <button
                        onClick={() => { navigator.clipboard?.writeText(target.alert?.commandLine || "").catch(() => {}); notify("Command line copied"); }}
                        className="absolute right-1.5 top-1.5 rounded bg-[#1d2736] p-1 text-[#9fb4ce] hover:text-white"
                        title="Copy command line"
                      >
                        <Copy size={11} />
                      </button>
                    </div>
                  </>
                )}

                {target?.type === "entity" && (
                  <div className="mb-4 rounded border border-[#273344] bg-[#141d29] p-3 text-[12px] leading-relaxed text-[#b8c5d6]">
                    Entity summary computed from live dashboard context. {entityAlerts.length} related alarms reference this value across users, hosts, IPs and techniques.
                  </div>
                )}

                <SectionTitle>Response Actions</SectionTitle>
                <div className="mb-4 grid grid-cols-1 gap-2">
                  {[
                    { id: "iso", icon: ShieldCheck, label: "Isolate Origin Host", detail: `EDR isolation requested for ${target?.alert?.srcHost || target?.entityValue}` },
                    { id: "blk", icon: Ban, label: "Block Indicator at Perimeter", detail: `Block rule pushed for ${target?.alert?.srcIp || target?.entityValue} (TTL 24h)` },
                    { id: "usr", icon: UserX, label: "Disable / Revoke User Sessions", detail: `Session revocation initiated for ${target?.alert?.user || target?.entityValue}` },
                  ].map((act) => {
                    const done = doneActions.includes(act.id);
                    const Icon = act.icon;
                    return (
                      <button
                        key={act.id}
                        disabled={done}
                        onClick={() => runAction(act.id, act.detail)}
                        className={`flex items-center justify-between rounded border px-3 py-2 text-left text-[11.5px] transition-all ${
                          done ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-[#2e3c4f] bg-[#17212e] text-[#d7e3f2] hover:border-[#38bdf8] hover:bg-[#1c2b3f]"
                        }`}
                      >
                        <span className="flex items-center gap-2"><Icon size={13} /> {done ? "Completed — " + act.label : act.label}</span>
                        {done && <CheckCircle2 size={13} />}
                      </button>
                    );
                  })}
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <button
                    onClick={() => {
                      const ev = target?.alert?.srcHost || target?.entityValue || "entity";
                      onAddEvidence(ev);
                    }}
                    className="flex items-center justify-center gap-1.5 rounded bg-[#7c3aed] px-2 py-2 text-[11px] font-semibold text-white hover:bg-[#8b5cf6]"
                  >
                    <Pin size={12} /> Pin to Investigation
                  </button>
                  <button onClick={onOpenCase} className="flex items-center justify-center gap-1.5 rounded bg-[#0284c7] px-2 py-2 text-[11px] font-semibold text-white hover:bg-[#0ea5e9]">
                    <FolderPlus size={12} /> Open Case
                  </button>
                </div>
              </>
            )}

            {tab === "activity" && (
              <div className="space-y-0">
                {target?.type === "alert" && (
                  <div className="mb-4 flex items-center gap-2 text-[11px] text-[#9aa8ba]">
                    <span>Update status:</span>
                    <select
                      value={target.alert?.status}
                      onChange={(e) => target.alert && onUpdateAlertStatus(target.alert.id, e.target.value as AlertStatus)}
                      className="rounded border border-[#334155] bg-[#1b2432] px-2 py-1 text-white outline-none"
                    >
                      {["Open", "In Progress", "Escalated", "Closed"].map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </div>
                )}
                <div className="relative ml-2 border-l border-[#2c3b4f] pl-4">
                  {timeline.map((t, i) => (
                    <div key={i} className="relative mb-4">
                      <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-[#38bdf8] ring-4 ring-[#11161e]" />
                      <div className="font-mono text-[10px] text-[#7dd3fc]">{t.time}</div>
                      <div className="mt-0.5 text-[12px] text-[#d2dce8]">{t.text}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {tab === "related" && (
              <div className="space-y-2">
                {(target?.type === "alert" ? related : entityAlerts).length === 0 && (
                  <div className="rounded border border-[#253040] bg-[#141b25] p-4 text-center text-[12px] text-[#8e9eb2]">No related alerts found in current context.</div>
                )}
                {(target?.type === "alert" ? related : entityAlerts).map((a) => (
                  <button
                    key={a.id}
                    onClick={() => onSelectAlert(a)}
                    className="w-full rounded border border-[#263242] bg-[#151e2a] p-2.5 text-left transition-colors hover:border-[#38bdf8]"
                  >
                    <div className="flex items-center justify-between">
                      <SeverityBadge severity={a.severity} small />
                      <span className="font-mono text-[10px] text-[#8c9bb0]">{a.time}</span>
                    </div>
                    <div className="mt-1.5 text-[12px] font-medium text-[#e6edf5]">{a.name}</div>
                    <div className="mt-0.5 font-mono text-[10.5px] text-[#8fb6e8]">{a.srcHost} · {a.user}</div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
};

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <div className="mb-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#7f8fa3]">{children}</div>;
}

function Kv({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded border border-[#222c3a] bg-[#131a24] px-2 py-1.5">
      <div className="text-[9.5px] text-[#8392a5]">{label}</div>
      <div className={`truncate text-[#dde7f3] ${mono ? "font-mono" : ""}`} title={value}>{value}</div>
    </div>
  );
}

/* ==================================
   LEFT CURRENT CASE DRAWER
================================== */
export const CaseDrawer: React.FC<{
  open: boolean;
  onClose: () => void;
  cases: CaseItem[];
  currentCase: CaseItem;
  onSelectCase: (id: string) => void;
  onCreateCase: (title: string, priority: CaseItem["priority"], notes: string) => void;
  onUpdateCase: (updated: CaseItem) => void;
  notify: (msg: string) => void;
}> = ({ open, onClose, cases, currentCase, onSelectCase, onCreateCase, onUpdateCase, notify }) => {
  const [notes, setNotes] = useState(currentCase.notes);
  const [newTitle, setNewTitle] = useState("");
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    setNotes(currentCase.notes);
  }, [currentCase.id, currentCase.notes]);

  const removeEvidence = (ev: string) => {
    onUpdateCase({ ...currentCase, evidence: currentCase.evidence.filter((x) => x !== ev) });
  };

  const exportCase = () => {
    const blob = new Blob([JSON.stringify(currentCase, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${currentCase.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify(`Exported ${currentCase.id}.json`);
  };

  return (
    <>
      <div
        className="fixed z-[110] flex flex-col items-center border-y border-r border-[#34404f] bg-[#1d232d] transition-all duration-200"
        style={{ left: open ? 324 : 0, top: 215, width: 22, height: 210, borderTopRightRadius: 3, borderBottomRightRadius: 3 }}
      >
        <button onClick={onClose} className="mt-1 flex w-full flex-col items-center py-1 text-[#8fa0b5] hover:text-[#5ec2ff]" title="Toggle Current Case panel">
          {open ? <ChevronLeft size={14} /> : <ChevronRight size={14} />}
        </button>

        <div className="flex flex-1 items-center justify-center">
          <span className="rail-vertical text-[9px] font-semibold tracking-[0.16em] text-[#9aa9bc]">CURRENT CASE</span>
        </div>
        {currentCase.evidence.length > 0 && (
          <span className="mb-2 rounded bg-[#0ea5e9] px-1 text-[9px] font-bold text-white">{currentCase.evidence.length}</span>
        )}
      </div>

      {open && (
        <div className="fixed top-[84px] bottom-[34px] left-0 z-[120] flex w-[324px] max-w-[92vw] flex-col border-r border-[#344154] bg-[#11161e] shadow-[12px_0_32px_rgba(0,0,0,0.55)]">
          <div className="flex items-center justify-between border-b border-[#263140] bg-[#17202c] px-4 py-3">
            <span className="text-[12px] font-bold uppercase tracking-wider text-white">Current Case</span>
            <div className="flex items-center gap-1">
              <button onClick={exportCase} className="rounded p-1 text-[#94a3b8] hover:text-white" title="Download case JSON">
                <Download size={14} />
              </button>
              <button onClick={onClose} className="rounded p-1 text-[#94a3b8] hover:bg-[#253142] hover:text-white">
                <X size={15} />
              </button>
            </div>
          </div>
          <div className="flex-1 overflow-y-auto p-4">
            <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-[#7f8fa3]">Loaded Case</label>
            <select
              value={currentCase.id}
              onChange={(e) => onSelectCase(e.target.value)}
              className="mb-4 h-9 w-full rounded border border-[#2f3d50] bg-[#17202c] px-2 text-[12px] font-medium text-white outline-none focus:border-[#38bdf8]"
            >
              {cases.map((c) => <option key={c.id} value={c.id}>{c.id} — {c.title.slice(0, 28)}</option>)}
            </select>

            <div className="mb-4 rounded border border-[#253244] bg-[#151e2b] p-3">
              <div className="mb-1 flex items-center justify-between">
                <span className="font-mono text-[11px] text-[#6ec3ff]">{currentCase.id}</span>
                <select
                  value={currentCase.status}
                  onChange={(e) => onUpdateCase({ ...currentCase, status: e.target.value as CaseItem["status"] })}
                  className="rounded bg-[#1d2a3b] px-1.5 py-0.5 text-[10px] text-[#b8d8ff] outline-none"
                >
                  {["New", "In Progress", "On Hold", "Resolved"].map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div className="text-[13px] font-semibold leading-snug text-white">{currentCase.title}</div>
              <div className="mt-1.5 text-[11px] text-[#8fa0b5]">Owner: {currentCase.owner} · Priority: {currentCase.priority}</div>
            </div>

            <div className="mb-4">
              <div className="mb-2 flex items-center justify-between text-[10.5px] font-semibold uppercase tracking-wider text-[#7f8fa3]">
                <span>Evidence ({currentCase.evidence.length})</span>
                <span className="normal-case font-normal text-[#67788f]">Pin items from Inspector</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {currentCase.evidence.map((ev) => (
                  <span key={ev} className="inline-flex max-w-full items-center gap-1 rounded border border-[#2e4263] bg-[#182940] px-2 py-1 font-mono text-[10.5px] text-[#b8dcff]">
                    <span className="max-w-[210px] truncate">{ev}</span>
                    <button onClick={() => removeEvidence(ev)} className="text-[#7fa7d8] hover:text-white"><X size={11} /></button>
                  </span>
                ))}
                {currentCase.evidence.length === 0 && <div className="text-[11px] text-[#6f8096]">No evidence pinned yet.</div>}
              </div>
            </div>

            <div className="mb-4">
              <div className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-[#7f8fa3]">Analyst Notes</div>
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={5}
                className="w-full rounded border border-[#2b3a4e] bg-[#0d131c] p-2.5 text-[12px] leading-relaxed text-[#dbe7f5] outline-none focus:border-[#38bdf8]"
              />
              <button
                onClick={() => { onUpdateCase({ ...currentCase, notes }); notify("Case notes saved"); }}
                className="mt-2 flex items-center gap-1.5 rounded bg-[#0284c7] px-3 py-1.5 text-[11px] font-medium text-white hover:bg-[#0ea5e9]"
              >
                <Save size={12} /> Save Notes
              </button>
            </div>

            <div className="border-t border-[#232f3f] pt-3">
              <button onClick={() => setCreating(!creating)} className="flex items-center gap-1.5 text-[11.5px] font-medium text-[#6ec3ff] hover:underline">
                <Plus size={13} /> Create new case
              </button>
              {creating && (
                <div className="mt-2 space-y-2">
                  <input value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="Case title..." className="h-8 w-full rounded border border-[#2b3a4e] bg-[#0d131c] px-2.5 text-[12px] text-white outline-none" />
                  <button
                    onClick={() => {
                      if (!newTitle.trim()) return;
                      onCreateCase(newTitle.trim(), "High", "");
                      setNewTitle("");
                      setCreating(false);
                    }}
                    className="rounded bg-[#7c3aed] px-3 py-1.5 text-[11px] font-medium text-white hover:bg-[#8b5cf6]"
                  >
                    Create & Load
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
};

/* ==================================
   BOTTOM LOGS / TASKS DOCK (LogRhythm signature)
================================== */
export const BottomDock: React.FC<{ live: boolean; forceTab?: "LOGS" | "TASKS" | null; onForceConsumed?: () => void }> = ({
  live, forceTab, onForceConsumed,
}) => {
  const [active, setActive] = useState<"LOGS" | "TASKS" | null>(null);
  const [filter, setFilter] = useState("");
  const [tasks, setTasks] = useState(INITIAL_TASKS);
  const [newTask, setNewTask] = useState("");
  const [tickOffset, setTickOffset] = useState(0);

  useEffect(() => {
    if (forceTab) {
      setActive(forceTab);
      onForceConsumed?.();
    }
  }, [forceTab, onForceConsumed]);

  useEffect(() => {
    if (!live || active !== "LOGS") return;
    const iv = setInterval(() => setTickOffset((t) => t + 1), 3000);
    return () => clearInterval(iv);
  }, [live, active]);

  const logs = useMemo(() => {
    const base = LOG_DATASET.slice(0, 80);
    if (tickOffset === 0) return base;
    const extra: typeof LOG_DATASET = [];
    for (let i = 0; i < Math.min(tickOffset, 20); i++) {
      const src = LOG_DATASET[(i * 13) % LOG_DATASET.length];
      extra.push({ ...src, id: `LIVE-${i}-${tickOffset}`, time: `Mar 31 ${new Date().toTimeString().slice(0, 8)}` });
    }
    return [...extra, ...base];
  }, [tickOffset]);

  const shownLogs = logs.filter((l) =>
    !filter || `${l.host} ${l.user} ${l.message} ${l.classification} ${l.logSource}`.toLowerCase().includes(filter.toLowerCase())
  );

  return (
    <>
      {active && (
        <div className="fixed bottom-[34px] left-0 right-0 z-[100] flex h-[248px] flex-col border-t border-[#394454] bg-[#10141b] shadow-[0_-12px_30px_rgba(0,0,0,0.6)]">
          {active === "LOGS" ? (
            <>
              <div className="flex items-center justify-between border-b border-[#222c3a] bg-[#161d27] px-4 py-2">
                <div className="flex items-center gap-3">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-white">Raw Log Stream</span>
                  <span className="rounded bg-[#1f3448] px-1.5 py-0.5 font-mono text-[10px] text-[#7cc4ff]">{shownLogs.length} events</span>
                  {live && <span className="flex items-center gap-1 text-[10px] text-emerald-400"><span className="live-dot h-1.5 w-1.5 rounded-full bg-emerald-400" /> Streaming</span>}
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    placeholder="Filter logs by host, user, text..."
                    className="h-7 w-[240px] rounded border border-[#2d3b4f] bg-[#0d1219] px-2.5 text-[11px] text-white outline-none focus:border-[#38bdf8]"
                  />
                  <button onClick={() => setActive(null)} className="rounded p-1 text-[#8fa0b5] hover:text-white"><X size={14} /></button>
                </div>
              </div>
              <div className="flex-1 overflow-auto font-mono text-[10.5px]">
                <table className="w-full text-left">
                  <thead className="sticky top-0 bg-[#131a24] text-[#7f90a6]">
                    <tr>
                      <th className="px-3 py-1.5 font-medium">Time</th>
                      <th className="px-3 py-1.5 font-medium">Source Type</th>
                      <th className="px-3 py-1.5 font-medium">Host</th>
                      <th className="px-3 py-1.5 font-medium">User</th>
                      <th className="px-3 py-1.5 font-medium">Classification</th>
                      <th className="px-3 py-1.5 font-medium">Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shownLogs.map((l) => (
                      <tr key={l.id} className="border-b border-[#1a2230] hover:bg-[#192332]">
                        <td className="px-3 py-1 text-[#7cc4ff] whitespace-nowrap">{l.time.split(" ")[1]}</td>
                        <td className="max-w-[200px] truncate px-3 py-1 text-[#a8b6c8]" title={l.logSource}>{l.logSource}</td>
                        <td className="px-3 py-1 text-[#d5e4f5] whitespace-nowrap">{l.host}</td>
                        <td className="px-3 py-1 text-[#d5e4f5] whitespace-nowrap">{l.user}</td>
                        <td className="px-3 py-1 text-[#f5c97b] whitespace-nowrap">{l.classification}</td>
                        <td className="px-3 py-1 text-[#c4cfdd]">{l.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="flex flex-1 flex-col overflow-hidden">
              <div className="flex items-center justify-between border-b border-[#222c3a] bg-[#161d27] px-4 py-2">
                <div className="flex items-center gap-2">
                  <ListChecks size={14} className="text-[#38bdf8]" />
                  <span className="text-[11px] font-bold uppercase tracking-wider text-white">Investigation Tasks</span>
                  <span className="font-mono text-[10px] text-[#7dd3fc]">{tasks.filter((t) => t.done).length}/{tasks.length} done</span>
                </div>
                <button onClick={() => setActive(null)} className="rounded p-1 text-[#8fa0b5] hover:text-white"><X size={14} /></button>
              </div>
              <div className="grid flex-1 grid-cols-1 gap-4 overflow-auto p-4 md:grid-cols-3">
                <div className="space-y-1.5 md:col-span-2">
                  {tasks.map((t) => (
                    <div key={t.id} className="flex items-center justify-between rounded border border-[#222d3d] bg-[#151d28] px-3 py-1.5">
                      <label className="flex cursor-pointer items-center gap-2.5 text-[12px]">
                        <input type="checkbox" checked={t.done} onChange={() => setTasks((ts) => ts.map((x) => (x.id === t.id ? { ...x, done: !x.done } : x)))} />
                        <span className={t.done ? "text-[#6f8096] line-through" : "text-[#dbe6f3]"}>{t.text}</span>
                      </label>
                      <div className="flex items-center gap-2 text-[10.5px] text-[#8ea0b8]">
                        <span>{t.owner}</span>
                        <button onClick={() => setTasks((ts) => ts.filter((x) => x.id !== t.id))} className="text-[#f87171] hover:text-red-300"><Trash2 size={12} /></button>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="rounded border border-[#253244] bg-[#141c27] p-3">
                  <div className="mb-2 text-[11px] font-semibold text-white">Add Task</div>
                  <input value={newTask} onChange={(e) => setNewTask(e.target.value)} onKeyDown={(e) => {
                    if (e.key === "Enter" && newTask.trim()) {
                      setTasks((ts) => [...ts, { id: `T-${Date.now()}`, text: newTask.trim(), done: false, owner: "me" }]);
                      setNewTask("");
                    }
                  }} placeholder="Describe remediation step..." className="mb-2 h-8 w-full rounded border border-[#2d3b4f] bg-[#0d1219] px-2.5 text-[11.5px] text-white outline-none" />
                  <button
                    onClick={() => {
                      if (!newTask.trim()) return;
                      setTasks((ts) => [...ts, { id: `T-${Date.now()}`, text: newTask.trim(), done: false, owner: "me" }]);
                      setNewTask("");
                    }}
                    className="flex items-center gap-1 rounded bg-[#0284c7] px-3 py-1.5 text-[11px] font-medium text-white"
                  >
                    <Plus size={12} /> Add Task
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Bottom fixed bar */}
      <div className="no-print fixed bottom-0 left-0 right-0 z-[105] flex h-[34px] items-center justify-between bg-[#1b1f26] px-0 shadow-[0_-1px_0_#2c3441]">
        <div className="flex items-center gap-1 pl-4 text-[10.5px] text-[#7d8b9e]">
          <span className="hidden sm:inline">Defense Ops Core</span>
          <span className="hidden sm:inline text-[#3e4a5b]">|</span>
          <span className="hidden sm:inline font-mono text-[#9fb0c5]">EPS 18.42k</span>
        </div>
        {/* LogRhythm centered chamfered LOGS / TASKS tabs */}
        <div className="absolute left-1/2 flex -translate-x-1/2 items-end gap-0.5">
          <button
            onClick={() => setActive(active === "LOGS" ? null : "LOGS")}
            className={`dock-tab flex h-[32px] w-[120px] items-center justify-center gap-2 text-[11px] font-medium tracking-wider ${active === "LOGS" ? "dock-tab-active text-white" : "text-[#b7c2d0]"}`}
          >
            <Terminal size={11} className="text-[#5eb8ff]" />
            LOGS
            <ChevronUpIcon up={active === "LOGS"} />
          </button>
          <button
            onClick={() => setActive(active === "TASKS" ? null : "TASKS")}
            className={`dock-tab flex h-[32px] w-[120px] items-center justify-center gap-2 text-[11px] font-medium tracking-wider ${active === "TASKS" ? "dock-tab-active text-white" : "text-[#b7c2d0]"}`}
          >
            TASKS
            <span className="rounded bg-[#1a222e] px-1 text-[9px] text-[#8ec2ff]">{tasks.filter((t) => !t.done).length}</span>
            <ChevronUpIcon up={active === "TASKS"} />
          </button>
        </div>
        <div className="hidden items-center gap-3 pr-4 text-[10px] text-[#8c9bb0] md:flex">
          <span className="flex items-center gap-1"><Clock size={11} /> UTC</span>
          <span className="flex items-center gap-1 text-emerald-400"><ShieldCheck size={11} /> Collector Online</span>
        </div>
      </div>
    </>
  );
};

function ChevronUpIcon({ up }: { up: boolean }) {
  return <span className={`text-[9px] transition-transform ${up ? "rotate-180" : ""}`}>▲</span>;
}
