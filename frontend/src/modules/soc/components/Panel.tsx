import React, { useEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, X, Check } from "lucide-react";
import { Severity } from "../data/socData";

export function FunnelIcon({ className = "", color = "currentColor" }: { className?: string; color?: string }) {
  return (
    <svg width="13" height="14" viewBox="0 0 16 18" fill="none" className={className}>
      <path d="M1 2.5H15L9.6 9.4V14.5L6.4 16V9.4L1 2.5Z" fill={color} stroke={color} strokeWidth="1" strokeLinejoin="round" />
    </svg>
  );
}

export function SeverityBadge({ severity, small = false }: { severity: Severity; small?: boolean }) {
  const map: Record<Severity, { bg: string; fg: string; bd: string }> = {
    Critical: { bg: "rgba(239,68,68,0.16)", fg: "#ff6b6b", bd: "rgba(239,68,68,0.45)" },
    High: { bg: "rgba(249,115,22,0.15)", fg: "#fb923c", bd: "rgba(249,115,22,0.42)" },
    Medium: { bg: "rgba(234,179,8,0.14)", fg: "#facc15", bd: "rgba(234,179,8,0.38)" },
    Low: { bg: "rgba(59,130,246,0.14)", fg: "#60a5fa", bd: "rgba(59,130,246,0.38)" },
  };
  const s = map[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[2px] border font-medium ${small ? "px-1.5 py-0 text-[10px]" : "px-2 py-0.5 text-[10.5px]"}`}
      style={{ background: s.bg, color: s.fg, borderColor: s.bd }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.fg }} />
      {severity}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    Open: "#f87171",
    New: "#f87171",
    "In Progress": "#38bdf8",
    Escalated: "#c084fc",
    Closed: "#4ade80",
    Resolved: "#4ade80",
    "On Hold": "#eab308",
  };
  const c = map[status] || "#9ca3af";
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px]" style={{ color: c }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {status}
    </span>
  );
}

export function FilterSelect({
  label,
  options,
  value,
  onChange,
  dark = "#1b1e24",
  border = "#2e3440",
  placeholder = "Select...",
}: {
  label?: string;
  options: string[];
  value: string;
  onChange: (v: string) => void;
  dark?: string;
  border?: string;
  placeholder?: string;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);
  return (
    <div ref={ref} className="relative">
      {label && <div className="mb-1 text-[11px] text-[#aeb6c2]">{label}</div>}
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex h-[34px] w-full items-center justify-between gap-2 rounded-[2px] px-2.5 text-left text-[12px] transition-colors hover:border-[#4b586b]"
        style={{ background: dark, border: `1px solid ${open ? "#5b9bd5" : border}` }}
      >
        <span className={`truncate ${value && value !== "All" && value !== value ? "text-white" : value === "All" || value === "Select..." || value === placeholder ? "text-[#77808d]" : "text-[#e4e9f0]"}`}>
          {value || placeholder}
        </span>
        <svg width="10" height="6" viewBox="0 0 10 6" className={`shrink-0 transition-transform ${open ? "rotate-180" : ""}`}>
          <path d="M1 1l4 4 4-4" stroke="#8e99a8" strokeWidth="1.4" fill="none" />
        </svg>
      </button>
      {open && (
        <div
          className="absolute left-0 right-0 z-50 mt-1 max-h-[230px] overflow-y-auto rounded-[2px] border border-[#3b4452] py-1 shadow-2xl"
          style={{ background: "#171a20", minWidth: "100%", width: "max-content", maxWidth: 300 }}
        >
          <button
            type="button"
            onClick={() => {
              onChange("");
              setOpen(false);
            }}
            className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[11.5px] text-[#9fb0c4] hover:bg-[#252b36]"
          >
            <span>{placeholder === "Select..." ? "All / Clear" : placeholder}</span>
            {(!value || value === placeholder || value === "All") && <Check size={12} className="text-[#5b9bd5]" />}
          </button>
          {options.map((o) => {
            const sel = value === o;
            return (
              <button
                key={o}
                type="button"
                onClick={() => {
                  onChange(sel ? "" : o);
                  setOpen(false);
                }}
                className={`flex w-full items-center justify-between gap-4 px-3 py-1.5 text-left text-[11.5px] hover:bg-[#252b36] ${sel ? "bg-[#202836] text-[#7cc4ff]" : "text-[#d6dde6]"}`}
              >
                <span className="truncate" title={o}>{o}</span>
                {sel && <Check size={12} className="shrink-0 text-[#5b9bd5]" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface PanelProps {
  id?: string;
  title: string;
  subtitle?: string;
  theme?: "lr" | "sp" | "td";
  active?: boolean;
  onActivate?: () => void;
  onFilterClick?: () => void;
  filterItems?: { label: string; active?: boolean; onClick: () => void }[];
  headerExtra?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  editMode?: boolean;
  onMoveLeft?: () => void;
  onMoveRight?: () => void;
  onHide?: () => void;
  height?: string | number;
}

export const Panel: React.FC<PanelProps> = ({
  title,
  subtitle,
  theme = "lr",
  active,
  onActivate,
  filterItems,
  headerExtra,
  children,
  className = "",
  bodyClassName = "",
  editMode,
  onMoveLeft,
  onMoveRight,
  onHide,
  height,
}) => {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);

  const baseClass = theme === "lr" ? "dop-panel-lr" : theme === "sp" ? "dop-panel-sp" : "dop-panel-td";
  const glowClass = active ? "dop-panel-glow" : "";

  const funnelColor = theme === "td" ? "#7ea8d8" : "#4d86a6";

  const funnelButton = filterItems && filterItems.length > 0 && (
    <div className="relative shrink-0" ref={menuRef}>
      <button
        type="button"
        title="Filter panel"
        onClick={(e) => {
          e.stopPropagation();
          setMenuOpen(!menuOpen);
        }}
        className={`rounded p-1 transition-colors ${filterItems.some((f) => f.active) ? "bg-[#1f3a52]" : "hover:bg-[#232a35]"}`}
      >
        <FunnelIcon color={filterItems.some((f) => f.active) ? "#38bdf8" : funnelColor} />
      </button>
      {menuOpen && (
        <div className="absolute right-0 top-full z-50 mt-1 max-h-[260px] w-[248px] overflow-y-auto rounded-[2px] border border-[#38424f] bg-[#13171d] p-1.5 shadow-2xl">
          <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#7f8c9c]">Cross-filter {title}</div>
          {filterItems.map((fi) => (
            <button
              key={fi.label}
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                fi.onClick();
              }}
              className="flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-[11px] text-[#cfd8e3] hover:bg-[#202732]"
            >
              <span className="truncate">{fi.label}</span>
              {fi.active && <Check size={12} className="shrink-0 text-[#38bdf8]" />}
            </button>
          ))}
          <div className="mt-1 border-t border-[#262e39] px-2 pt-1 text-[10px] text-[#6e7b8b]">Click items to filter all linked widgets</div>
        </div>
      )}
    </div>
  );

  if (theme === "lr") {
    return (
      <div
        onClick={onActivate}
        style={{ height }}
        className={`${baseClass} ${glowClass} flex flex-col px-4 pt-2.5 pb-3 ${className}`}
      >
        <div className={`dop-panel-lr-head mb-2 flex items-center justify-between gap-2 pb-2 ${editMode ? "rounded-t px-1 bg-[#1d2736]" : ""}`}>
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
            <h3 className="truncate text-[13px] font-bold tracking-[-0.01em] text-[#eef2f6]">{title}</h3>
            {subtitle && <span className="text-[11px] font-medium text-[#4fa3e8]">{subtitle}</span>}
          </div>
          <div className="flex items-center gap-1.5">
            {headerExtra}
            {funnelButton}
            {editMode && (
              <div className="flex items-center gap-0.5 ml-1">
                <button onClick={(e) => { e.stopPropagation(); onMoveLeft?.(); }} className="p-0.5 text-[#9fb4cc] hover:text-white" title="Move left"><ChevronLeft size={13} /></button>
                <button onClick={(e) => { e.stopPropagation(); onMoveRight?.(); }} className="p-0.5 text-[#9fb4cc] hover:text-white" title="Move right"><ChevronRight size={13} /></button>
                <button onClick={(e) => { e.stopPropagation(); onHide?.(); }} className="p-0.5 text-[#f87171] hover:text-red-400" title="Hide panel"><X size={13} /></button>
              </div>
            )}
          </div>
        </div>
        <div className={`min-h-0 flex-1 ${bodyClassName}`}>{children}</div>
      </div>
    );
  }

  return (
    <div
      onClick={onActivate}
      style={{ height }}
      className={`${baseClass} ${glowClass} flex flex-col px-3.5 pt-2.5 pb-3 ${theme === "td" ? "px-4 pt-3" : ""} ${className}`}
    >
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
          <h3 className={`truncate ${theme === "td" ? "text-[12.5px] font-semibold text-[#eceff4]" : "text-[12.5px] font-normal text-[#eceef2]"}`}>{title}</h3>
          {subtitle && <span className="text-[11px] text-[#5ea5e6]">{subtitle}</span>}
        </div>
        <div className="flex items-center gap-1.5">
          {headerExtra}
          {funnelButton}
          {editMode && (
            <div className="flex items-center gap-0.5 ml-1">
              <button onClick={(e) => { e.stopPropagation(); onMoveLeft?.(); }} className="p-0.5 text-[#9fb4cc] hover:text-white"><ChevronLeft size={13} /></button>
              <button onClick={(e) => { e.stopPropagation(); onMoveRight?.(); }} className="p-0.5 text-[#9fb4cc] hover:text-white"><ChevronRight size={13} /></button>
              <button onClick={(e) => { e.stopPropagation(); onHide?.(); }} className="p-0.5 text-[#f87171] hover:text-red-400"><X size={13} /></button>
            </div>
          )}
        </div>
      </div>
      <div className={`min-h-0 flex-1 ${bodyClassName}`}>{children}</div>
    </div>
  );
};

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  width = 560,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const h = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[200] flex items-center justify-center bg-black/65 p-4 backdrop-blur-[2px]" onMouseDown={onClose}>
      <div
        className="max-h-[90vh] overflow-y-auto rounded-[4px] border border-[#333d4b] bg-[#151a22] shadow-2xl"
        style={{ width: "100%", maxWidth: width }}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-[#28313d] px-5 py-3.5">
          <div>
            <h2 className="text-[15px] font-semibold text-white">{title}</h2>
            {subtitle && <p className="mt-0.5 text-[11.5px] text-[#8e9aa9]">{subtitle}</p>}
          </div>
          <button onClick={onClose} className="rounded p-1 text-[#8e9aa9] hover:bg-[#232b36] hover:text-white">
            <X size={16} />
          </button>
        </div>
        <div className="px-5 py-4">{children}</div>
      </div>
    </div>
  );
}
