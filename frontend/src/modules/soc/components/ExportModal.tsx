import React, { useMemo, useState } from "react";
import { Check, Code2, Download, FileCode2, FileText } from "lucide-react";
import { Modal } from "./Panel";

export type ExportDashKey = "lr" | "sp" | "td";

export function buildStandaloneHtml(initialDash: ExportDashKey): string {
  const clone = document.documentElement.cloneNode(true) as HTMLElement;
  const root = clone.querySelector("#root");
  if (root) root.innerHTML = "";
  // Remove any leftover toast or portal leftovers outside #root if present
  clone.querySelectorAll("[data-export-strip]").forEach((n) => n.remove());
  const html = clone.outerHTML;
  const initScript = `<script>window.__DOP_INITIAL_DASH__=${JSON.stringify(initialDash)};</script>`;
  const withInit = html.includes("<head>")
    ? html.replace("<head>", "<head>" + initScript)
    : html.replace("<head>", "<head>" + initScript);
  return "<!doctype html>\n" + withInit;
}

export const ExportModal: React.FC<{
  open: boolean;
  onClose: () => void;
  initialDefault: ExportDashKey;
  notify: (msg: string) => void;
}> = ({ open, onClose, initialDefault, notify }) => {
  const [dash, setDash] = useState<ExportDashKey>(initialDefault);
  const [copied, setCopied] = useState(false);
  const [downloaded, setDownloaded] = useState<string | null>(null);

  React.useEffect(() => {
    if (open) {
      setDash(initialDefault);
      setCopied(false);
      setDownloaded(null);
    }
  }, [open, initialDefault]);

  const htmlSource = useMemo(() => (open ? buildStandaloneHtml(dash) : ""), [open, dash]);
  const sizeMb = (new Blob([htmlSource]).size / (1024 * 1024)).toFixed(2);

  const triggerDownload = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    setDownloaded(filename);
    notify(`Downloaded ${filename}`);
  };

  const copyAll = async () => {
    try {
      await navigator.clipboard.writeText(htmlSource);
      setCopied(true);
      notify("Full HTML source copied to clipboard!");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = htmlSource;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      notify("Full HTML source copied to clipboard!");
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Export Defense Ops Platform — Standalone HTML"
      subtitle="One self-contained file. Opens in any browser offline. Share as .html or .txt."
      width={640}
    >
      <div className="space-y-4">
        <div className="rounded-[3px] border border-sky-500/30 bg-[#122234] px-3.5 py-3 text-[12px] leading-relaxed text-[#cfe8ff]">
          <b>Can't attach HTML/TXT files?</b> This package gives you three ways to get the full working platform out:
          download the ready-to-open <code className="font-mono text-sky-300">.html</code>, download it as a{" "}
          <code className="font-mono text-sky-300">.txt</code> file (for email portals that block HTML attachments), or copy the raw HTML code to paste into Notepad.
        </div>

        <div>
          <label className="mb-2 block text-[11px] font-semibold uppercase tracking-wider text-[#9aa8ba]">
            Dashboard to show first when file opens
          </label>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {[
              { id: "lr" as ExportDashKey, title: "Security: Analyst", sub: "LogRhythm-style + Triage" },
              { id: "sp" as ExportDashKey, title: "Risk Analysis", sub: "Splunk-style Risk ES" },
              { id: "td" as ExportDashKey, title: "My SOC Detections", sub: "All Detections console" },
            ].map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => setDash(d.id)}
                className={`rounded-[3px] border px-3 py-2.5 text-left transition-all ${
                  dash === d.id ? "border-[#38bdf8] bg-[#162c44]" : "border-[#2d3847] bg-[#10161f] hover:border-[#475569]"
                }`}
              >
                <div className="text-[12px] font-semibold text-white">{d.title}</div>
                <div className="mt-0.5 text-[10.5px] text-[#8fa0b8]">{d.sub}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => triggerDownload(htmlSource, "defense-ops-platform.html", "text/html;charset=utf-8")}
            className="flex items-center justify-center gap-2 rounded bg-[#0284c7] px-4 py-3 text-[13px] font-semibold text-white shadow hover:bg-[#0ea5e9]"
          >
            <Download size={16} /> Download .html File
          </button>
          <button
            type="button"
            onClick={() => triggerDownload(htmlSource, "defense-ops-platform.txt", "text/plain;charset=utf-8")}
            className="flex items-center justify-center gap-2 rounded border border-[#3b6ea8] bg-[#182b40] px-4 py-3 text-[13px] font-semibold text-[#9fd0ff] hover:bg-[#213a58]"
          >
            <FileText size={16} /> Download as .txt File
          </button>
        </div>

        <button
          type="button"
          onClick={copyAll}
          className="flex w-full items-center justify-center gap-2 rounded border border-[#334155] bg-[#1c2431] px-4 py-2.5 text-[12px] font-medium text-[#d5e2f2] hover:bg-[#263244]"
        >
          {copied ? <Check size={14} className="text-emerald-400" /> : <Code2 size={14} />}
          {copied ? "Copied! Paste into Notepad and Save As defense-ops-platform.html" : "Copy Full HTML Code to Clipboard"}
        </button>

        <div className="rounded border border-[#27313f] bg-[#10151d] px-3.5 py-3 text-[11.5px] text-[#9aa8ba]">
          <div className="mb-2 flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 text-[#cbd5e1]"><FileCode2 size={13} className="text-[#7cc4ff]" /> Package size: <b className="font-mono text-white">{sizeMb} MB</b></span>
            <span className="text-emerald-400">100% offline · 0 external requests</span>
          </div>
          <ol className="list-decimal space-y-1 pl-4">
            <li>
              <b className="text-[#dce6f3]">Downloaded .html?</b> Double-click it to open in Chrome, Edge, Firefox or Safari. All 3 dashboards are inside (switch via top-left menu).
            </li>
            <li>
              <b className="text-[#dce6f3]">Need to email/attach it?</b> Send the <code className="font-mono text-[#8ec2ff]">defense-ops-platform.txt</code> file. The recipient just renames it to <code className="font-mono text-[#8ec2ff]">.html</code> and double-clicks.
            </li>
          </ol>
          {downloaded && (
            <div className="mt-2.5 flex items-center gap-1.5 rounded bg-emerald-500/10 px-2.5 py-1.5 text-emerald-300">
              <Check size={13} /> Last download: <span className="font-mono">{downloaded}</span>
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
};
