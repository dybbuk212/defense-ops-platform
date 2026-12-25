/** Formatage français (dates, octets, pourcentages) — aucune dépendance. */
const dateFmt = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'short' });

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : dateFmt.format(d);
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return 'jamais';
  const diff = Date.now() - new Date(iso).getTime();
  const min = Math.round(diff / 60_000);
  if (min < 1) return "à l'instant";
  if (min < 60) return `il y a ${min} min`;
  const h = Math.round(min / 60);
  if (h < 24) return `il y a ${h} h`;
  return `il y a ${Math.round(h / 24)} j`;
}

export function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 o';
  const units = ['o', 'Ko', 'Mo', 'Go', 'To'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / 1024 ** i).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function fmtPct(n: number): string {
  return `${Number.isFinite(n) ? n.toFixed(1).replace('.', ',') : '0'} %`;
}

export const severityClass: Record<string, string> = {
  low: 'bg-steel-400/15 text-steel-300 border-steel-400/30',
  medium: 'bg-warn-500/15 text-warn-400 border-warn-500/30',
  high: 'bg-alert-500/15 text-alert-400 border-alert-500/30',
  critical: 'bg-alert-500/25 text-alert-400 border-alert-500/50',
  Low: 'bg-steel-400/15 text-steel-300 border-steel-400/30',
  Medium: 'bg-warn-500/15 text-warn-400 border-warn-500/30',
  High: 'bg-alert-500/15 text-alert-400 border-alert-500/30',
  Critical: 'bg-alert-500/25 text-alert-400 border-alert-500/50',
};

export const resultClass: Record<string, string> = {
  PASS: 'text-ok-400',
  APPLIED: 'text-ok-400',
  WOULD_CHANGE: 'text-warn-400',
  FAILED: 'text-alert-400',
  SKIPPED: 'text-steel-400',
};
