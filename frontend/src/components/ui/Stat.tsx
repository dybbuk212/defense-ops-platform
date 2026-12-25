import clsx from 'clsx';

export function Stat({
  label,
  value,
  hint,
  tone = 'neutral',
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'neutral' | 'ok' | 'warn' | 'alert';
}) {
  const color = { neutral: 'text-steel-200', ok: 'text-ok-400', warn: 'text-warn-400', alert: 'text-alert-400' }[tone];
  return (
    <div className="rounded-xl border border-night-600 bg-night-800 p-4">
      <p className="text-xs font-medium uppercase tracking-wider text-steel-400">{label}</p>
      <p className={clsx('mt-1 text-2xl font-semibold tabular-nums', color)}>{value}</p>
      {hint && <p className="mt-1 text-xs text-steel-400">{hint}</p>}
    </div>
  );
}
