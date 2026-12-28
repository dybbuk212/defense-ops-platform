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
    <div className="rounded-[3px] border border-night-600 bg-night-800 p-3.5">
      <p className="text-[10px] font-medium uppercase tracking-wider text-steel-400">{label}</p>
      <p className={clsx('mt-1 text-[20px] font-bold leading-tight tabular-nums', color)}>{value}</p>
      {hint && <p className="mt-0.5 text-[11px] text-steel-400">{hint}</p>}
    </div>
  );
}
