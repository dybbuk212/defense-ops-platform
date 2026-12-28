import clsx from 'clsx';
import type { ReactNode } from 'react';

export function Badge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-[2px] border px-1.5 py-px text-[10.5px] font-semibold',
        className ?? 'border-night-600 bg-night-700 text-steel-300',
      )}
    >
      {children}
    </span>
  );
}
