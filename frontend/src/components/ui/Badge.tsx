import clsx from 'clsx';
import type { ReactNode } from 'react';

export function Badge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium',
        className ?? 'border-night-600 bg-night-700 text-steel-300',
      )}
    >
      {children}
    </span>
  );
}
