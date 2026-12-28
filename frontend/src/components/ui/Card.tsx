/** Carte de contenu. « tone » colore la bordure selon l'état. */
import clsx from 'clsx';
import type { ReactNode } from 'react';

export function Card({
  title,
  actions,
  children,
  tone = 'neutral',
  className,
}: {
  title?: string;
  actions?: ReactNode;
  children: ReactNode;
  tone?: 'neutral' | 'ok' | 'warn' | 'alert';
  className?: string;
}) {
  const border = {
    neutral: 'border-night-600',
    ok: 'border-ok-500/40',
    warn: 'border-warn-500/40',
    alert: 'border-alert-500/40',
  }[tone];
  return (
    <section className={clsx('card', border, className)}>
      {(title || actions) && (
        <header className="mb-3 flex items-center justify-between gap-3 border-b border-night-600/60 pb-2">
          {title && <h2 className="card-title">{title}</h2>}
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}
