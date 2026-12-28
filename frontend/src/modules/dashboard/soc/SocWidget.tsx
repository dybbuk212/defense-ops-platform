/** Cadre d'un widget du dashboard SOC : titre, plage temporelle, entonnoir
 *  de filtre (visuel — les filtres par widget arrivent avec la phase
 *  connexion), note de source. Le titre peut lier vers la page source. */
import { Filter } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { ReactNode } from 'react';

export function SocWidget({
  title,
  range,
  to,
  note,
  className = '',
  children,
}: {
  title: string;
  range: string;
  to?: string;
  note?: string;
  className?: string;
  children: ReactNode;
}) {
  const head = <h3 className="truncate text-xs font-bold text-steel-200">{title}</h3>;
  return (
    <section className={`border border-night-600/70 bg-night-800/60 p-3 ${className}`}>
      <header className="flex items-baseline gap-2">
        {to ? (
          <Link to={to} className="min-w-0 hover:underline" title="Ouvrir la page source">
            {head}
          </Link>
        ) : (
          head
        )}
        <span className="whitespace-nowrap text-[9px] text-sky-400">{range}</span>
        <span className="ml-auto shrink-0 text-sky-400" title="Filtre propre au widget (phase connexion)">
          <Filter size={13} />
        </span>
      </header>
      {children}
      {note && <p className="mt-2 text-[10px] leading-snug text-steel-500">{note}</p>}
    </section>
  );
}
