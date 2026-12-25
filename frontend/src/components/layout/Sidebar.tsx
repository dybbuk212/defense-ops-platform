import { NavLink } from 'react-router-dom';
import {
  Activity,
  Bot,
  Boxes,
  Cloud,
  FileText,
  Gauge,
  Network,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import clsx from 'clsx';

const LINKS = [
  { to: '/', label: 'Tableau de bord', icon: Gauge },
  { to: '/incidents', label: 'Incidents', icon: ShieldAlert },
  { to: '/agents', label: 'Agents', icon: Boxes },
  { to: '/deploy', label: 'Déploiement', icon: ServerCog },
  { to: '/traffic', label: 'Trafic', icon: Network },
  { to: '/dns', label: 'DNS', icon: Cloud },
  { to: '/ota', label: 'Mises à jour', icon: Activity },
  { to: '/reports', label: 'Rapports', icon: FileText },
  { to: '/admin-ai', label: 'Assistant IA', icon: Bot },
];

export function Sidebar() {
  return (
    <aside className="flex w-60 shrink-0 flex-col border-r border-night-600 bg-night-800">
      <div className="flex items-center gap-2 border-b border-night-600 px-4 py-4">
        <ShieldCheck className="text-ok-400" size={22} />
        <div>
          <p className="text-sm font-semibold text-steel-200">DefenseCompliance</p>
          <p className="text-[11px] uppercase tracking-wider text-steel-400">CMMC 2.0 — niveau 2</p>
        </div>
      </div>
      <nav className="flex-1 space-y-0.5 p-2">
        {LINKS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              clsx(
                'flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors',
                isActive ? 'bg-night-700 text-ok-400' : 'text-steel-300 hover:bg-night-700/60',
              )
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-night-600 p-3 text-[11px] leading-relaxed text-steel-400">
        Toutes les données affichées proviennent des preuves importées et de la chaîne d'audit.
      </div>
    </aside>
  );
}
