import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiGet } from '../../lib/api';
import { fmtRelative, severityClass } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import type { Incident } from '../../lib/types';

export function RecentIncidents() {
  const incidents = useQuery({
    queryKey: ['incidents', 'recent'],
    queryFn: () => apiGet<{ total: number; items: Incident[] }>('/incidents?limit=5'),
  });

  return (
    <Card
      title="Incidents récents"
      actions={
        <Link to="/incidents" className="text-xs text-ok-400 hover:underline">
          tout voir
        </Link>
      }
    >
      {incidents.isPending && <p className="text-sm text-steel-400">Chargement…</p>}
      {incidents.error && <p className="text-sm text-alert-400">Indisponible : {(incidents.error as Error).message}</p>}
      {incidents.data && (
        <ul className="space-y-2 text-sm">
          {incidents.data.items.map((i) => (
            <li key={i.id} className="border-b border-night-700 pb-2 last:border-0">
              <div className="flex items-center justify-between gap-2">
                <Link to={`/incidents/${i.id}`} className="truncate font-medium text-steel-200 hover:text-ok-400">
                  {i.title}
                </Link>
                <Badge className={severityClass[i.severity]}>{i.severity}</Badge>
              </div>
              <p className="text-xs text-steel-400">
                {i.id} · {i.status} · {i.host ?? 'hôte inconnu'} · détecté {fmtRelative(i.detectedAt)}
                {i.slaBreached ? ' · SLA dépassé' : ''}
              </p>
            </li>
          ))}
          {incidents.data.items.length === 0 && <li className="text-steel-400">Aucun incident ouvert.</li>}
        </ul>
      )}
    </Card>
  );
}
