import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiGet } from '../../lib/api';
import { fmtRelative } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import type { Agent } from '../../lib/types';

export function AgentStatus() {
  const agents = useQuery({
    queryKey: ['agents'],
    queryFn: () => apiGet<{ source: string; total: number; agents: Agent[] }>('/agents'),
  });

  return (
    <Card
      title="Flotte supervisée"
      actions={
        <Link to="/agents" className="text-xs text-ok-400 hover:underline">
          tout voir
        </Link>
      }
    >
      {agents.isPending && <p className="text-sm text-steel-400">Chargement…</p>}
      {agents.error && <p className="text-sm text-alert-400">Flotte indisponible : {(agents.error as Error).message}</p>}
      {agents.data && (
        <ul className="space-y-2 text-sm">
          {agents.data.agents.slice(0, 5).map((a) => (
            <li key={a.id} className="flex items-center justify-between gap-2 border-b border-night-700 pb-2 last:border-0">
              <div className="min-w-0">
                <p className="truncate font-medium text-steel-200">{a.hostname}</p>
                <p className="text-xs text-steel-400">
                  {a.ip ?? 'IP inconnue'} · {a.osName ?? 'OS inconnu'} · {fmtRelative(a.lastKeepalive)}
                </p>
              </div>
              <div className="flex shrink-0 gap-1">
                <Badge
                  className={
                    a.status === 'active'
                      ? 'border-ok-500/40 bg-ok-500/10 text-ok-400'
                      : 'border-alert-500/40 bg-alert-500/10 text-alert-400'
                  }
                >
                  {a.status}
                </Badge>
                {!a.sysmon && <Badge className="border-warn-500/40 text-warn-400">sans Sysmon</Badge>}
              </div>
            </li>
          ))}
          {agents.data.agents.length === 0 && <li className="text-steel-400">Aucun agent enregistré.</li>}
        </ul>
      )}
    </Card>
  );
}
