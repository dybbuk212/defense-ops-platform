import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../lib/api';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { ErrorBox, Loading } from '../../components/ui/Loading';

interface Rollout {
  id: number;
  version: string;
  targetGroup: string;
  stage: 'canary' | 'pilot' | 'broad';
  status: string;
  scheduledAt: string | null;
  successCount: number;
  failureCount: number;
}

const STAGE_COLOR: Record<string, string> = {
  canary: 'border-warn-500/40 text-warn-400',
  pilot: 'border-steel-400/40 text-steel-300',
  broad: 'border-ok-500/40 text-ok-400',
};

export function RolloutTimeline() {
  const rollouts = useQuery({ queryKey: ['ota', 'rollouts'], queryFn: () => apiGet<{ total: number; rollouts: Rollout[] }>('/ota/rollouts') });

  return (
    <Card title="Vagues de déploiement">
      {rollouts.isPending && <Loading />}
      {rollouts.error && <ErrorBox error={rollouts.error} />}
      {rollouts.data && rollouts.data.rollouts.length === 0 && (
        <p className="py-6 text-center text-sm text-steel-400">
          Aucune vague planifiée. Publiez un paquet puis appelez <span className="font-mono">POST /api/ota/plan</span>.
        </p>
      )}
      {rollouts.data && rollouts.data.rollouts.length > 0 && (
        <ol className="space-y-2 text-sm">
          {rollouts.data.rollouts.map((r) => {
            const total = r.successCount + r.failureCount;
            const rate = total === 0 ? 0 : Math.round((r.failureCount / total) * 100);
            return (
              <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-night-700 pb-2 last:border-0">
                <div>
                  <p className="font-medium text-steel-200">
                    v{r.version} <span className="text-steel-400">· {r.targetGroup}</span>
                  </p>
                  <p className="text-xs text-steel-400">
                    {r.scheduledAt ? `planifié ${fmtDate(r.scheduledAt)}` : 'sans date'} · succès {r.successCount} · échecs {r.failureCount}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Badge className={STAGE_COLOR[r.stage]}>{r.stage}</Badge>
                  <Badge className={r.status === 'completed' ? 'border-ok-500/40 text-ok-400' : r.status === 'paused' ? 'border-alert-500/40 text-alert-400' : ''}>{r.status}</Badge>
                  {total > 0 && <span className={rate > 3 ? 'text-alert-400' : 'text-steel-400'}>{rate} % d'échec</span>}
                </div>
              </li>
            );
          })}
        </ol>
      )}
      <p className="mt-3 text-xs text-steel-400">
        Une vague est suspendue automatiquement si le taux d'échec dépasse son seuil (5 % canary, 3 % pilot, 2 % broad).
      </p>
    </Card>
  );
}
