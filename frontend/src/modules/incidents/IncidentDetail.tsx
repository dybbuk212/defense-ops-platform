/** Détail d'un incident : transitions, journal, exécution de playbook. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { apiGet, apiPost } from '../../lib/api';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import { PlaybookRunner } from './PlaybookRunner';
import { Timeline } from './Timeline';
import type { Incident } from '../../lib/types';

interface Detail {
  incident: Incident;
  events: Array<{ id: number; at: string; actor: string; kind: string; body: string }>;
}

const NEXT_STATES: Record<Incident['status'], Incident['status'][]> = {
  open: ['investigating', 'contained'],
  investigating: ['contained', 'eradicated'],
  contained: ['eradicated', 'investigating'],
  eradicated: ['recovered', 'contained'],
  recovered: ['closed', 'eradicated'],
  closed: [],
};

export function IncidentDetail() {
  const { id = '' } = useParams();
  const qc = useQueryClient();
  const detail = useQuery({ queryKey: ['incident', id], queryFn: () => apiGet<Detail>(`/incidents/${id}`) });
  const transition = useMutation({
    mutationFn: (to: Incident['status']) => apiPost(`/incidents/${id}/transition`, { to }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['incident', id] });
    },
  });

  if (detail.isPending) return <Loading />;
  if (detail.error) return <ErrorBox error={detail.error} />;
  const { incident, events } = detail.data;

  return (
    <>
      <div>
        <p className="font-mono text-xs text-steel-400">{incident.id}</p>
        <h1 className="text-xl font-semibold text-steel-200">{incident.title}</h1>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-steel-400">
          <Badge>{incident.severity}</Badge>
          <Badge>{incident.status}</Badge>
          <Badge>phase {incident.phase}</Badge>
          <span>hôte {incident.host ?? '—'}</span>
          <span>détecté {fmtDate(incident.detectedAt)}</span>
          {incident.mitre.map((t) => (
            <Badge key={t} className="border-night-600 text-steel-300">
              MITRE {t}
            </Badge>
          ))}
        </div>
      </div>

      <Card title="Transitions autorisées">
        <div className="flex flex-wrap gap-2">
          {NEXT_STATES[incident.status].length === 0 && <p className="text-sm text-steel-400">Incident clos : aucune transition possible.</p>}
          {NEXT_STATES[incident.status].map((s) => (
            <Button key={s} variant="ghost" onClick={() => transition.mutate(s)} disabled={transition.isPending}>
              → {s}
            </Button>
          ))}
        </div>
        {transition.error && <ErrorBox error={transition.error} />}
        <p className="mt-3 text-xs text-steel-400">
          Les transitions hors séquence sont refusées par l'API (409). La clôture exige un passage par « recovered ».
        </p>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Timeline events={events} />
        <PlaybookRunner incidentId={incident.id} currentPlaybook={incident.playbookId} />
      </div>
    </>
  );
}
