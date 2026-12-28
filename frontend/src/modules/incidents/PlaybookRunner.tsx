/** Exécution d'un playbook en dry-run par défaut ; l'opt-in est explicite. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiGet, apiPost } from '../../lib/api';
import { Card } from '../../components/ui/Card';
import { Button } from '../../components/ui/Button';
import { Badge } from '../../components/ui/Badge';
import { ErrorBox } from '../../components/ui/Loading';

interface Playbook {
  id: string;
  name: string;
  slaHours: number;
  practices: string[];
  steps: Array<{ order: number; title: string; action: string; reversible?: boolean; evidence?: string }>;
}

interface RunResult {
  playbookId: string;
  steps: Array<{ order: number; title: string; status: string; detail: string }>;
  warning: string;
}

const STATUS_STYLE: Record<string, string> = {
  planned: 'border-warn-500/40 text-warn-400',
  executed: 'border-ok-500/40 text-ok-400',
  manual: 'border-night-600 text-steel-300',
  skipped: 'border-night-600 text-steel-400',
};

export function PlaybookRunner({ incidentId, currentPlaybook }: { incidentId: string; currentPlaybook: string | null }) {
  const playbooks = useQuery({ queryKey: ['playbooks'], queryFn: () => apiGet<{ playbooks: Playbook[] }>('/incidents/playbooks') });
  const [selected, setSelected] = useState(currentPlaybook ?? 'ransomware');
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [armed, setArmed] = useState(false);

  async function run(): Promise<void> {
    setError(null);
    setResult(null);
    try {
      setResult(await apiPost<RunResult>(`/incidents/${incidentId}/playbook`, { playbookId: selected, dryRun: !armed }));
    } catch (err) {
      setError(err);
    }
  }

  const pb = playbooks.data?.playbooks.find((p) => p.id === selected);

  return (
    <Card title="Playbook de réponse">
      <div className="flex flex-wrap items-center gap-2">
        <select className="input max-w-xs" value={selected} onChange={(e) => setSelected(e.target.value)} aria-label="Playbook">
          {(playbooks.data?.playbooks ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
        <Button onClick={() => void run()}>Lancer (dry-run)</Button>
        <label className="flex items-center gap-1 text-xs text-steel-400">
          <input type="checkbox" checked={armed} onChange={(e) => setArmed(e.target.checked)} />
          armer (exécution réelle, MFA requise)
        </label>
      </div>

      {pb && (
        <>
          <p className="mt-3 text-xs text-steel-400">
            SLA {pb.slaHours} h · pratiques visées : {pb.practices.join(', ')}
          </p>
          <ol className="mt-2 space-y-1 text-sm">
            {pb.steps.map((s) => (
              <li key={s.order} className="flex items-start gap-2 border-b border-night-700 pb-1 last:border-0">
                <span className="font-mono text-xs text-steel-400">{s.order}.</span>
                <span className="flex-1">{s.title}</span>
                {s.reversible && <Badge className="border-ok-500/40 text-ok-400">réversible</Badge>}
              </li>
            ))}
          </ol>
        </>
      )}

      {error !== null && <ErrorBox error={error} />}
      {result && (
        <div className="mt-3 space-y-1 rounded-[3px] border border-night-600 bg-night-900 p-3 text-xs">
          {result.steps.map((s) => (
            <p key={s.order} className="flex items-center gap-2">
              <Badge className={STATUS_STYLE[s.status] ?? ''}>{s.status}</Badge>
              <span className="text-steel-300">{s.title}</span>
            </p>
          ))}
          <p className="mt-2 text-warn-400">{result.warning}</p>
        </div>
      )}
    </Card>
  );
}
