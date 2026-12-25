import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../lib/api';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';

interface Guardrails {
  input: string[];
  output: string[];
  principles: string[];
}

export function GuardrailPanel() {
  const g = useQuery({ queryKey: ['guardrails'], queryFn: () => apiGet<Guardrails>('/ai/guardrails') });

  return (
    <Card title="Garde-fous actifs">
      {g.error && <p className="text-sm text-alert-400">Indisponible : {(g.error as Error).message}</p>}
      {g.data && (
        <>
          <p className="text-xs font-semibold uppercase tracking-wider text-steel-400">Entrée</p>
          <div className="mb-3 mt-1 flex flex-wrap gap-1">
            {g.data.input.map((r) => (
              <Badge key={r} className="border-warn-500/40 text-warn-400">
                {r}
              </Badge>
            ))}
          </div>
          <p className="text-xs font-semibold uppercase tracking-wider text-steel-400">Sortie</p>
          <div className="mb-3 mt-1 flex flex-wrap gap-1">
            {g.data.output.map((r) => (
              <Badge key={r} className="border-alert-500/40 text-alert-400">
                {r}
              </Badge>
            ))}
          </div>
          <p className="text-xs font-semibold uppercase tracking-wider text-steel-400">Principes</p>
          <ul className="mt-1 list-inside list-disc space-y-1 text-xs text-steel-300">
            {g.data.principles.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </>
      )}
      {g.isPending && <p className="text-sm text-steel-400">Chargement…</p>}
    </Card>
  );
}
