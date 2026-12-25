import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';

const KIND_COLOR: Record<string, string> = {
  status: 'text-warn-400',
  action: 'text-ok-400',
  evidence: 'text-steel-300',
  ai: 'text-steel-400',
  note: 'text-steel-300',
};

export function Timeline({ events }: { events: Array<{ id: number; at: string; actor: string; kind: string; body: string }> }) {
  return (
    <Card title={`Journal (${events.length})`}>
      <ol className="space-y-3 text-sm">
        {events.map((e) => (
          <li key={e.id} className="border-l-2 border-night-600 pl-3">
            <div className="flex items-center gap-2 text-xs text-steel-400">
              <span>{fmtDate(e.at)}</span>
              <Badge className={KIND_COLOR[e.kind]}>{e.kind}</Badge>
              <span>{e.actor}</span>
            </div>
            <p className="mt-0.5 text-steel-200">{e.body}</p>
          </li>
        ))}
        {events.length === 0 && <li className="text-steel-400">Aucun événement.</li>}
      </ol>
    </Card>
  );
}
