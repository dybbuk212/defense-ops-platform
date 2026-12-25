import { fmtRelative } from '../../lib/format';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Table } from '../../components/ui/Table';
import type { Agent } from '../../lib/types';

export function AgentTable({ agents, onDeploy }: { agents: Agent[]; onDeploy: (hostname: string) => void }) {
  return (
    <Table head={['Hôte', 'IP', 'Système', 'Wazuh', 'Statut', 'Sysmon', 'Keepalive', '']} empty={agents.length === 0}>
      {agents.map((a) => (
        <tr key={a.id}>
          <td className="font-medium text-steel-200">{a.hostname}</td>
          <td className="font-mono text-xs text-steel-400">{a.ip ?? '—'}</td>
          <td className="text-steel-400">{a.osName ?? '—'}</td>
          <td className="font-mono text-xs">{a.wazuhVersion ?? '—'}</td>
          <td>
            <Badge
              className={
                a.status === 'active' ? 'border-ok-500/40 bg-ok-500/10 text-ok-400' : 'border-alert-500/40 bg-alert-500/10 text-alert-400'
              }
            >
              {a.status}
            </Badge>
          </td>
          <td>{a.sysmon ? <span className="text-ok-400">oui</span> : <span className="text-warn-400">non</span>}</td>
          <td className="text-steel-400">{fmtRelative(a.lastKeepalive)}</td>
          <td>
            <Button onClick={() => onDeploy(a.hostname)}>déployer</Button>
          </td>
        </tr>
      ))}
    </Table>
  );
}
