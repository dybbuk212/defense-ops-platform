/** Inventaire de flotte + résumé (source de vérité affichée explicitement). */
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { apiGet } from '../../lib/api';
import { fmtRelative } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Stat } from '../../components/ui/Stat';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import { AgentTable } from './AgentTable';
import { DeployModal } from './DeployModal';
import type { Agent } from '../../lib/types';

interface Summary {
  total: number;
  active: number;
  disconnected: number;
  outdated: number;
  sysmonMissing: number;
  wazuhReachable: boolean;
  detail: string;
}

export function AgentsPage() {
  const [deployFor, setDeployFor] = useState<string | null>(null);
  const agents = useQuery({ queryKey: ['agents'], queryFn: () => apiGet<{ source: string; total: number; agents: Agent[] }>('/agents') });
  const summary = useQuery({ queryKey: ['agents', 'summary'], queryFn: () => apiGet<Summary>('/agents/summary'), retry: false });

  return (
    <>
      <div>
        <h1 className="text-xl font-semibold text-steel-200">Agents supervisés</h1>
        <p className="text-sm text-steel-400">
          Source d'inventaire : cache local de synchronisation Wazuh. Le détail du manager est affiché séparément —
          aucune fusion silencieuse.
        </p>
      </div>

      {summary.data && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
          <Stat label="Total" value={summary.data.total} />
          <Stat label="Actifs" value={summary.data.active} tone="ok" />
          <Stat label="Déconnectés" value={summary.data.disconnected} tone={summary.data.disconnected > 0 ? 'alert' : 'ok'} />
          <Stat label="Version obsolète" value={summary.data.outdated} tone={summary.data.outdated > 0 ? 'warn' : 'ok'} />
          <Stat label="Sans Sysmon" value={summary.data.sysmonMissing} tone={summary.data.sysmonMissing > 0 ? 'warn' : 'ok'} />
        </div>
      )}
      {summary.data && !summary.data.wazuhReachable && (
        <Card tone="warn" title="Manager Wazuh injoignable">
          <p className="text-sm text-steel-300">{summary.data.detail}</p>
          <p className="mt-1 text-xs text-steel-400">
            Les chiffres ci-dessus proviennent du dernier état synchronisé (colonne « dernière synchro ») et peuvent être
            périmés.
          </p>
        </Card>
      )}

      <Card title="Postes">
        {agents.isPending && <Loading />}
        {agents.error && <ErrorBox error={agents.error} />}
        {agents.data && <AgentTable agents={agents.data.agents} onDeploy={setDeployFor} />}
      </Card>

      {deployFor && <DeployModal hostname={deployFor} onClose={() => setDeployFor(null)} />}

      <Card title="Dernière synchronisation">
        <p className="text-sm text-steel-400">
          {agents.data?.agents[0]?.lastKeepalive ? `Dernier keepalive reçu ${fmtRelative(agents.data.agents[0].lastKeepalive)}` : 'Aucun keepalive enregistré.'}
        </p>
      </Card>
    </>
  );
}
