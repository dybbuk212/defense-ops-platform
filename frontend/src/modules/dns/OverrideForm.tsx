import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { apiPost } from '../../lib/api';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { ErrorBox } from '../../components/ui/Loading';

interface CreateResult {
  entry: { host: string; domain: string; ip: string };
  pushed: boolean;
  detail: string;
}

export function OverrideForm() {
  const qc = useQueryClient();
  const [host, setHost] = useState('');
  const [domain, setDomain] = useState('');
  const [ip, setIp] = useState('');
  const [push, setPush] = useState(true);
  const [result, setResult] = useState<CreateResult | null>(null);

  const create = useMutation({
    mutationFn: () => apiPost<CreateResult>('/dns', { host, domain, ip, push, descr: 'créé depuis l’interface' }),
    onSuccess: async (res) => {
      setResult(res);
      await qc.invalidateQueries({ queryKey: ['dns'] });
    },
  });

  return (
    <Card title="Nouvel override">
      <div className="grid gap-2 md:grid-cols-4">
        <input className="input" placeholder="hôte (ex. wazuh)" value={host} onChange={(e) => setHost(e.target.value)} aria-label="Hôte" />
        <input className="input" placeholder="domaine (ex. corp.local)" value={domain} onChange={(e) => setDomain(e.target.value)} aria-label="Domaine" />
        <input className="input font-mono" placeholder="10.0.0.10" value={ip} onChange={(e) => setIp(e.target.value)} aria-label="Adresse IP" />
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1 text-xs text-steel-400">
            <input type="checkbox" checked={push} onChange={(e) => setPush(e.target.checked)} /> pousser vers pfSense
          </label>
          <Button variant="primary" onClick={() => create.mutate()} disabled={!host || !domain || !ip || create.isPending}>
            {create.isPending ? 'Envoi…' : 'Créer'}
          </Button>
        </div>
      </div>
      {create.error && <ErrorBox error={create.error} />}
      {result && (
        <p className="mt-2 text-xs">
          <Badge className={result.pushed ? 'border-ok-500/40 text-ok-400' : 'border-warn-500/40 text-warn-400'}>
            {result.pushed ? 'poussé' : 'local uniquement'}
          </Badge>{' '}
          <span className="text-steel-400">{result.detail}</span>
        </p>
      )}
    </Card>
  );
}
