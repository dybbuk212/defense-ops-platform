/** Overrides Unbound (pfSense) et blocage de domaines. */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, apiPost } from '../../lib/api';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Table } from '../../components/ui/Table';
import { Badge } from '../../components/ui/Badge';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import { OverrideForm } from './OverrideForm';

export interface DnsOverride {
  id: number;
  host: string;
  domain: string;
  ip: string;
  descr: string;
  enabled: boolean;
  createdAt: string;
}

export function DNSPage() {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['dns'], queryFn: () => apiGet<{ total: number; entries: DnsOverride[] }>('/dns') });
  const blocklist = useQuery({ queryKey: ['dns', 'blocklist'], queryFn: () => apiGet<{ total: number; entries: Array<{ domain: string; reason: string; addedAt: string; addedBy: string }> }>('/dns/blocklist') });
  const [domain, setDomain] = useState('');
  const [reason, setReason] = useState('');
  const block = useMutation({
    mutationFn: () => apiPost('/dns/block', { domain, reason }),
    onSuccess: async () => {
      setDomain('');
      setReason('');
      await qc.invalidateQueries({ queryKey: ['dns', 'blocklist'] });
    },
  });

  return (
    <>
      <div>
        <h1 className="text-xl font-semibold text-steel-200">DNS interne</h1>
        <p className="text-sm text-steel-400">
          Overrides Unbound répliqués depuis pfSense. Une entrée n'est enregistrée en base que si pfSense a confirmé le
          push (ou si le push est explicitement désactivé).
        </p>
      </div>

      <OverrideForm />

      <Card title="Overrides enregistrés">
        {list.isPending && <Loading />}
        {list.error && <ErrorBox error={list.error} />}
        {list.data && (
          <Table head={['Hôte', 'Domaine', 'Adresse', 'Description', 'Actif', 'Créé le']} empty={list.data.entries.length === 0}>
            {list.data.entries.map((e) => (
              <tr key={e.id}>
                <td className="font-mono">{e.host}</td>
                <td className="font-mono">{e.domain}</td>
                <td className="font-mono">{e.ip}</td>
                <td className="text-steel-400">{e.descr || '—'}</td>
                <td>{e.enabled ? <Badge className="border-ok-500/40 text-ok-400">oui</Badge> : <Badge>non</Badge>}</td>
                <td className="text-steel-400">{fmtDate(e.createdAt)}</td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      <Card title="Domaines bloqués">
        <div className="grid gap-2 md:grid-cols-3">
          <input className="input" placeholder="domaine.example" value={domain} onChange={(e) => setDomain(e.target.value)} aria-label="Domaine à bloquer" />
          <input className="input md:col-span-2" placeholder="Motif (ex. hameçonnage signalé le 24/12)" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Motif" />
        </div>
        <button className="btn-danger mt-2" onClick={() => block.mutate()} disabled={domain.length < 3 || reason.length < 5}>
          Bloquer
        </button>
        {block.error && <ErrorBox error={block.error} />}
        {blocklist.data && blocklist.data.entries.length > 0 && (
          <ul className="mt-3 space-y-1 text-sm">
            {blocklist.data.entries.map((b) => (
              <li key={`${b.domain}-${b.addedAt}`} className="flex justify-between border-b border-night-700 pb-1">
                <span className="font-mono">{b.domain}</span>
                <span className="text-xs text-steel-400">
                  {b.reason} · {fmtDate(b.addedAt)}
                </span>
              </li>
            ))}
          </ul>
        )}
        {blocklist.data?.entries.length === 0 && <p className="mt-3 text-sm text-steel-400">Aucun domaine bloqué.</p>}
      </Card>
    </>
  );
}
