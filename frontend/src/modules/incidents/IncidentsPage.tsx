/** Liste des incidents avec création (MFA requise côté API). */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiGet, apiPost } from '../../lib/api';
import { fmtRelative, severityClass } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Table } from '../../components/ui/Table';
import { Modal } from '../../components/ui/Modal';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import type { Incident } from '../../lib/types';

export function IncidentsPage() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState<Incident['severity']>('medium');
  const [host, setHost] = useState('');

  const list = useQuery({
    queryKey: ['incidents'],
    queryFn: () => apiGet<{ total: number; items: Incident[] }>('/incidents?limit=100'),
  });

  const create = useMutation({
    mutationFn: () => apiPost<Incident>('/incidents', { title, severity, host: host || undefined }),
    onSuccess: async () => {
      setOpen(false);
      setTitle('');
      setHost('');
      await qc.invalidateQueries({ queryKey: ['incidents'] });
    },
  });

  return (
    <>
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-xl font-semibold text-steel-200">Incidents</h1>
          <p className="text-sm text-steel-400">Cycle de vie NIST SP 800-61 r2 · transitions contrôlées</p>
        </div>
        <Button variant="primary" onClick={() => setOpen(true)}>
          Déclarer un incident
        </Button>
      </div>

      <Card>
        {list.isPending && <Loading />}
        {list.error && <ErrorBox error={list.error} />}
        {list.data && (
          <Table head={['Identifiant', 'Titre', 'Sévérité', 'Statut', 'Hôte', 'Détecté', 'SLA']} empty={list.data.items.length === 0}>
            {list.data.items.map((i) => (
              <tr key={i.id}>
                <td className="font-mono text-xs">{i.id}</td>
                <td>
                  <Link to={`/incidents/${i.id}`} className="hover:text-ok-400">
                    {i.title}
                  </Link>
                </td>
                <td>
                  <Badge className={severityClass[i.severity]}>{i.severity}</Badge>
                </td>
                <td>{i.status}</td>
                <td className="text-steel-400">{i.host ?? '—'}</td>
                <td className="text-steel-400">{fmtRelative(i.detectedAt)}</td>
                <td className={i.slaBreached ? 'text-alert-400' : 'text-steel-400'}>
                  {i.slaDueAt ? fmtRelative(i.slaDueAt).replace('il y a', 'échu') : '—'}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      <Modal
        open={open}
        title="Déclarer un incident"
        onClose={() => setOpen(false)}
        footer={
          <>
            <Button onClick={() => setOpen(false)}>Annuler</Button>
            <Button variant="primary" onClick={() => create.mutate()} disabled={title.length < 4 || create.isPending}>
              {create.isPending ? 'Enregistrement…' : 'Créer'}
            </Button>
          </>
        }
      >
        <div>
          <label className="label" htmlFor="t">
            Titre
          </label>
          <input id="t" className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Ex. Chiffrement de partage détecté sur SRV-FICHIERS" />
        </div>
        <div>
          <label className="label" htmlFor="s">
            Sévérité
          </label>
          <select id="s" className="input" value={severity} onChange={(e) => setSeverity(e.target.value as Incident['severity'])}>
            <option value="low">low — 72 h</option>
            <option value="medium">medium — 24 h</option>
            <option value="high">high — 8 h</option>
            <option value="critical">critical — 4 h</option>
          </select>
        </div>
        <div>
          <label className="label" htmlFor="h">
            Hôte concerné (optionnel)
          </label>
          <input id="h" className="input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="POSTE-DEMO" />
        </div>
        {create.error && <ErrorBox error={create.error} />}
      </Modal>
    </>
  );
}
