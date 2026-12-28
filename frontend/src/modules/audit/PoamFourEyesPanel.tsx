/**
 * Panneau « POA&M — acceptation de risque four-eyes & remédiation dry-run ».
 *
 * Séparation des tâches (AC.L2-3.1.4) : un opérateur PROPOSE l'acceptation
 * de risque (justification ≥ 20 caractères), un SECOND opérateur distinct
 * APPROUVE — l'auteur voit « second approbateur requis » et aucun bouton.
 * Le bouton « Plan dry-run » appelle le pont de remédiation : il valide le
 * flag éventuellement annoté contre les paramètres réels de MeraglimFSO et
 * affiche l'aperçu ; l'exécution Apply reste dans l'assistant Deploy (MFA).
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, apiPost, ApiError } from '../../lib/api';
import { useAuth } from '../../hooks/useAuth';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import type { PoamItem } from '../../lib/types';

interface RemediationPlanResponse {
  poamId: string;
  remediationAvailable: boolean;
  remediationFlag: string | null;
  dryRunDefault: boolean;
  reason: string | null;
  plan: {
    commandLine: string;
    executable: boolean;
    blockers: Array<{ code: string; message: string }>;
    warnings: string[];
  } | null;
  retest: { instructions: string; endpoint: string };
}

const inputCls =
  'w-full rounded-md border border-night-600 bg-night-800 px-3 py-2 text-sm text-steel-200 placeholder:text-steel-500 focus:border-steel-400 focus:outline-none';

function errText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === 'MFA_REQUIRED') return 'MFA requis : activez le second facteur sur votre compte pour cette action.';
    if (err.code === 'SEPARATION_OF_DUTIES_VIOLATION') return 'Séparation des tâches : l’auteur ne peut pas approuver sa propre proposition.';
    return err.message;
  }
  return err instanceof Error ? err.message : 'erreur inattendue';
}

export function PoamFourEyesPanel() {
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const [proposeId, setProposeId] = useState<string | null>(null);
  const [justification, setJustification] = useState('');
  const [flag, setFlag] = useState('');
  const [rejectId, setRejectId] = useState<string | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [plan, setPlan] = useState<RemediationPlanResponse | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const poam = useQuery({
    queryKey: ['poam-four-eyes'],
    queryFn: () => apiGet<{ total: number; items: PoamItem[] }>('/audit/poam?status=Open'),
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['poam-four-eyes'] });
    void queryClient.invalidateQueries({ queryKey: ['poam'] });
    void queryClient.invalidateQueries({ queryKey: ['overview'] });
  };

  const propose = useMutation({
    mutationFn: (id: string) =>
      apiPost(`/audit/poam/${id}/propose-acceptance`, {
        justification: justification.trim(),
        ...(flag.trim() ? { remediationFlag: flag.trim() } : {}),
      }),
    onSuccess: () => {
      setProposeId(null);
      setJustification('');
      setFlag('');
      setDone('Proposition enregistrée : un second opérateur doit l’approuver pour clôturer.');
      invalidate();
    },
  });

  const approve = useMutation({
    mutationFn: (id: string) => apiPost(`/audit/poam/${id}/approve-acceptance`, {}),
    onSuccess: () => {
      setDone('Acceptation de risque approuvée en four-eyes : POA&M clôturé.');
      invalidate();
    },
  });

  const reject = useMutation({
    mutationFn: (id: string) => apiPost(`/audit/poam/${id}/reject-acceptance`, { reason: rejectReason.trim() }),
    onSuccess: () => {
      setRejectId(null);
      setRejectReason('');
      setDone('Proposition rejetée : le POA&M reste ouvert.');
      invalidate();
    },
  });

  const planMut = useMutation({
    mutationFn: (id: string) => apiPost<RemediationPlanResponse>(`/audit/poam/${id}/remediation-plan`, {}),
    onSuccess: (data) => setPlan(data),
  });

  const items = poam.data?.items ?? [];
  const sevCls: Record<string, string> = {
    Critical: 'bg-rose-500/15 text-rose-300',
    High: 'bg-amber-500/15 text-amber-300',
    Medium: 'bg-sky-500/15 text-sky-300',
    Low: 'bg-night-700 text-steel-300',
  };

  return (
    <Card title="POA&M ouverts — acceptation de risque four-eyes & remédiation dry-run" tone="neutral">
      <p className="mb-3 text-xs leading-relaxed text-steel-400">
        Une acceptation de risque exige deux opérateurs distincts (séparation des tâches AC.L2-3.1.4) :
        proposition motivée (≥ 20 caractères) puis approbation par un second compte MFA. La clôture par
        re-test technique (PASS frais ré-importé) reste possible à tout moment via le patch POA&M.
        Le « plan dry-run » valide le flag annoté contre les paramètres réels de MeraglimFSO — aucune
        exécution n’est déclenchée depuis ce panneau.
      </p>
      {done && <p className="mb-3 text-xs text-emerald-300">{done}</p>}
      {poam.isPending && <p className="text-xs text-steel-400">Chargement…</p>}
      {poam.isError && <p className="text-xs text-rose-300">POA&M indisponibles ({errText(poam.error)}).</p>}
      {!poam.isPending && items.length === 0 && <p className="text-xs text-steel-500">Aucun POA&M ouvert.</p>}

      <div className="max-h-96 overflow-auto">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 bg-night-800 text-steel-400">
            <tr>
              <th className="py-1 pr-2 font-medium">POA&M</th>
              <th className="py-1 pr-2 font-medium">Faiblesse</th>
              <th className="py-1 pr-2 font-medium">Échéance</th>
              <th className="py-1 pr-2 font-medium">Proposition</th>
              <th className="py-1 font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-night-700/60 text-steel-300">
            {items.map((p) => {
              const mine = user?.email?.toLowerCase() === p.proposedBy?.toLowerCase();
              return (
                <tr key={p.id}>
                  <td className="py-1.5 pr-2 whitespace-nowrap">
                    <span className="font-mono">{p.id}</span>{' '}
                    <span className={`rounded px-1.5 py-0.5 ${sevCls[p.severity] ?? 'bg-night-700 text-steel-300'}`}>{p.severity}</span>
                    <span className="block font-mono text-steel-500">{p.controlId ?? p.practiceId ?? '—'}</span>
                  </td>
                  <td className="py-1.5 pr-2">{p.weakness}</td>
                  <td className="py-1.5 pr-2 whitespace-nowrap">{fmtDate(p.dueDate)}</td>
                  <td className="py-1.5 pr-2 whitespace-nowrap">
                    {p.proposedBy ? (
                      <>
                        par {p.proposedBy}
                        <span className="block text-steel-500">{p.remediationFlag ? `flag : -${p.remediationFlag.replace(/^-+/, '')}` : 'en attente d’un second opérateur'}</span>
                      </>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="py-1.5 whitespace-nowrap">
                    <span className="flex flex-wrap items-center gap-2">
                      {!p.proposedBy && (
                        <button type="button" className="text-sky-300 hover:underline" onClick={() => { setProposeId(p.id); setDone(null); }}>
                          Proposer l’acceptation
                        </button>
                      )}
                      {p.proposedBy && mine && <span className="text-steel-500">second approbateur requis</span>}
                      {p.proposedBy && !mine && rejectId !== p.id && (
                        <>
                          <button type="button" className="text-emerald-300 hover:underline disabled:opacity-40" disabled={approve.isPending} onClick={() => approve.mutate(p.id)}>
                            Approuver
                          </button>
                          <button type="button" className="text-rose-300 hover:underline" onClick={() => setRejectId(p.id)}>
                            Rejeter
                          </button>
                        </>
                      )}
                      <button type="button" className="text-steel-300 hover:underline disabled:opacity-40" disabled={planMut.isPending} onClick={() => { setPlan(null); planMut.mutate(p.id); }}>
                        Plan dry-run
                      </button>
                    </span>
                    {rejectId === p.id && (
                      <span className="mt-1 flex items-center gap-1">
                        <input className="w-44 rounded border border-night-600 bg-night-800 px-2 py-1" placeholder="Motif du rejet (≥ 15 car.)" value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} aria-label="Motif du rejet" />
                        <button type="button" className="text-rose-300 hover:underline disabled:opacity-40" disabled={rejectReason.trim().length < 15 || reject.isPending} onClick={() => reject.mutate(p.id)}>
                          Confirmer le rejet
                        </button>
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {proposeId && (
        <form
          className="mt-3 space-y-2 border-t border-night-600/60 pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (justification.trim().length >= 20) propose.mutate(proposeId);
          }}
        >
          <p className="text-xs text-steel-300">
            Proposition pour <span className="font-mono">{proposeId}</span> — un second opérateur devra l’approuver.
          </p>
          <textarea className={inputCls} rows={3} value={justification} onChange={(e) => setJustification(e.target.value)} placeholder="Justification de l’acceptation de risque (≥ 20 caractères)" aria-label="Justification" />
          <input className={inputCls} value={flag} onChange={(e) => setFlag(e.target.value)} placeholder="Flag MeraglimFSO annoté (optionnel, ex. DisableRdp)" aria-label="Flag de remédiation" />
          <button type="submit" disabled={justification.trim().length < 20 || propose.isPending} className="rounded-md bg-steel-400 px-4 py-2 text-sm font-semibold text-night-900 disabled:opacity-40">
            {propose.isPending ? 'Enregistrement…' : 'Proposer (MFA)'}
          </button>
          {propose.isError && <p className="text-xs text-rose-300">{errText(propose.error)}</p>}
        </form>
      )}

      {(approve.isError || reject.isError || planMut.isError) && (
        <p className="mt-2 text-xs text-rose-300">{errText(approve.error ?? reject.error ?? planMut.error)}</p>
      )}

      {plan && (
        <div className="mt-3 rounded-md border border-night-600/60 bg-night-800/60 px-3 py-2 text-xs text-steel-300">
          <p className="font-medium text-steel-200">
            Plan de remédiation — {plan.poamId} {plan.remediationAvailable ? '(aperçu dry-run prêt)' : '(indisponible)'}
          </p>
          {plan.plan ? (
            <>
              <code className="mt-1 block break-all font-mono text-steel-200">{plan.plan.commandLine}</code>
              {plan.plan.blockers.length > 0 && (
                <ul className="mt-1 list-inside list-disc text-amber-300">
                  {plan.plan.blockers.map((b) => (
                    <li key={b.code}>{b.message}</li>
                  ))}
                </ul>
              )}
              <p className="mt-1 text-steel-500">Aucune exécution depuis ce panneau : reprenez ce plan dans l’assistant Deploy (MFA, dry-run).</p>
            </>
          ) : (
            <p className="mt-1">{plan.reason}</p>
          )}
          <p className="mt-2 text-steel-400">{plan.retest.instructions}</p>
        </div>
      )}
    </Card>
  );
}
