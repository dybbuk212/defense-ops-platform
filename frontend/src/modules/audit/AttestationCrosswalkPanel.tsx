/**
 * Panneau « Attestations & correspondance CMMC ↔ DNSSI » (page Conformité).
 *
 * Le document (PDF de politique, registre visiteurs, relevé de formation)
 * est haché SHA-256 **dans le navigateur** (`crypto.subtle`) : seul le
 * hash et la référence de coffre partent vers l'API — aucun fichier CUI ne
 * transite. L'enregistrement exige un compte MFA (route `audit:write`).
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, apiPost, ApiError } from '../../lib/api';
import { useAuth } from '../../hooks/useAuth';
import { fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';

interface Readiness {
  cmmc: {
    totalPractices: number;
    attestedActivePractices: number;
    technicalControls: { effectiveScorePercent: number; freshPass: number; stalePass: number; fail: number };
    expiringSoon: Array<{ practiceId: string; artifactTitle: string; expiresAt: string }>;
  };
  dnssi: { crosswalkMappings: number; caveat: string };
}

interface CrosswalkRow {
  cmmcPracticeId: string;
  targetControlId: string;
  targetControlTitle: string;
  equivalenceLevel: string;
}

interface AttestationRow {
  id: string;
  practiceId: string;
  artifactTitle: string;
  artifactType: string;
  artifactSha256: string;
  attestedBy: string;
  attestedAt: string;
  expiresAt: string;
  revokedAt: string | null;
  approvalStatus: string;
  approvedBy: string | null;
  active: boolean;
}

const TYPES = ['policy_sop', 'training_record', 'physical_log', 'vendor_agreement', 'risk_assessment'] as const;

const inputCls =
  'w-full rounded-md border border-night-600 bg-night-800 px-3 py-2 text-sm text-steel-200 placeholder:text-steel-500 focus:border-steel-400 focus:outline-none';

function errText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === 'MFA_REQUIRED') return 'MFA requis : activez le second facteur sur votre compte pour attester.';
    return err.message;
  }
  return err instanceof Error ? err.message : 'erreur inattendue';
}

async function hashLocalFile(file: File): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function AttestationCrosswalkPanel() {
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const [practiceId, setPracticeId] = useState('PE.L2-3.10.1');
  const [title, setTitle] = useState('');
  const [type, setType] = useState<(typeof TYPES)[number]>('policy_sop');
  const [sha256, setSha256] = useState('');
  const [storageRef, setStorageRef] = useState('');
  const [notes, setNotes] = useState('');
  const [validDays, setValidDays] = useState(365);
  const [filter, setFilter] = useState('');
  const [revokeId, setRevokeId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [rejectAttId, setRejectAttId] = useState<string | null>(null);
  const [rejectAttReason, setRejectAttReason] = useState('');
  const [done, setDone] = useState<string | null>(null);

  const readiness = useQuery({ queryKey: ['attestations-readiness'], queryFn: () => apiGet<Readiness>('/audit/readiness') });
  const crosswalk = useQuery({ queryKey: ['audit-crosswalk'], queryFn: () => apiGet<{ items: CrosswalkRow[] }>('/audit/crosswalk') });
  const attestations = useQuery({ queryKey: ['attestations'], queryFn: () => apiGet<{ items: AttestationRow[] }>('/audit/attestations') });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['attestations-readiness'] });
    void queryClient.invalidateQueries({ queryKey: ['attestations'] });
  };

  const create = useMutation({
    mutationFn: () =>
      apiPost('/audit/attestations', {
        practiceId: practiceId.trim(),
        artifactTitle: title.trim(),
        artifactType: type,
        artifactSha256: sha256,
        storageRef: storageRef.trim(),
        reviewNotes: notes.trim(),
        validDays,
      }),
    onSuccess: () => {
      setDone(`Attestation enregistrée pour ${practiceId.trim().toUpperCase()} (valide ${validDays} jours) — en attente d'approbation par un second opérateur (four-eyes).`);
      setSha256('');
      setNotes('');
      invalidate();
    },
  });

  const revoke = useMutation({
    mutationFn: (id: string) => apiPost(`/audit/attestations/${id}/revoke`, { reason: revokeReason.trim() }),
    onSuccess: () => {
      setRevokeId(null);
      setRevokeReason('');
      setDone('Attestation révoquée.');
      invalidate();
    },
  });

  const approve = useMutation({
    mutationFn: (id: string) => apiPost(`/audit/attestations/${id}/approve`, {}),
    onSuccess: () => {
      setDone('Attestation approuvée par un second opérateur (four-eyes) : elle compte désormais dans la couverture.');
      invalidate();
    },
  });

  const rejectAtt = useMutation({
    mutationFn: (id: string) => apiPost(`/audit/attestations/${id}/reject`, { reason: rejectAttReason.trim() }),
    onSuccess: () => {
      setRejectAttId(null);
      setRejectAttReason('');
      setDone('Attestation rejetée : elle ne compte pas dans la couverture.');
      invalidate();
    },
  });

  const canSubmit =
    practiceId.trim() !== '' && title.trim() !== '' && storageRef.trim() !== '' &&
    /^[a-f0-9]{64}$/i.test(sha256) && notes.trim().length >= 15;

  const rows = (crosswalk.data?.items ?? []).filter((r) =>
    !filter.trim() ||
    `${r.cmmcPracticeId} ${r.targetControlId} ${r.targetControlTitle}`.toLowerCase().includes(filter.trim().toLowerCase()),
  );

  const equivBadge: Record<string, string> = {
    exact: 'bg-emerald-500/15 text-emerald-300',
    partial: 'bg-amber-500/15 text-amber-300',
    superset: 'bg-sky-500/15 text-sky-300',
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Attester une preuve (pratiques non scriptées)" tone="neutral">
        <p className="mb-3 text-xs leading-relaxed text-steel-400">
          Le fichier est haché dans votre navigateur : seul le SHA-256 et la référence de coffre sont envoyés.
          Revue annuelle obligatoire (validité ≤ 365 jours). Compte MFA requis.
        </p>
        {readiness.data && readiness.data.cmmc.expiringSoon.length > 0 && (
          <p className="mb-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            ⚠ {readiness.data.cmmc.expiringSoon.length} attestation(s) expire(nt) dans les 30 prochains jours :{' '}
            {readiness.data.cmmc.expiringSoon.map((e) => e.practiceId).join(', ')}.
          </p>
        )}
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            setDone(null);
            if (canSubmit) create.mutate();
          }}
        >
          <div className="grid grid-cols-2 gap-2">
            <input className={inputCls} value={practiceId} onChange={(e) => setPracticeId(e.target.value)} placeholder="Pratique (PE.L2-3.10.1)" aria-label="Pratique CMMC" />
            <select className={inputCls} value={type} onChange={(e) => setType(e.target.value as (typeof TYPES)[number])} aria-label="Type de pièce">
              {TYPES.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <input className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Titre du document (ex : Plan de sécurité physique 2026)" aria-label="Titre du document" />
          <input
            type="file"
            className={inputCls}
            aria-label="Fichier à hacher"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (!f) return;
              setSha256(await hashLocalFile(f));
              if (!title.trim()) setTitle(f.name.replace(/\.[^.]+$/, ''));
            }}
          />
          <input className={inputCls} value={sha256} onChange={(e) => setSha256(e.target.value.trim())} placeholder="SHA-256 du document (64 hex)" aria-label="SHA-256" />
          <div className="grid grid-cols-[1fr_8rem] gap-2">
            <input className={inputCls} value={storageRef} onChange={(e) => setStorageRef(e.target.value)} placeholder="Référence de coffre (vault/enclave/…)" aria-label="Référence de stockage" />
            <input type="number" min={1} max={365} className={inputCls} value={validDays} onChange={(e) => setValidDays(Math.min(365, Math.max(1, Number(e.target.value) || 365)))} aria-label="Durée de validité (jours)" />
          </div>
          <textarea className={inputCls} rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Notes de revue (15 caractères minimum)" aria-label="Notes de revue" />
          <button
            type="submit"
            disabled={!canSubmit || create.isPending}
            className="rounded-md bg-steel-400 px-4 py-2 text-sm font-semibold text-night-900 disabled:opacity-40"
          >
            {create.isPending ? 'Enregistrement…' : 'Attester (MFA)'}
          </button>
          {done && <p className="text-xs text-emerald-300">{done}</p>}
          {create.isError && <p className="text-xs text-rose-300">{errText(create.error)}</p>}
        </form>

        <div className="mt-4 border-t border-night-600/60 pt-3">
          <h3 className="mb-2 text-sm font-medium text-steel-200">Attestations récentes</h3>
          {attestations.isPending && <p className="text-xs text-steel-400">Chargement…</p>}
          {attestations.isError && <p className="text-xs text-steel-400">Historique indisponible ({errText(attestations.error)}).</p>}
          <ul className="divide-y divide-night-700/60 text-xs">
            {(attestations.data?.items ?? []).slice(0, 10).map((a) => (
              <li key={a.id} className="flex items-center justify-between gap-2 py-2">
                <span className="text-steel-300">
                  <span className="font-mono text-steel-100">{a.practiceId}</span> — {a.artifactTitle}
                  <span className="block text-steel-500">
                    expire le {fmtDate(a.expiresAt)} · par {a.attestedBy} ·{' '}
                    {a.revokedAt ? <span className="text-rose-300">révoquée</span> : a.approvalStatus === 'pending_approval' ? <span className="text-amber-300">en attente d'approbation</span> : a.approvalStatus === 'rejected' ? <span className="text-rose-300">rejetée</span> : a.active ? <span className="text-emerald-300">active</span> : <span className="text-amber-300">expirée</span>}
                  </span>
                </span>
                {a.approvalStatus === 'pending_approval' && !a.revokedAt && (
                  user?.email?.toLowerCase() === a.attestedBy.toLowerCase() ? (
                    <span className="text-steel-500">second approbateur requis</span>
                  ) : rejectAttId !== a.id ? (
                    <span className="flex items-center gap-2">
                      <button type="button" className="text-emerald-300 hover:underline disabled:opacity-40" disabled={approve.isPending} onClick={() => approve.mutate(a.id)}>Approuver</button>
                      <button type="button" className="text-rose-300 hover:underline" onClick={() => setRejectAttId(a.id)}>Rejeter</button>
                    </span>
                  ) : (
                    <span className="flex items-center gap-1">
                      <input className="w-44 rounded border border-night-600 bg-night-800 px-2 py-1" placeholder="Motif du rejet (≥ 15 car.)" value={rejectAttReason} onChange={(e) => setRejectAttReason(e.target.value)} aria-label="Motif du rejet" />
                      <button type="button" className="text-rose-300 hover:underline disabled:opacity-40" disabled={rejectAttReason.trim().length < 15 || rejectAtt.isPending} onClick={() => rejectAtt.mutate(a.id)}>Confirmer le rejet</button>
                    </span>
                  )
                )}
                {a.active && revokeId !== a.id && (
                  <button type="button" className="text-rose-300 hover:underline" onClick={() => setRevokeId(a.id)}>Révoquer</button>
                )}
                {revokeId === a.id && (
                  <span className="flex items-center gap-1">
                    <input className="w-44 rounded border border-night-600 bg-night-800 px-2 py-1" placeholder="Motif (≥ 15 car.)" value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} aria-label="Motif de révocation" />
                    <button
                      type="button"
                      className="text-rose-300 hover:underline disabled:opacity-40"
                      disabled={revokeReason.trim().length < 15 || revoke.isPending}
                      onClick={() => revoke.mutate(a.id)}
                    >
                      Confirmer
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
          {revoke.isError && <p className="mt-2 text-xs text-rose-300">{errText(revoke.error)}</p>}
          {approve.isError && <p className="mt-2 text-xs text-rose-300">{errText(approve.error)}</p>}
          {rejectAtt.isError && <p className="mt-2 text-xs text-rose-300">{errText(rejectAtt.error)}</p>}
        </div>
      </Card>

      <Card title="Correspondance CMMC 2.0 ↔ DNSSI (DGSSI)" tone="neutral">
        {readiness.data ? (
          <p className="mb-3 text-xs leading-relaxed text-steel-400">
            Pratiques attestées actives : <span className="text-steel-100">{readiness.data.cmmc.attestedActivePractices}</span> /{' '}
            {readiness.data.cmmc.totalPractices} · score technique effectif (fraîcheur 30 j) :{' '}
            <span className="text-steel-100">{readiness.data.cmmc.technicalControls.effectiveScorePercent}%</span> ({readiness.data.cmmc.technicalControls.freshPass} PASS frais,{' '}
            {readiness.data.cmmc.technicalControls.stalePass} périmés, {readiness.data.cmmc.technicalControls.fail} non conformes).
          </p>
        ) : (
          <p className="mb-3 text-xs text-steel-400">Lecture de préparation indisponible (base non migrée ou mode démo).</p>
        )}
        <input className={inputCls} value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filtrer (pratique, chapitre DNSSI, titre)…" aria-label="Filtrer la correspondance" />
        <div className="mt-3 max-h-96 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-night-800 text-steel-400">
              <tr>
                <th className="py-1 pr-2 font-medium">Pratique CMMC</th>
                <th className="py-1 pr-2 font-medium">Contrôle DNSSI</th>
                <th className="py-1 pr-2 font-medium">Équivalence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-night-700/60 text-steel-300">
              {rows.map((r) => (
                <tr key={`${r.cmmcPracticeId}-${r.targetControlId}`}>
                  <td className="py-1.5 pr-2 font-mono">{r.cmmcPracticeId}</td>
                  <td className="py-1.5 pr-2">
                    {r.targetControlTitle}
                    <span className="block font-mono text-steel-500">{r.targetControlId}</span>
                  </td>
                  <td className="py-1.5">
                    <span className={`rounded px-1.5 py-0.5 ${equivBadge[r.equivalenceLevel] ?? 'bg-night-700 text-steel-300'}`}>{r.equivalenceLevel}</span>
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr><td colSpan={3} className="py-3 text-steel-500">Aucune correspondance (migration 007 non appliquée ?).</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-steel-500">
          {readiness.data?.dnssi.caveat ?? 'Identifiants DNSSI provisoires — à valider contre le référentiel officiel DGSSI.'} « partial »
          (ex. SC.L2-3.13.11) : CMVP/FIPS (US) et agrément DGSSI (MA) sont deux régimes distincts.
        </p>
      </Card>
    </div>
  );
}
