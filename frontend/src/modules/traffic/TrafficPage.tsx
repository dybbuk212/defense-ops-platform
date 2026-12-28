/** Trafic pfSense/Suricata + isolation de poste (opt-in, réversible). */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, apiPost, DEMO } from '../../lib/api';
import { fmtBytes, fmtDate } from '../../lib/format';
import { Card } from '../../components/ui/Card';
import { Stat } from '../../components/ui/Stat';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Table } from '../../components/ui/Table';
import { ErrorBox, Loading } from '../../components/ui/Loading';
import { TopTalkersChart } from '../../components/charts/TopTalkersChart';
import type { ForensicCollectResult, NetworkAlarmsResponse, TrafficSummary } from '../../lib/types';

const WEBSHARK_URL = import.meta.env['VITE_WEBSHARK_URL'] ?? 'http://localhost:8085/webshark/?embed=1';

export function TrafficPage() {
  const qc = useQueryClient();
  const summary = useQuery({ queryKey: ['traffic'], queryFn: () => apiGet<TrafficSummary>('/traffic/summary'), retry: false });
  const [nonFipsOnly, setNonFipsOnly] = useState(false);
  const alarms = useQuery({
    queryKey: ['traffic-alarms', nonFipsOnly],
    queryFn: () => apiGet<NetworkAlarmsResponse>(`/traffic/alarms${nonFipsOnly ? '?nonFipsOnly=true' : ''}`),
    retry: false,
    enabled: !DEMO,
  });
  const [fIncidentId, setFIncidentId] = useState('');
  const [fClientId, setFClientId] = useState('');
  const [fHostname, setFHostname] = useState('');
  const [fArtifact, setFArtifact] = useState('Windows.System.Pslist');
  const [fJustification, setFJustification] = useState('');
  const [fArmed, setFArmed] = useState(false);
  const [fFeedback, setFFeedback] = useState<string | null>(null);
  const [ip, setIp] = useState('');
  const [justification, setJustification] = useState('');
  const [armed, setArmed] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const isolate = useMutation({
    mutationFn: () =>
      apiPost<{ id: string; expiresAt: string; dryRun: boolean; log: string[] }>('/traffic/isolate', {
        ip,
        dryRun: !armed,
        seconds: 900,
        justification,
      }),
    onSuccess: async (res) => {
      setFeedback(
        `${res.dryRun ? 'Simulation' : 'Isolation réelle'} ${res.id} — rollback automatique à ${fmtDate(res.expiresAt)}. ${res.log.join(' | ')}`,
      );
      await qc.invalidateQueries({ queryKey: ['traffic'] });
    },
  });

  const collect = useMutation({
    mutationFn: () =>
      apiPost<ForensicCollectResult>('/traffic/forensics/collect', {
        incidentId: fIncidentId,
        clientId: fClientId,
        hostname: fHostname,
        artifactName: fArtifact,
        justification: fJustification,
        armLive: fArmed,
      }),
    onSuccess: async (res) => {
      setFFeedback(
        `${res.status === 'dry_run' ? 'Simulation dry-run' : 'Collecte lancée'} — flow ${res.flowId} pour ${res.incidentId} (${res.artifactName}).`,
      );
      await qc.invalidateQueries({ queryKey: ['traffic-alarms'] });
    },
  });

  return (
    <>
      <div>
        <h1 className="text-[18px] font-semibold text-white">Trafic et isolation</h1>
        <p className="text-sm text-steel-400">
          Source : API REST pfSense v2 et alertes Suricata. Toute isolation est bornée dans le temps et réversible.
        </p>
      </div>

      {summary.isPending && <Loading />}
      {summary.error && <ErrorBox error={summary.error} />}
      {summary.data && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label="pfSense" value={summary.data.pfReachable ? 'joignable' : 'injoignable'} tone={summary.data.pfReachable ? 'ok' : 'alert'} hint={summary.data.detail.slice(0, 60)} />
            <Stat label="États actifs" value={summary.data.states} />
            <Stat label="Alertes Suricata" value={summary.data.suricata.total} tone={summary.data.suricata.critical > 0 ? 'warn' : 'neutral'} hint={`${summary.data.suricata.critical} critiques`} />
            <Stat label="Isolations en cours" value={summary.data.isolations.length} />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Premiers émetteurs (octets sortants)">
              <TopTalkersChart talkers={summary.data.topTalkers} />
            </Card>
            <Card title="Signatures les plus fréquentes">
              {summary.data.suricata.bySignature.length === 0 ? (
                <p className="py-8 text-center text-sm text-steel-400">Aucune alerte disponible.</p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {summary.data.suricata.bySignature.map((s) => (
                    <li key={s.signature} className="flex justify-between gap-2 border-b border-night-700 pb-1">
                      <span className="truncate">{s.signature}</span>
                      <span className="font-mono text-xs text-steel-400">{s.count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
        </>
      )}

      <Card title="Alarmes réseau Suricata/tshark — conformité TLS (FIPS)">
        {DEMO ? (
          <p className="text-sm text-steel-400">
            Mode démo/statique : le flux temps réel <span className="font-mono">GET /api/traffic/alarms</span> se
            branche dès que l'API est joignable et que le shipper Suricata
            (<span className="font-mono">infra/suricata/eve-hmac-shipper.py</span>) pousse les événements
            signés HMAC. Voir <span className="font-mono">docs/TELEMETRY-INGESTION.md</span>.
          </p>
        ) : (
          <>
            <label className="flex items-center gap-1 text-xs text-steel-400">
              <input
                type="checkbox"
                checked={nonFipsOnly}
                onChange={(e) => setNonFipsOnly(e.target.checked)}
              />{' '}
              suites TLS non conformes FIPS uniquement (CMMC SC.L2-3.13.11)
            </label>
            {alarms.isPending && <Loading />}
            {alarms.error && <ErrorBox error={alarms.error} />}
            {alarms.data && alarms.data.items.length === 0 && (
              <p className="py-8 text-center text-sm text-steel-400">
                Aucune alarme réseau ingérée pour le moment — le capteur pousse-t-il vers{' '}
                <span className="font-mono">POST /api/traffic/webhooks/suricata</span> ?
              </p>
            )}
            {alarms.data && alarms.data.items.length > 0 && (
              <Table head={['Heure', 'Sév.', 'Catégorie / signature', 'Flux', 'TLS / FIPS', 'Preuve pcap (SHA-256)', 'Incident']}>
                {alarms.data.items.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap text-xs">{fmtDate(a.observedAt)}</td>
                    <td>
                      <Badge className={a.severity === 1 ? 'border-alert-500/40 text-alert-400' : a.severity === 2 ? 'border-warn-500/40 text-warn-400' : 'border-night-600 text-steel-400'}>
                        {a.severity}
                      </Badge>
                    </td>
                    <td>
                      <div>{a.category}</div>
                      {a.signatureId && <div className="font-mono text-xs text-steel-400">sid {a.signatureId}</div>}
                    </td>
                    <td className="font-mono text-xs whitespace-nowrap">
                      {a.srcIp ?? '?'}
                      {a.srcPort ? `:${a.srcPort}` : ''} → {a.destIp ?? '?'}
                      {a.destPort ? `:${a.destPort}` : ''}
                      {a.proto ? ` (${a.proto})` : ''}
                    </td>
                    <td className="text-xs">
                      <div className="font-mono">{a.tlsCipher ?? '—'}</div>
                      {a.fipsCompliant === true && <Badge className="mt-1 border-ok-500/40 text-ok-400">FIPS</Badge>}
                      {a.fipsCompliant === false && <Badge className="mt-1 border-alert-500/40 text-alert-400">non-FIPS</Badge>}
                    </td>
                    <td className="font-mono text-xs" title={a.pcapSha256 ?? ''}>
                      {a.pcapSha256 ? `${a.pcapSha256.slice(0, 12)}…` : '—'}
                    </td>
                    <td className="font-mono text-xs">{a.incidentId ?? '—'}</td>
                  </tr>
                ))}
              </Table>
            )}
            {alarms.data && (
              <ul className="mt-3 space-y-1 text-xs text-steel-400">
                {alarms.data.caveats.map((c) => (
                  <li key={c}>• {c}</li>
                ))}
              </ul>
            )}
          </>
        )}
      </Card>

      <Card title="Collecte forensique Velociraptor (lecture seule, MFA + dry-run)">
        <p className="text-sm text-steel-400">
          Déclenche une collecte Velociraptor <strong>lecture seule</strong> sur un incident existant.
          Exige un compte opérateur avec MFA ; en simulation dry-run (défaut), aucun appel réseau n'est émis.
          La quarantaine du poste reste séparée : voir le formulaire d'isolation ci-dessous.
        </p>
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <div>
            <label className="label" htmlFor="f-incident">Incident</label>
            <input id="f-incident" className="input font-mono" value={fIncidentId} onChange={(e) => setFIncidentId(e.target.value)} placeholder="INC-2026-0001" disabled={DEMO} />
          </div>
          <div>
            <label className="label" htmlFor="f-artifact">Artefact Velociraptor</label>
            <select id="f-artifact" className="input" value={fArtifact} onChange={(e) => setFArtifact(e.target.value)} disabled={DEMO}>
              <option>Windows.System.Pslist</option>
              <option>Windows.Network.NetstatEnriched</option>
              <option>Windows.Sysinternals.SysmonLog</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="f-client">Client ID Velociraptor</label>
            <input id="f-client" className="input font-mono" value={fClientId} onChange={(e) => setFClientId(e.target.value)} placeholder="C.0123456789abcdef" disabled={DEMO} />
          </div>
          <div>
            <label className="label" htmlFor="f-host">Nom d'hôte</label>
            <input id="f-host" className="input" value={fHostname} onChange={(e) => setFHostname(e.target.value)} placeholder="POSTE-01" disabled={DEMO} />
          </div>
          <div className="md:col-span-2">
            <label className="label" htmlFor="f-just">Justification (≥ 15 caractères, exigence d'audit)</label>
            <input id="f-just" className="input" value={fJustification} onChange={(e) => setFJustification(e.target.value)} placeholder="Collecte mémoire/processus suite alerte C2 — validation SOC requise" disabled={DEMO} />
          </div>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-1 text-xs text-steel-400">
            <input type="checkbox" checked={fArmed} onChange={(e) => setFArmed(e.target.checked)} disabled={DEMO} /> armer la collecte réelle (sinon simulation dry-run)
          </label>
          <Button
            variant={fArmed ? 'danger' : 'primary'}
            onClick={() => collect.mutate()}
            disabled={DEMO || !/^INC-\d{4}-\d+$/.test(fIncidentId) || !fClientId || !fHostname || fJustification.length < 15 || collect.isPending}
          >
            {fArmed ? 'Lancer la collecte réelle' : 'Simuler la collecte (dry-run)'}
          </Button>
        </div>
        {DEMO && (
          <p className="mt-2 text-xs text-warn-400">
            Mode démo : formulaire désactivé — il appelle{' '}
            <span className="font-mono">POST /api/traffic/forensics/collect</span> (MFA requis) en mode API réel.
          </p>
        )}
        {collect.error && <ErrorBox error={collect.error} />}
        {fFeedback && <p className="mt-3 rounded border border-ok-500/40 bg-ok-500/10 p-2 text-xs text-ok-400">{fFeedback}</p>}
      </Card>

      <Card title="Isoler un poste (opt-in, réversible)">
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label className="label" htmlFor="ip">
              Adresse IPv4
            </label>
            <input id="ip" className="input font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.0.10.21" />
          </div>
          <div className="md:col-span-2">
            <label className="label" htmlFor="just">
              Justification (≥ 15 caractères, exigence d'audit)
            </label>
            <input id="just" className="input" value={justification} onChange={(e) => setJustification(e.target.value)} placeholder="Règle 92650 : accès LSA suspect, confinement demandé par le SOC" />
          </div>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-1 text-xs text-steel-400">
            <input type="checkbox" checked={armed} onChange={(e) => setArmed(e.target.checked)} /> armer l'isolation réelle
          </label>
          <Button
            variant={armed ? 'danger' : 'primary'}
            onClick={() => isolate.mutate()}
            disabled={!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || justification.length < 15 || isolate.isPending}
          >
            {armed ? 'Isoler réellement (900 s)' : 'Simuler l’isolation'}
          </Button>
          <span className="text-xs text-steel-400">Rollback automatique par l'ordonnanceur ; jeton d'annulation manuelle disponible.</span>
        </div>
        {isolate.error && <ErrorBox error={isolate.error} />}
        {feedback && <p className="mt-3 rounded border border-ok-500/40 bg-ok-500/10 p-2 text-xs text-ok-400">{feedback}</p>}
        {summary.data && summary.data.isolations.length > 0 && (
          <Table head={['Jeton', 'IP', 'Échéance', 'Mode', 'Demandé par']}>
            {summary.data.isolations.map((i) => (
              <tr key={i.id}>
                <td className="font-mono text-xs">{i.id}</td>
                <td className="font-mono text-xs">{i.ip}</td>
                <td>{fmtDate(i.expiresAt)}</td>
                <td>
                  <Badge className={i.dryRun ? 'border-warn-500/40 text-warn-400' : 'border-alert-500/40 text-alert-400'}>
                    {i.dryRun ? 'simulation' : 'réelle'}
                  </Badge>
                </td>
                <td className="text-steel-400">{i.requestedBy}</td>
              </tr>
            ))}
          </Table>
        )}
        <p className="mt-3 text-xs text-steel-400">
          Volume maximal autorisé : 3600 s. Un rollback manuel se fait via <span className="font-mono">POST /api/traffic/isolate/undo</span>.
        </p>
        <p className="text-xs text-steel-400">Octets cumulés affichés : {summary.data ? fmtBytes(summary.data.topTalkers.reduce((a, t) => a + t.bytes, 0)) : '—'}</p>
      </Card>

      <Card title="Wireshark dans le navigateur — webShark (WASM)">
        <p className="text-sm text-steel-400">
          Dissection PCAP/PCAPNG 100 % navigateur (Wiregasm/Wireshark compilé en WASM) : ouvrez un fichier{' '}
          <span className="font-mono">.pcapng</span> capturé sur un poste ou le pfSense — en mode statique, rien
          n’est envoyé sur le réseau. En mode service (profil Docker <span className="font-mono">wireshark</span>
          , port 8085), les captures du dossier <span className="font-mono">./captures</span> sont listées et les
          fichiers en cours d’écriture (<span className="font-mono">tcpdump -w</span>) sont suivis en direct.
          Voir <span className="font-mono">docs/WIRESHARK-WEBSHARK.md</span>.
        </p>
        <div className="mt-3 overflow-hidden rounded border border-night-600">
          <iframe
            title="webShark — Wireshark navigateur"
            src={WEBSHARK_URL}
            className="h-[560px] w-full bg-black"
            allowFullScreen
          />
        </div>
        {DEMO && (
          <p className="mt-2 rounded border border-warn-500/40 bg-warn-500/10 p-2 text-xs text-warn-400">
            Aperçu démo : le conteneur webShark n’est pas démarré ici — la fenêtre ci-dessus restera vide tant que{' '}
            <span className="font-mono">:8085</span> ne répond pas. Activez-le avec{' '}
            <span className="font-mono">docker compose --profile wireshark up -d webshark</span> (voir{' '}
            <span className="font-mono">docs/WIRESHARK-WEBSHARK.md</span>).
          </p>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-steel-400">
          <a className="text-sky-400 hover:underline" href={WEBSHARK_URL} target="_blank" rel="noreferrer">
            Ouvrir webShark en plein écran
          </a>
          <span>
            URL configurable via <span className="font-mono">VITE_WEBSHARK_URL</span> (défaut : conteneur local{' '}
            <span className="font-mono">:8085</span>, <span className="font-mono">?embed=1</span>). Astuce :
            nommez les captures par poste (<span className="font-mono">captures/POSTE-DEMO.pcapng</span>) puis{' '}
            <span className="font-mono">?capture=POSTE-DEMO.pcapng</span>.
          </span>
        </div>
      </Card>
    </>
  );
}
