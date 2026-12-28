/**
 * Tableau de bord SOC Analyst (maquette LogRhythm) : les pages existantes
 * fusionnées en widgets — Incidents (tendances, classification, hôtes,
 * MITRE), Agents, Trafic/Suricata, responsables POA&M/incidents.
 *
 * Rien n'est inventé : chaque widget agrège les réponses API actuelles
 * (en démo : les captures /demo/*.json) et affiche un état vide explicite
 * quand la donnée n'existe pas encore (GeoIP = phase Wireshark/webShark).
 * Voir docs/DASHBOARD-LOGORHYTHM-PLAN.md et docs/WIRESHARK-WEBSHARK.md.
 */
import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Pause, Play, RefreshCw } from 'lucide-react';
import { apiGet, DEMO } from '../../lib/api';
import { Loading } from '../../components/ui/Loading';
import type { Agent, Incident, Overview, PoamItem, TrafficSummary } from '../../lib/types';
import { SocWidget } from './soc/SocWidget';
import {
  BarList,
  DonutChart,
  EmptyState,
  LineChart,
  type BarRow,
  type ChartSeries,
  type Slice,
} from './soc/charts';

const BLUES = ['#1f7ac0', '#2b9be8', '#155a8f', '#5aa2e8', '#0e4d7d', '#7fb8e8', '#3a3a3a'];
const AMBERS = ['#e8a91c', '#c98a12', '#f2bc3d', '#9a6a0e', '#b97d10', '#d89a1e'];
const SEV_COLOR: Record<Incident['severity'], string> = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#eab308',
  low: '#38bdf8',
};

function fmtCount(v: number): string {
  return v >= 1000 ? `${Math.round(v / 100) / 10}k` : String(v);
}

function groupCount(values: string[]): Array<{ label: string; value: number }> {
  const m = new Map<string, number>();
  values.forEach((x) => m.set(x, (m.get(x) ?? 0) + 1));
  return [...m.entries()].map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value);
}

function toSlices(rows: Array<{ label: string; value: number }>, palette: string[]): Slice[] {
  return rows.map((r, i) => ({ label: r.label, value: r.value, color: palette[i % palette.length] }));
}

function toBars(rows: Array<{ label: string; value: number }>): BarRow[] {
  return rows.map((r) => ({ label: r.label, value: r.value, display: fmtCount(r.value) }));
}

export function SocDashboard() {
  const qc = useQueryClient();
  const [paused, setPaused] = useState(false);
  const refetchInterval = !DEMO && !paused ? 30_000 : false;

  const overviewQ = useQuery({ queryKey: ['overview'], queryFn: () => apiGet<Overview>('/audit/overview'), refetchInterval });
  const incidentsQ = useQuery({
    queryKey: ['incidents-soc'],
    queryFn: () => apiGet<{ total: number; items: Incident[] }>('/incidents?limit=100'),
    refetchInterval,
  });
  const agentsQ = useQuery({
    queryKey: ['agents'],
    queryFn: () => apiGet<{ total: number; agents: Agent[] }>('/agents'),
    refetchInterval,
  });
  const trafficQ = useQuery({
    queryKey: ['traffic'],
    queryFn: () => apiGet<TrafficSummary>('/traffic/summary'),
    retry: false,
    refetchInterval,
  });
  const poamQ = useQuery({
    queryKey: ['poam'],
    queryFn: () => apiGet<{ total: number; items: PoamItem[] }>('/audit/poam'),
    retry: false,
  });

  const model = useMemo(() => {
    const items = incidentsQ.data?.items ?? [];
    const times = items
      .map((i) => Date.parse(i.detectedAt))
      .filter(Number.isFinite)
      .sort((a, b) => a - b);

    // Seaux temporels adaptatifs : jours si l'historique dépasse 48 h, sinon heures.
    let labels: string[] = [];
    let nBuckets = 0;
    let bucketOf = (_t: number) => 0;
    if (times.length) {
      const min = times[0];
      const max = times[times.length - 1];
      const spanH = (max - min) / 3.6e6;
      const bucketMs = spanH > 48 ? 864e5 : 36e5;
      const start = Math.floor(min / bucketMs) * bucketMs - bucketMs; // seau vide initial : le premier pic ne colle pas au bord
      let end = Math.ceil((max + 1) / bucketMs) * bucketMs;
      end += bucketMs * 2; // marge à droite : le dernier pic ne colle pas au bord
      while (end - start < bucketMs * 4) end += bucketMs;
      nBuckets = Math.round((end - start) / bucketMs);
      labels = Array.from({ length: nBuckets }, (_, k) => {
        const d = new Date(start + k * bucketMs);
        return spanH > 48
          ? d.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short' })
          : `${String(d.getHours()).padStart(2, '0')}h`;
      });
      bucketOf = (t: number) => Math.min(nBuckets - 1, Math.max(0, Math.floor((t - start) / bucketMs)));
    }
    const inBucket = (list: Incident[]): number[] => {
      const arr: number[] = new Array<number>(nBuckets).fill(0);
      list.forEach((i) => {
        const t = Date.parse(i.detectedAt);
        if (Number.isFinite(t) && nBuckets > 0) arr[bucketOf(t)] += 1;
      });
      return arr;
    };

    const byTitle = new Map<string, Incident[]>();
    items.forEach((i) => {
      const a = byTitle.get(i.title) ?? [];
      a.push(i);
      byTitle.set(i.title, a);
    });
    const topAlarms: ChartSeries[] = [...byTitle.entries()]
      .sort((a, b) => b[1].length - a[1].length)
      .slice(0, 5)
      .map(([label, list]) => ({
        label,
        color: SEV_COLOR[list[0].severity] ?? '#38bdf8',
        values: inBucket(list),
      }));

    const byHost = new Map<string, Incident[]>();
    items.forEach((i) => {
      const h = i.host ?? 'hôte inconnu';
      const a = byHost.get(h) ?? [];
      a.push(i);
      byHost.set(h, a);
    });
    const entitySeries: ChartSeries[] = [...byHost.entries()]
      .sort((a, b) => b[1].length - a[1].length)
      .slice(0, 3)
      .map(([label, list], idx) => ({
        label,
        color: ['#c9c93d', '#b08a5a', '#8a9435'][idx % 3],
        values: inBucket(list),
      }));

    const owners = groupCount(items.map((i) => i.owner?.trim() || '')).filter((r) => r.label !== '');
    const userRows = owners.length ? owners : groupCount((poamQ.data?.items ?? []).map((p) => p.owner));
    const userNote = owners.length
      ? 'Responsables (propriétaires) des incidents.'
      : 'Responsables POA&M — les acteurs de la chaîne d’audit arriveront en phase connexion.';

    const agents = agentsQ.data?.agents ?? [];
    const hostOrigin: BarRow[] = agents
      .map((a) => {
        const v = byHost.get(a.hostname)?.length ?? 0;
        return { label: a.ip ? `${a.hostname} (${a.ip})` : a.hostname, value: v, display: String(v) };
      })
      .sort((x, y) => y.value - x.value);

    const srcRows: Array<{ label: string; value: number }> = [];
    if (trafficQ.data) srcRows.push({ label: 'Suricata — signatures', value: trafficQ.data.suricata.total });
    srcRows.push({ label: 'Incidents', value: items.length });
    if (overviewQ.data) srcRows.push({ label: 'Agents actifs', value: overviewQ.data.agents.active });
    if (poamQ.data) srcRows.push({ label: 'POA&M suivis', value: poamQ.data.items.length });

    return {
      labels,
      alarmsTotal: inBucket(items),
      topAlarms,
      entitySeries,
      classification: toSlices(groupCount(items.map((i) => i.phase || '—')), BLUES),
      mitre: toBars(groupCount(items.flatMap((i) => i.mitre)).slice(0, 10)),
      userRows: toBars(userRows),
      userNote,
      hostOrigin,
      impacted: toSlices(groupCount(items.map((i) => i.host ?? 'hôte inconnu')), AMBERS),
      apps: toBars((trafficQ.data?.suricata.bySignature ?? []).map((s) => ({ label: s.signature, value: s.count })).slice(0, 10)),
      sources: toBars(srcRows.filter((r) => r.value > 0).sort((a, b) => b.value - a.value)),
      range: times.length
        ? (() => {
            const fs = (t: number) => {
              const d = new Date(t);
              return `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}h`;
            };
            return `${fs(times[0])}→${fs(times[times.length - 1])}`;
          })()
        : 'Dernières 24 h',
      hasIncidents: items.length > 0,
    };
  }, [incidentsQ.data, agentsQ.data, trafficQ.data, poamQ.data, overviewQ.data]);

  if (incidentsQ.isPending || agentsQ.isPending) return <Loading />;

  const fetching = incidentsQ.isFetching || agentsQ.isFetching;

  return (
    <>
      {/* Barre d'outils façon maquette */}
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-[18px] font-semibold text-white">Security Analyst Dashboard</h1>
        {DEMO && (
          <span className="rounded-full border border-warn-500/50 px-2 py-0.5 text-[10px] font-bold tracking-wider text-warn-400">
            DÉMO — DONNÉES CAPTURÉES
          </span>
        )}
        <span className="ml-auto flex items-center gap-2 text-xs text-sky-300">
          <span className={`h-2 w-2 rounded-full ${paused ? 'bg-steel-500' : 'bg-sky-400 shadow-[0_0_8px_#38bdf8]'}`} />
          {DEMO ? 'Live Data (démo figée)' : paused ? 'Live Data — en pause' : 'Live Data'}
        </span>
        <button
          type="button"
          className="rounded border border-night-600 p-1.5 text-steel-300 hover:bg-night-700"
          onClick={() => setPaused((p) => !p)}
          title={paused ? 'Reprendre le rafraîchissement automatique' : 'Mettre en pause le rafraîchissement'}
        >
          {paused ? <Play size={14} /> : <Pause size={14} />}
        </button>
        <button
          type="button"
          className="rounded border border-night-600 p-1.5 text-steel-300 hover:bg-night-700"
          onClick={() => void qc.invalidateQueries()}
          title="Rafraîchir maintenant"
        >
          <RefreshCw size={14} className={fetching ? 'animate-spin' : ''} />
        </button>
        <span className="text-xs text-steel-400">{model.range}</span>
      </div>
      <p className="text-sm text-steel-400">
        Widgets fusionnés depuis vos pages Incidents, Agents, Trafic et rapports — cliquez un titre pour ouvrir la page source.
      </p>

      <div className="grid grid-cols-12 gap-4">
        <SocWidget title="Alarmes par jour" range={model.range} to="/incidents" className="col-span-12 lg:col-span-6">
          {model.hasIncidents ? (
            <LineChart series={[{ label: 'Alarmes', color: '#e11d48', values: model.alarmsTotal }]} labels={model.labels} logScale />
          ) : (
            <EmptyState text="Aucun incident sur la période — importez ou ouvrez un incident." />
          )}
        </SocWidget>

        <SocWidget title="Principales alarmes" range={model.range} to="/incidents" className="col-span-12 lg:col-span-6">
          {model.hasIncidents ? (
            <div className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <LineChart series={model.topAlarms} labels={model.labels} />
              </div>
              <div className="w-44 shrink-0 space-y-1 pt-2 text-[10px] leading-tight">
                {model.topAlarms.map((s) => (
                  <div key={s.label} className="truncate" style={{ color: s.color }} title={s.label}>
                    {s.label}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState text="Aucune alarme récente." />
          )}
        </SocWidget>

        <SocWidget title="Classification" range={model.range} to="/incidents" className="col-span-12 lg:col-span-6">
          {model.hasIncidents ? (
            <DonutChart slices={model.classification} />
          ) : (
            <EmptyState text="Aucun incident classé." />
          )}
        </SocWidget>

        <SocWidget title="Événements fréquents" range={model.range} to="/incidents" className="col-span-12 lg:col-span-3" note="Tactiques MITRE des incidents (compteurs).">
          <BarList rows={model.mitre} tone="blue" />
        </SocWidget>

        <SocWidget title="Utilisateurs (origine)" range={model.range} to="/incidents" className="col-span-12 lg:col-span-3" note={model.userNote}>
          <BarList rows={model.userRows} tone="blue" />
        </SocWidget>

        <SocWidget title="Hôtes (origine)" range={model.range} to="/agents" className="col-span-12 lg:col-span-3" note="Incidents par agent supervisé (hôte + IP).">
          <BarList rows={model.hostOrigin} tone="amber" />
        </SocWidget>

        <SocWidget title="Hôtes (impactés)" range={model.range} to="/incidents" className="col-span-12 lg:col-span-3">
          {model.hasIncidents ? (
            <DonutChart slices={model.impacted} height={258} compact />
          ) : (
            <EmptyState text="Aucun hôte impacté." />
          )}
        </SocWidget>

        <SocWidget title="Applications" range={model.range} to="/traffic" className="col-span-12 lg:col-span-3" note="Signatures Suricata les plus fréquentes (page Trafic).">
          <BarList rows={model.apps} tone="amber" />
        </SocWidget>

        <SocWidget title="Sources de logs" range={model.range} to="/traffic" className="col-span-12 lg:col-span-3" note="Volume d’enregistrements par flux — flux unifié en phase connexion.">
          <BarList rows={model.sources} tone="amber" />
        </SocWidget>

        <SocWidget title="Pays (origine)" range={model.range} to="/traffic" className="col-span-12 lg:col-span-3">
          <EmptyState text="GeoIP des captures — phase Wireshark/webShark (page Trafic, captures par poste)." />
        </SocWidget>

        <SocWidget title="Pays (impactés)" range={model.range} to="/traffic" className="col-span-12 lg:col-span-3">
          <EmptyState text="GeoIP des captures — phase Wireshark/webShark (page Trafic, captures par poste)." />
        </SocWidget>

        <SocWidget title="Entités (impactées)" range={model.range} to="/agents" className="col-span-12 lg:col-span-6">
          {model.hasIncidents ? (
            <div className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <LineChart series={model.entitySeries} labels={model.labels} />
              </div>
              <div className="w-36 shrink-0 space-y-1 pt-3 text-[10px] leading-tight">
                {model.entitySeries.map((s) => (
                  <div key={s.label} className="truncate" style={{ color: s.color }} title={s.label}>
                    {s.label}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState text="Aucune entité impactée sur la période." />
          )}
        </SocWidget>
      </div>
    </>
  );
}
