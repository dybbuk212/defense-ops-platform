/**
 * Assistant de déploiement MeraglimFSO v4.3-DEFENSE.
 *
 * Ce que fait cette page — et ce qu'elle ne fait pas :
 *  - elle construit un **plan** (`POST /api/deploy/plan`) et affiche la ligne de
 *    commande exacte que le script acceptera, ou les motifs de refus ;
 *  - elle lance ensuite `POST /api/deploy/execute`, qui reste en **dry-run**
 *    tant que `DEPLOY_DRY_RUN=true` côté serveur, et affiche les résultats
 *    d'étapes réellement renvoyés par l'API ;
 *  - elle n'affiche **aucun** journal fabriqué : pas de `setInterval` qui
 *    débiterait des « [OK] » alors que rien n'est exécuté.
 */
import { useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ShieldAlert, Terminal } from 'lucide-react';
import { ApiError, apiPost, DEMO } from '../../lib/api';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { ErrorBox } from '../../components/ui/Loading';

interface ProfilesResponse {
  dryRunLocked: boolean;
  profiles: Array<{ name: string; description: string; steps: Array<{ no: number; name: string }> }>;
}

interface PlanBlocker {
  code: string;
  message: string;
}

interface Plan {
  mode: 'Audit' | 'Apply';
  profile: string;
  argv: string[];
  commandLine: string;
  executable: boolean;
  blockers: PlanBlocker[];
  warnings: string[];
  rebootExpected: boolean;
  optionsApplied: string[];
  paramCheck: { script: string; available: boolean; verified: string[]; unknown: string[] };
}

interface ExecuteResult {
  deploymentId: number;
  hostname: string;
  mode: 'dry-run' | 'apply';
  status: 'success' | 'failed' | 'pending';
  startedAt: string;
  finishedAt: string | null;
  steps: Array<{ no: number; name: string; status: string; output: string; exitCode: number | null; durationMs: number }>;
}

/** Profils que le script v4.3 accepte et que l'API n'orchestre pas encore. */
const SCRIPT_ONLY_PROFILES = ['DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk'];

const PROFILE_HINTS: Record<string, string> = {
  DefenseStandard: 'Poste de travail standard, catalogue par défaut (44 contrôles).',
  DefenseHighSecurity: 'Poste exposé : surface réduite, journalisation étendue.',
  DefenseAirGapped: 'Poste isolé : à combiner avec l’isolation sortante vers un bastion.',
  DefenseKiosk: 'Poste en libre-service : session verrouillée, périphériques restreints.',
};

export function DeployPage(): JSX.Element {
  const [hostname, setHostname] = useState('');
  const [profile, setProfile] = useState<string>('DefenseStandard');
  const [mode, setMode] = useState<'Audit' | 'Apply'>('Audit');
  const [fips, setFips] = useState(false);
  const [proxy, setProxy] = useState(false);
  const [proxyServer, setProxyServer] = useState('');
  const [proxyPort, setProxyPort] = useState('3128');
  const [bastion, setBastion] = useState(false);
  const [bastionIp, setBastionIp] = useState('');
  const [bastionPort, setBastionPort] = useState('0');
  const [sysmon, setSysmon] = useState(true);
  const [logs, setLogs] = useState(false);
  const [proof, setProof] = useState(true);

  const profiles = useQuery({
    queryKey: ['deploy-profiles'],
    queryFn: () => apiPostOrGetProfiles(),
    retry: false,
  });

  const planBody = useMemo(
    () => ({
      mode,
      profile,
      options: {
        ...(fips ? { enableFips: true } : {}),
        ...(proxy ? { enableForcedProxy: true, proxyServer, proxyPort: Number(proxyPort) } : {}),
        ...(bastion
          ? { enableStrictBastionRouting: true, bastionIp, bastionProbePort: Number(bastionPort) }
          : {}),
        ...(sysmon ? { installSysmon: true, sysmonMode: 'HighFidelity' as const } : {}),
        ...(logs ? { extendedLogRetention: true } : {}),
        ...(proof ? { generateProofPackage: true, fullCmmcMapping: true } : {}),
      },
    }),
    [mode, profile, fips, proxy, proxyServer, proxyPort, bastion, bastionIp, bastionPort, sysmon, logs, proof],
  );

  const plan = useMutation<Plan, ApiError>({
    mutationFn: async () => {
      try {
        return await apiPost<Plan>('/deploy/plan', planBody);
      } catch (err) {
        // 422 = plan produit mais non exécutable : le corps reste un plan lisible.
        if (err instanceof ApiError && err.status === 422 && err.body) return err.body as Plan;
        throw err;
      }
    },
  });

  const execute = useMutation<ExecuteResult, ApiError>({
    mutationFn: () => apiPost<ExecuteResult>('/deploy/execute', { hostname, profile, mode: mode === 'Apply' ? 'apply' : 'dry-run' }),
  });

  const currentPlan = plan.data;

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-[18px] font-semibold text-white">Déploiement — MeraglimFSO v4.3-DEFENSE</h1>
        <p className="mt-1 text-sm text-steel-400">
          Le plan ci-dessous est construit à partir du bloc <code className="text-steel-300">param()</code> du script réel : un
          drapeau qui n’existe pas est refusé ici, pas sur le poste.
        </p>
      </header>

      {DEMO && (
        <Card tone="warn" title="Mode démonstration">
          <p className="text-sm text-steel-300">
            Les lectures proviennent de <code>/demo/*.json</code> et les actions sont refusées. Aucun plan n’est calculé hors
            ligne.
          </p>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="1 · Cible et profil">
          <label className="label" htmlFor="host">
            Nom du poste
          </label>
          <input id="host" className="input" placeholder="WS-DEF-01" value={hostname} onChange={(e) => setHostname(e.target.value)} />

          <label className="label mt-4" htmlFor="profile">
            Profil de durcissement
          </label>
          <select id="profile" className="input" value={profile} onChange={(e) => setProfile(e.target.value)}>
            {(profiles.data?.profiles.map((p) => p.name) ?? [profile]).map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          <p className="mt-1 text-xs text-steel-400">{PROFILE_HINTS[profile]}</p>
          {profiles.data && (
            <p className="mt-1 text-xs text-steel-400">
              Le script accepte aussi {SCRIPT_ONLY_PROFILES.join(', ')} : ces profils n’ont pas encore de séquence d’étapes côté
              API, le plan les signale comme non orchestrés.
            </p>
          )}

          <label className="label mt-4" htmlFor="mode">
            Mode
          </label>
          <select id="mode" className="input" value={mode} onChange={(e) => setMode(e.target.value as 'Audit' | 'Apply')}>
            <option value="Audit">Audit — lecture seule (recommandé pour un premier passage)</option>
            <option value="Apply">Apply — écrit réellement les réglages</option>
          </select>
          <p className="mt-1 text-xs text-steel-400">
            <code>-Force</code> n’est pas requis pour <code>Apply</code> dans le script v4.3 : ce mode écrit dès qu’il est demandé.
          </p>

          {profiles.data && (
            <p className="mt-3 text-xs text-steel-400">
              {profiles.data.profiles.length} profils exposés par l’API · dry-run serveur :{' '}
              <Badge className={profiles.data.dryRunLocked ? 'border-warn-500/40 bg-warn-500/10 text-warn-400' : 'border-alert-500/40 bg-alert-500/10 text-alert-400'}>
                {profiles.data.dryRunLocked ? 'actif (aucune commande envoyée)' : 'désactivé'}
              </Badge>
            </p>
          )}
        </Card>

        <Card title="2 · Options v4.3">
          <div className="space-y-3 text-sm">
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={fips} onChange={(e) => setFips(e.target.checked)} />
              <span>
                <span className="text-steel-200">Mode FIPS 140</span>
                <span className="block text-xs text-steel-400">Redémarrage requis ; peut casser Kerberos si RC4 est exigé.</span>
              </span>
            </label>

            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={proxy} onChange={(e) => setProxy(e.target.checked)} />
              <span>
                <span className="text-steel-200">Proxy système forcé</span>
                <span className="block text-xs text-steel-400">WinINET / WinHTTP / .NET uniquement — pas le TCP brut.</span>
              </span>
            </label>
            {proxy && (
              <div className="grid grid-cols-2 gap-2 pl-6">
                <input className="input" placeholder="10.0.1.60" value={proxyServer} onChange={(e) => setProxyServer(e.target.value)} />
                <input className="input" placeholder="3128" value={proxyPort} onChange={(e) => setProxyPort(e.target.value)} />
              </div>
            )}

            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={bastion} onChange={(e) => setBastion(e.target.checked)} />
              <span>
                <span className="text-steel-200">Isolation sortante (bastion)</span>
                <span className="block text-xs text-steel-400">
                  Le script sonde le bastion et refuse d’isoler s’il ne répond pas ; RECOVERY_EGRESS.txt est écrit avant.
                </span>
              </span>
            </label>
            {bastion && (
              <div className="grid grid-cols-2 gap-2 pl-6">
                <input className="input" placeholder="Bastion IPv4" value={bastionIp} onChange={(e) => setBastionIp(e.target.value)} />
                <input className="input" placeholder="Port de sonde (0 = aucun)" value={bastionPort} onChange={(e) => setBastionPort(e.target.value)} />
              </div>
            )}

            <label className="flex items-center gap-2">
              <input type="checkbox" checked={sysmon} onChange={(e) => setSysmon(e.target.checked)} />
              <span className="text-steel-200">Sysmon haute fidélité</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={logs} onChange={(e) => setLogs(e.target.checked)} />
              <span className="text-steel-200">Rétention étendue des journaux</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={proof} onChange={(e) => setProof(e.target.checked)} />
              <span className="text-steel-200">Paquet de preuves + mapping CMMC complet</span>
            </label>
          </div>

          <div className="mt-4 flex gap-2">
            <Button variant="primary" onClick={() => plan.mutate()} disabled={plan.isPending}>
              {plan.isPending ? 'Calcul du plan…' : 'Construire le plan'}
            </Button>
            <Button
              onClick={() => execute.mutate()}
              disabled={!hostname || !currentPlan?.executable || execute.isPending}
              title={!currentPlan?.executable ? 'Construisez un plan exécutable d’abord' : undefined}
            >
              Exécuter ({mode === 'Apply' ? 'apply' : 'dry-run'})
            </Button>
          </div>
          {plan.error && <ErrorBox error={plan.error} />}
        </Card>
      </div>

      {currentPlan && (
        <Card
          title="3 · Plan et avertissements"
          tone={currentPlan.executable ? 'ok' : 'alert'}
          actions={
            <Badge className={currentPlan.executable ? 'border-ok-500/40 bg-ok-500/10 text-ok-400' : 'border-alert-500/40 bg-alert-500/10 text-alert-400'}>
              {currentPlan.executable ? 'exécutable' : `${currentPlan.blockers.length} blocage(s)`}
            </Badge>
          }
        >
          <pre className="overflow-x-auto rounded-[3px] border border-night-600 bg-night-900 p-3 text-xs text-ok-400">{currentPlan.commandLine}</pre>

          <div className="mt-3 flex flex-wrap gap-2 text-xs">
            <Badge>{currentPlan.paramCheck.verified.length} drapeaux vérifiés contre param()</Badge>
            <Badge className={currentPlan.paramCheck.available ? 'border-ok-500/40 text-ok-400' : 'border-alert-500/40 text-alert-400'}>
              {currentPlan.paramCheck.available ? 'script présent' : 'script introuvable'}
            </Badge>
            {currentPlan.rebootExpected && <Badge className="border-warn-500/40 text-warn-400">redémarrage attendu</Badge>}
          </div>

          {currentPlan.blockers.length > 0 && (
            <ul className="mt-3 space-y-1 text-sm text-alert-400">
              {currentPlan.blockers.map((b) => (
                <li key={b.code} className="flex items-start gap-2">
                  <ShieldAlert size={15} className="mt-0.5 shrink-0" />
                  <span>
                    <code className="text-xs">{b.code}</code> — {b.message}
                  </span>
                </li>
              ))}
            </ul>
          )}

          <ul className="mt-3 space-y-1 text-xs leading-relaxed text-steel-400">
            {currentPlan.warnings.map((w) => (
              <li key={w}>• {w}</li>
            ))}
          </ul>
        </Card>
      )}

      {execute.data && (
        <Card
          title={`4 · Résultats réels — déploiement #${execute.data.deploymentId}`}
          tone={execute.data.status === 'failed' ? 'alert' : 'neutral'}
          actions={
            <Badge className={execute.data.mode === 'dry-run' ? 'border-warn-500/40 text-warn-400' : 'border-alert-500/40 text-alert-400'}>
              {execute.data.mode === 'dry-run' ? 'dry-run : rien n’a été envoyé' : 'apply'}
            </Badge>
          }
        >
          <div className="flex items-center gap-2 text-xs text-steel-400">
            <Terminal size={14} /> {execute.data.hostname} · {execute.data.status} · démarré {new Date(execute.data.startedAt).toLocaleString('fr-FR')}
          </div>
          <ol className="mt-3 space-y-2">
            {execute.data.steps.map((s) => (
              <li key={s.no} className="rounded-[3px] border border-night-600 bg-night-900 p-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-steel-200">
                    {s.no}. {s.name}
                  </span>
                  <Badge
                    className={
                      s.status === 'ok'
                        ? 'border-ok-500/40 text-ok-400'
                        : s.status === 'failed'
                          ? 'border-alert-500/40 text-alert-400'
                          : 'border-night-600 text-steel-400'
                    }
                  >
                    {s.status}
                    {s.exitCode !== null ? ` (${s.exitCode})` : ''}
                  </Badge>
                </div>
                {s.output && <pre className="mt-2 overflow-x-auto text-[11px] text-steel-400">{s.output}</pre>}
              </li>
            ))}
          </ol>
        </Card>
      )}
      {execute.error && <ErrorBox error={execute.error} />}
    </div>
  );
}

/** `/deploy/profiles` est un GET : on le garde hors du helper POST pour rester lisible. */
async function apiPostOrGetProfiles(): Promise<ProfilesResponse> {
  const { apiGet } = await import('../../lib/api');
  return apiGet<ProfilesResponse>('/deploy/profiles');
}
