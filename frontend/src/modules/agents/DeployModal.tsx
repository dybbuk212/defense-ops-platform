/** Lancement d'un déploiement : dry-run par défaut, apply explicitement armé. */
import { useState } from 'react';
import { apiPost } from '../../lib/api';
import { Modal } from '../../components/ui/Modal';
import { Button } from '../../components/ui/Button';
import { Badge } from '../../components/ui/Badge';
import { ErrorBox } from '../../components/ui/Loading';

interface DeployResult {
  deploymentId: number;
  status: string;
  mode: string;
  steps: Array<{ no: number; name: string; status: string; output: string; exitCode: number | null }>;
}

export function DeployModal({ hostname, onClose }: { hostname: string; onClose: () => void }) {
  const [mode, setMode] = useState<'dry-run' | 'apply'>('dry-run');
  const [result, setResult] = useState<DeployResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function run(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      setResult(await apiPost<DeployResult>('/deploy/execute', { hostname, profile: 'DefenseStandard', mode }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      title={`Déployer sur ${hostname}`}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Fermer</Button>
          <Button variant={mode === 'apply' ? 'danger' : 'primary'} onClick={() => void run()} disabled={busy}>
            {busy ? 'En cours…' : mode === 'apply' ? 'Exécuter réellement' : 'Simuler'}
          </Button>
        </>
      }
    >
      <p className="text-sm text-steel-300">
        Profil <span className="font-mono">DefenseStandard</span> : Wazuh 4.7.3 (MSI signé), Sysmon haute fidélité,
        script de durcissement en mode Audit, vérification de l'enrôlement.
      </p>
      <div className="flex gap-3 text-sm">
        <label className="flex items-center gap-1">
          <input type="radio" checked={mode === 'dry-run'} onChange={() => setMode('dry-run')} /> dry-run
        </label>
        <label className="flex items-center gap-1">
          <input type="radio" checked={mode === 'apply'} onChange={() => setMode('apply')} /> apply (MFA + DEPLOY_DRY_RUN=false)
        </label>
      </div>
      {error !== null && <ErrorBox error={error} />}
      {result && (
        <div className="space-y-1 rounded-[3px] border border-night-600 bg-night-900 p-3 text-xs">
          <p>
            Déploiement #{result.deploymentId} — <Badge>{result.mode}</Badge>{' '}
            <Badge className={result.status === 'success' ? 'border-ok-500/40 text-ok-400' : 'border-alert-500/40 text-alert-400'}>{result.status}</Badge>
          </p>
          {result.steps.map((s) => (
            <details key={s.no} className="border-b border-night-700 pb-1">
              <summary className="cursor-pointer">
                {s.no}. {s.name} — <span className={s.status === 'ok' ? 'text-ok-400' : s.status === 'failed' ? 'text-alert-400' : 'text-steel-400'}>{s.status}</span>
              </summary>
              <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap text-[11px] text-steel-400">{s.output}</pre>
            </details>
          ))}
        </div>
      )}
    </Modal>
  );
}
