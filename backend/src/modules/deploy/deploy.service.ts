/**
 * Déploiement de bout en bout sur un poste Windows via WinRM.
 *
 * Sécurité par défaut : DEPLOY_DRY_RUN=true → aucun octet n'est envoyé au
 * poste ; les commandes sont rendues telles qu'elles seraient exécutées.
 * Le profil « DefenseStandard » reprend les étapes du script PowerShell
 * MeraglimFSO (Wazuh + Sysmon + durcissement) sans le dupliquer : il l'appelle.
 */
import { query } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { runPowerShell, testConnection } from '../../services/winrm.client.js';
import { append } from '../../services/audit-chain.service.js';
import { publish } from '../../services/notification.service.js';
import { childLogger } from '../../services/logger.js';
import type { DeployMode, DeployResult, Profile, StepResult } from './deploy.types.js';

const log = childLogger('deploy');
const cfg = loadConfig();

const SCRIPT = 'C:\\ProgramData\\DefenseCompliance\\MeraglimFSO_v4.3-DEFENSE.ps1';

export const PROFILES: Record<string, Profile> = {
  DefenseStandard: {
    name: 'DefenseStandard',
    description: 'Wazuh agent + Sysmon + durcissement de base (mode Audit du script)',
    steps: [
      {
        no: 1,
        name: 'Prérequis : dossier de travail et version PowerShell',
        script: `New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\DefenseCompliance' | Out-Null; $PSVersionTable.PSVersion.ToString()`,
      },
      {
        no: 2,
        name: 'Installer l’agent Wazuh 4.7.3 (MSI signé)',
        script: `$msi = 'C:\\ProgramData\\DefenseCompliance\\wazuh-agent-4.7.3-1.msi';
if (-not (Test-Path $msi)) { throw "MSI absent : $msi" }
$p = Start-Process msiexec.exe -ArgumentList "/i \\"$msi\\" /qn WAZUH_MANAGER='10.0.0.10' WAZUH_REGISTRATION_SERVER='10.0.0.10'" -Wait -PassThru;
exit $p.ExitCode`,
        verify: `(Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue).Status`,
      },
      {
        no: 3,
        name: 'Déployer la configuration Sysmon haute fidélité',
        script: `& 'C:\\ProgramData\\DefenseCompliance\\sysmon64.exe' -accepteula -i 'C:\\ProgramData\\DefenseCompliance\\sysmon-config-highfidelity.xml'`,
        verify: `(Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue).Status`,
      },
      {
        no: 4,
        name: 'Exécuter le script de durcissement en mode Audit',
        script: `& '${SCRIPT}' -Mode Audit -Profile DefenseStandard -OutputDirectory 'C:\\ProgramData\\DefenseCompliance\\out' -NonInteractive`,
        verify: `Test-Path 'C:\\ProgramData\\DefenseCompliance\\out\\evidence-*.json'`,
      },
      {
        no: 5,
        name: 'Vérifier l’enrôlement Wazuh',
        script: `& 'C:\\Program Files (x86)\\ossec-agent\\agent-auth.exe' -m 10.0.0.10; Restart-Service WazuhSvc; Start-Sleep -Seconds 5; (Get-Service WazuhSvc).Status`,
        optional: true,
      },
    ],
  },
};

export function profiles(): Profile[] {
  return Object.values(PROFILES);
}

async function persist(deploymentId: number, steps: StepResult[], status: DeployResult['status']): Promise<void> {
  for (const s of steps) {
    await query(
      `INSERT INTO deployment_steps (deployment_id, step_no, name, status, output, exit_code, started_at, ended_at)
       VALUES ($1,$2,$3,$4,$5,$6, now() - ($7::text || ' milliseconds')::interval, now())`,
      [deploymentId, s.no, s.name, s.status, s.output.slice(0, 8000), s.exitCode, String(s.durationMs)],
    ).catch((err: Error) => log.warn('étape non persistée', { error: err.message }));
  }
  await query('UPDATE deployments SET status = $2, finished_at = now(), detail = $3 WHERE id = $1', [
    deploymentId,
    status,
    JSON.stringify({ steps: steps.length }),
  ]);
}

export async function execute(input: {
  hostname: string;
  profile: string;
  mode: DeployMode;
  actor: string;
}): Promise<DeployResult> {
  const profile = PROFILES[input.profile];
  if (!profile) throw Object.assign(new Error(`profil inconnu : ${input.profile}`), { statusCode: 400 });
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(input.hostname)) {
    throw Object.assign(new Error('nom d’hôte invalide'), { statusCode: 400 });
  }
  // Garde-fou : le mode apply exige que DEPLOY_DRY_RUN soit explicitement désactivé.
  if (input.mode === 'apply' && cfg.DEPLOY_DRY_RUN) {
    throw Object.assign(
      new Error('DEPLOY_DRY_RUN=true : le mode apply est refusé. Mettez DEPLOY_DRY_RUN=false dans l’environnement.'),
      { statusCode: 409, code: 'DRY_RUN_LOCKED' },
    );
  }

  const created = await query<{ id: number }>(
    `INSERT INTO deployments (hostname, profile, mode, status, requested_by) VALUES ($1,$2,$3,'running',$4) RETURNING id`,
    [input.hostname, input.profile, input.mode, input.actor],
  );
  const deploymentId = created.rows[0]!.id;
  const startedAt = new Date().toISOString();
  const results: StepResult[] = [];

  const conn = await testConnection(input.hostname);
  if (input.mode === 'apply' && !conn.reachable) {
    results.push({ no: 0, name: 'Connectivité WinRM', status: 'failed', output: conn.detail, exitCode: null, durationMs: 0 });
    await persist(deploymentId, results, 'failed');
    await append({ actor: input.actor, action: 'deploy.execute', target: input.hostname, payload: { mode: input.mode, status: 'failed', detail: conn.detail } });
    return { deploymentId, hostname: input.hostname, mode: input.mode, status: 'failed', steps: results, startedAt, finishedAt: new Date().toISOString() };
  }

  for (const step of profile.steps) {
    const t0 = Date.now();
    const r = await runPowerShell(step.script, { host: input.hostname });
    const durationMs = Date.now() - t0;
    const status = r.transportError ? 'failed' : r.ok ? 'ok' : step.optional ? 'skipped' : 'failed';
    results.push({
      no: step.no,
      name: step.name,
      status,
      output: [r.stdout, r.stderr, r.transportError].filter(Boolean).join('\n').slice(0, 4000),
      exitCode: r.exitCode,
      durationMs,
    });
    if (status === 'failed') break;
  }

  const ok = results.every((r) => r.status === 'ok' || r.status === 'skipped');
  const status = ok ? 'success' : 'failed';
  await persist(deploymentId, results, status);
  await append({
    actor: input.actor,
    action: 'deploy.execute',
    target: input.hostname,
    payload: { mode: input.mode, status, steps: results.map((r) => `${r.no}:${r.status}`) },
  });
  if (!ok) {
    await publish({
      severity: 'warning',
      title: `Déploiement en échec sur ${input.hostname}`,
      body: results.filter((r) => r.status === 'failed').map((r) => `étape ${r.no} — ${r.name}`).join('; '),
      target: input.hostname,
    });
  }
  return {
    deploymentId,
    hostname: input.hostname,
    mode: input.mode,
    status,
    steps: results,
    startedAt,
    finishedAt: new Date().toISOString(),
  };
}

export async function history(limit = 50): Promise<Array<Record<string, unknown>>> {
  const res = await query<Record<string, unknown>>(
    `SELECT d.id, d.hostname, d.profile, d.mode, d.status, d.requested_by, d.requested_at, d.finished_at,
            count(s.id)::int AS steps,
            count(s.id) FILTER (WHERE s.status = 'failed')::int AS failed_steps
       FROM deployments d LEFT JOIN deployment_steps s ON s.deployment_id = d.id
      GROUP BY d.id ORDER BY d.requested_at DESC LIMIT $1`,
    [limit],
  );
  return res.rows;
}

export async function detail(id: number): Promise<Record<string, unknown> | null> {
  const dep = await query<Record<string, unknown>>('SELECT * FROM deployments WHERE id = $1', [id]);
  if (!dep.rows[0]) return null;
  const steps = await query<Record<string, unknown>>(
    'SELECT step_no, name, status, output, exit_code FROM deployment_steps WHERE deployment_id = $1 ORDER BY step_no',
    [id],
  );
  return { ...dep.rows[0], steps: steps.rows };
}
