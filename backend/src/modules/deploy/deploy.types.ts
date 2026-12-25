/** Types du module de déploiement (WinRM). */
export type DeployMode = 'dry-run' | 'apply';
export type StepStatus = 'pending' | 'running' | 'ok' | 'failed' | 'skipped';

export interface DeployStep {
  no: number;
  name: string;
  script: string;
  /** Commande de vérification post-déploiement (retourne un code 0 = OK). */
  verify?: string;
  optional?: boolean;
}

export interface StepResult {
  no: number;
  name: string;
  status: StepStatus;
  output: string;
  exitCode: number | null;
  durationMs: number;
}

export interface DeployResult {
  deploymentId: number;
  hostname: string;
  mode: DeployMode;
  status: 'success' | 'failed' | 'pending';
  steps: StepResult[];
  startedAt: string;
  finishedAt: string | null;
}

export interface Profile {
  name: string;
  description: string;
  steps: DeployStep[];
}
