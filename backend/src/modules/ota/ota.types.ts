/** Types du module OTA (mises à jour signées, déploiement par vagues). */
export interface OtaPackage {
  version: string;
  channel: 'stable' | 'beta' | 'canary';
  filename: string;
  sha256: string;
  signature: string;
  sizeBytes: number;
  publishedAt: string;
  publishedBy: string;
  notes: string;
}

export interface OtaRollout {
  id: number;
  version: string;
  targetGroup: string;
  stage: 'canary' | 'pilot' | 'broad';
  status: 'planned' | 'in_progress' | 'paused' | 'completed' | 'aborted';
  scheduledAt: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  successCount: number;
  failureCount: number;
}

export interface RolloutPlan {
  version: string;
  targetGroup: string;
  stages: Array<{ stage: 'canary' | 'pilot' | 'broad'; percent: number; delayHours: number; abortIfFailureRateAbove: number }>;
  rationale: string;
}
