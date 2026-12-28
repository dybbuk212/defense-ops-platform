/**
 * Client Velociraptor — déclenchement de collectes forensiques à la demande.
 *
 * Invariant plateforme : ce client n'est appelé qu'après approbation humaine
 * (MFA vérifié + justification ≥ 15 caractères, route /api/traffic/forensics/
 * collect) et jamais en dry-run. La quarantaine d'hôte reste, elle, gated
 * derrière le workflow pfSense réversible existant.
 *
 * Caveat d'intégration (assumé, documenté dans docs/TELEMETRY-INGESTION.md) :
 * l'API native Velociraptor est gRPC (port 8001, mTLS), pas du HTTP JSON.
 * `VELOCIRAPTOR_API_URL` doit donc pointer vers la passerelle HTTP de
 * l'enclave (reverse proxy / pont gRPC→REST interne) qui expose
 * `POST /api/v1/CollectArtifact` avec jeton Bearer. Sans jeton configuré
 * (ou avec un jeton placeholder), `isVelociraptorConfigured()` vaut false
 * et l'appel réel répond 503 — les dry-runs fonctionnent toujours et sont
 * journalisés.
 */
import { loadConfig, type AppConfig } from '../config/index.js';
import { request } from './http.js';

export interface VelociraptorCollectInput {
  clientId: string;
  artifactName: string;
  urgent?: boolean;
}

export interface VelociraptorCollectResult {
  flowId: string;
}

export interface VelociraptorFlowStatus {
  flowId: string;
  state: 'running' | 'completed' | 'failed';
  totalCollectedRows?: number;
  artifactSha256?: string;
}

const PLACEHOLDER_TOKEN = /^change-me/i;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/** Charge utile envoyée à la passerelle (fonction pure, testée). */
export function buildCollectPayload(input: VelociraptorCollectInput): Record<string, unknown> {
  return {
    client_id: input.clientId,
    artifacts: [input.artifactName],
    urgent: input.urgent ?? true,
  };
}

/** Vrai si URL + jeton non-placeholder sont configurés (sinon : dry-run uniquement). */
export function isVelociraptorConfigured(cfg: AppConfig = loadConfig()): boolean {
  const url = cfg.VELOCIRAPTOR_API_URL.trim();
  const token = cfg.VELOCIRAPTOR_API_TOKEN.trim();
  return Boolean(url && token && !PLACEHOLDER_TOKEN.test(token));
}

/**
 * Nettoie l'identifiant de flow renvoyé par la passerelle avant qu'il
 * n'entre en base et dans la chaîne d'audit : trim, non-vide, ≤ 128
 * caractères, aucun caractère de contrôle. Lève sinon.
 */
export function sanitizeFlowId(raw: string | undefined | null): string {
  const flowId = raw?.trim() ?? '';
  if (!flowId || flowId.length > 128 || CONTROL_CHARS.test(flowId)) {
    throw new Error('Velociraptor : identifiant de flow absent ou invalide dans la réponse');
  }
  return flowId;
}

/**
 * Dispatch une collecte. Lève une erreur explicite si la passerelle est
 * absente, en erreur HTTP, ou ne renvoie pas d'identifiant de flow :
 * jamais de faux « dispatched » silencieux.
 */
export async function dispatchCollection(
  input: VelociraptorCollectInput,
  cfg: AppConfig = loadConfig(),
): Promise<VelociraptorCollectResult> {
  if (!isVelociraptorConfigured(cfg)) {
    throw Object.assign(
      new Error(
        'Velociraptor non configuré (VELOCIRAPTOR_API_URL/VELOCIRAPTOR_API_TOKEN) : collecte réelle impossible, dry-run uniquement',
      ),
      { statusCode: 503, code: 'VELOCIRAPTOR_NOT_CONFIGURED' },
    );
  }
  const base = cfg.VELOCIRAPTOR_API_URL.trim().replace(/\/$/, '');
  const res = await request<{ flow_id?: string; flowId?: string }>(`${base}/api/v1/CollectArtifact`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cfg.VELOCIRAPTOR_API_TOKEN.trim()}` },
    body: buildCollectPayload(input),
    timeoutMs: 15_000,
    verifyTls: cfg.VELOCIRAPTOR_VERIFY_TLS,
  });
  return { flowId: sanitizeFlowId(res.data?.flow_id ?? res.data?.flowId) };
}

/**
 * Interroge l'état d'une collecte existante auprès de la passerelle HTTP de
 * l'enclave : `GET /api/v1/FlowStatus?client_id=…&flow_id=…` (lecture seule).
 * Mapping d'états tolérant : finished/completed → completed, error/failed →
 * failed, tout le reste → running. L'empreinte d'artefact n'est conservée
 * que si c'est un SHA-256 hex valide.
 */
export async function fetchFlowStatus(
  clientId: string,
  flowId: string,
  cfg: AppConfig = loadConfig(),
): Promise<VelociraptorFlowStatus> {
  if (!isVelociraptorConfigured(cfg)) {
    throw Object.assign(
      new Error('Velociraptor non configuré (VELOCIRAPTOR_API_URL/VELOCIRAPTOR_API_TOKEN)'),
      { statusCode: 503, code: 'VELOCIRAPTOR_NOT_CONFIGURED' },
    );
  }
  const cleanFlowId = sanitizeFlowId(flowId);
  const base = cfg.VELOCIRAPTOR_API_URL.trim().replace(/\/$/, '');
  const qs = new URLSearchParams({ client_id: clientId.trim(), flow_id: cleanFlowId });
  const res = await request<{
    state?: string;
    status?: string;
    total_collected_rows?: number;
    artifact_sha256?: string;
  }>(`${base}/api/v1/FlowStatus?${qs.toString()}`, {
    method: 'GET',
    headers: { authorization: `Bearer ${cfg.VELOCIRAPTOR_API_TOKEN.trim()}` },
    timeoutMs: 10_000,
    verifyTls: cfg.VELOCIRAPTOR_VERIFY_TLS,
  });
  const rawState = (res.data?.state ?? res.data?.status ?? '').toLowerCase();
  const state: VelociraptorFlowStatus['state'] =
    rawState === 'finished' || rawState === 'completed' || rawState === 'complete'
      ? 'completed'
      : rawState === 'error' || rawState === 'failed' || rawState === 'cancelled' || rawState === 'canceled'
        ? 'failed'
        : 'running';
  const shaRaw = res.data?.artifact_sha256?.trim().toLowerCase();
  const artifactSha256 = shaRaw && /^[a-f0-9]{64}$/.test(shaRaw) ? shaRaw : undefined;
  const rows = res.data?.total_collected_rows;
  return {
    flowId: cleanFlowId,
    state,
    ...(typeof rows === 'number' && Number.isFinite(rows) ? { totalCollectedRows: rows } : {}),
    ...(artifactSha256 ? { artifactSha256 } : {}),
  };
}
