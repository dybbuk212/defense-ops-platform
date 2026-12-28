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
 * `POST /api/v1/CollectArtifact` avec jeton Bearer. Sans jeton configuré,
 * `isVelociraptorConfigured()` vaut false et l'appel réel répond 503 —
 * les dry-runs, eux, fonctionnent toujours et sont journalisés.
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

/** Charge utile envoyée à la passerelle (fonction pure, testée). */
export function buildCollectPayload(input: VelociraptorCollectInput): Record<string, unknown> {
  return {
    client_id: input.clientId,
    artifacts: [input.artifactName],
    urgent: input.urgent ?? true,
  };
}

/** Vrai si URL + jeton sont configurés (sinon : dry-run uniquement). */
export function isVelociraptorConfigured(cfg: AppConfig = loadConfig()): boolean {
  return Boolean(cfg.VELOCIRAPTOR_API_URL && cfg.VELOCIRAPTOR_API_TOKEN);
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
  const base = cfg.VELOCIRAPTOR_API_URL.replace(/\/$/, '');
  const res = await request<{ flow_id?: string; flowId?: string }>(`${base}/api/v1/CollectArtifact`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cfg.VELOCIRAPTOR_API_TOKEN}` },
    body: buildCollectPayload(input),
    timeoutMs: 15_000,
    verifyTls: cfg.VELOCIRAPTOR_VERIFY_TLS,
  });
  const flowId = res.data?.flow_id ?? res.data?.flowId;
  if (!flowId) {
    throw new Error('Velociraptor : réponse sans identifiant de flow (flow_id absent)');
  }
  return { flowId };
}
