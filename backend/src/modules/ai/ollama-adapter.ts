/**
 * Adaptateur IA local unifié (Ollama / vLLM compatibles OpenAI) pour
 * l'assistant conformité : triage d'alarme, explication de contrôle,
 * brouillon de POA&M — toujours en JSON strict, toujours consultatif.
 *
 * S'appuie sur les garde-fous existants de `ai.service` (redaction PII,
 * motifs de sortie interdits) plutôt que de les dupliquer, et ajoute le
 * blocage des motifs d'exécution (curl|bash, PowerShell encodé…) propres
 * aux sorties d'agents. Quand le fournisseur est indisponible ou que la
 * sortie est rejetée, repli déterministe `local-rules` — jamais de valeur
 * inventée, la raison du repli est journalisée dans la chaîne d'audit
 * HMAC avec les hachages SHA-256 du prompt et de la réponse.
 *
 * Le triage automatique des webhooks (`triageSecurityEvent`) reste le
 * chemin historique ; cet adaptateur est l'API unifiée exposée en
 * `POST /api/ai/analyze` (permission ai:ask, aucun effet de bord métier).
 */
import { loadConfig } from '../../config/index.js';
import { request } from '../../services/http.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { append } from '../../services/audit-chain.service.js';
import { checkInput, checkOutput, redactPii } from './ai.service.js';

// cfg relu à chaque construction/appel (voir ai.service : pas de cache module).

export interface AiComplianceRequest {
  queryType: 'triage_alarm' | 'explain_control' | 'draft_poam';
  controlId?: string;
  contextAggregate: Record<string, unknown>;
}

export interface AiComplianceResponse {
  provider: 'ollama' | 'local-rules';
  model: string;
  controlId: string;
  objectiveId: string;
  summary: string;
  remediationGuidance: string;
  promptSha256: string;
  responseSha256: string;
  caveats: string[];
}

export type AuditAppender = (entry: {
  actor: string;
  action: string;
  payload?: unknown;
}) => Promise<unknown>;

/** Motifs d'exécution interdits dans toute sortie du modèle (en plus des garde-fous ai.service). */
export const BLOCKED_OUTPUT_PATTERNS = [
  /rm\s+-rf/i,
  /powershell\s+-enc/i,
  /invoke-expression/i,
  /curl\s+.*\|\s*(bash|sh)/i,
  /net\s+user\s+.*\/add/i,
];

/**
 * Nettoyage du contexte AVANT envoi au modèle : chemins utilisateur
 * Windows/Unix, puis redaction centralisée (e-mails, comptes
 * DOMAINE\user, jetons longs), plafond dur de 6000 caractères
 * (anti prompt-stuffing). Fonction pure, testée.
 */
export function sanitizeContext(input: Record<string, unknown>): string {
  const raw = JSON.stringify(input ?? {});
  // Attention : dans le texte JSON sérialisé, l'antislash Windows est
  // doublé (forme échappée) — ces motifs couvrent cette forme-là, puis
  // redactPii() prend la forme simple restante.
  return redactPii(
    raw
      .replace(/[A-Za-z]:\\\\Users\\\\[^\\"]+/g, 'C:\\\\Users\\\\[REDACTED_USER]')
      .replace(/\/home\/[^/"]+/g, '/home/[REDACTED_USER]')
      .replace(/\b[A-Za-z0-9_-]+\\\\[A-Za-z0-9._-]+/g, '[REDACTED_USER]')
      .replace(/(Bearer\s+)[A-Za-z0-9._-]+/gi, '$1[REDACTED_TOKEN]'),
  ).slice(0, 6000);
}

/** true si la sortie est sûre : aucun motif d'exécution + garde-fous ai.service. */
export function validateSafeOutput(text: string): boolean {
  if (BLOCKED_OUTPUT_PATTERNS.some((rx) => rx.test(text))) return false;
  return checkOutput(text).allowed;
}

/** Objectif d'évaluation 800-171A déduit d'un contrôle (« SI.L2-3.14.6 » → « 3.14.6[a] »). */
export function objectiveIdForControl(controlId: string | null | undefined): string {
  const match = controlId?.trim().match(/^[A-Z]{2}\.L2-(3\.\d+\.\d+)$/);
  return match ? `${match[1]}[a]` : '3.14.6[a]';
}

const CONTROL_RE = /^[A-Z]{2}\.L2-3\.\d+\.\d+$/;
const ADVISORY = 'Sortie consultative uniquement — le LLM n’a aucun accès d’exécution aux hôtes, à pfSense ou à Wazuh.';

export class OllamaComplianceAdapter {
  private readonly baseUrl: string;
  private readonly explicitBaseUrl: boolean;
  private readonly model: string;
  private readonly timeoutMs: number;
  private readonly apiKey: string;

  constructor(
    private readonly appendAuditLog: AuditAppender,
    opts?: { baseUrl?: string; model?: string; timeoutMs?: number; apiKey?: string },
  ) {
    this.explicitBaseUrl = Boolean(opts?.baseUrl);
    const activeCfg = loadConfig();
    this.baseUrl = (opts?.baseUrl ?? activeCfg.OLLAMA_BASE_URL).replace(/\/$/, '');
    this.model = opts?.model ?? activeCfg.OLLAMA_MODEL;
    this.timeoutMs = opts?.timeoutMs ?? activeCfg.OLLAMA_TIMEOUT_MS;
    this.apiKey = opts?.apiKey ?? activeCfg.OLLAMA_API_KEY;
  }

  async analyze(req: AiComplianceRequest, actor = 'ai:ollama-adapter'): Promise<AiComplianceResponse> {
    const scrubbed = sanitizeContext(req.contextAggregate);
    const systemPrompt = [
      'Tu es un analyste conformité CMMC 2.0 niveau 2 / NIST SP 800-171A, en lecture seule.',
      'Tu ne proposes JAMAIS de commande shell, de script ou de mutation d’infrastructure.',
      'Réponds UNIQUEMENT avec un objet JSON valide, sans texte autour :',
      '{"controlId":"SI.L2-3.14.6","objectiveId":"3.14.6[a]","summary":"<résumé factuel>","remediationGuidance":"<guidance consultative, sans commande>"}',
    ].join('\n');

    let telemetry: unknown;
    try {
      telemetry = JSON.parse(scrubbed) as unknown;
    } catch {
      telemetry = { contexteTronque: scrubbed };
    }
    const userPrompt = JSON.stringify({
      task: req.queryType,
      requestedControl: req.controlId ?? 'auto-detect',
      telemetry,
    });
    const promptSha256 = sha256Hex(userPrompt);

    // L'adaptateur ne parle au modèle que si Ollama est le fournisseur actif
    // (ou si une URL explicite est injectée — tests/intégration locale).
    const activeCfg = loadConfig();
    if (!this.explicitBaseUrl && activeCfg.AI_PROVIDER !== 'ollama') {
      return this.localRulesFallback(req, promptSha256, `AI_PROVIDER=${activeCfg.AI_PROVIDER} (adaptateur Ollama non actif)`, actor);
    }
    if (!checkInput(scrubbed).allowed) {
      return this.localRulesFallback(req, promptSha256, 'AI_INPUT_GUARDRAIL_REJECTED', actor);
    }

    try {
      const headers: Record<string, string> = {};
      if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
      const res = await request<{ choices?: Array<{ message?: { content?: string } }> }>(
        `${this.baseUrl}/v1/chat/completions`,
        {
          method: 'POST',
          headers,
          body: {
            model: this.model,
            temperature: 0,
            response_format: { type: 'json_object' },
            stream: false,
            messages: [
              { role: 'system', content: systemPrompt },
              { role: 'user', content: userPrompt },
            ],
          },
          timeoutMs: this.timeoutMs,
        },
      );
      const rawContent = res.data?.choices?.[0]?.message?.content ?? '';
      if (!rawContent) throw new Error('réponse vide du serveur Ollama');
      if (!validateSafeOutput(rawContent)) throw new Error('AI_OUTPUT_GUARDRAIL_REJECTED');

      const parsed = JSON.parse(rawContent) as {
        controlId?: string;
        objectiveId?: string;
        summary?: string;
        remediationGuidance?: string;
      };
      const controlId =
        typeof parsed.controlId === 'string' && CONTROL_RE.test(parsed.controlId)
          ? parsed.controlId
          : (req.controlId ?? 'UNMAPPED');
      const responseSha256 = sha256Hex(rawContent);

      await this.appendAuditLog({
        actor,
        action: 'ai.inference.completed',
        payload: { provider: 'ollama', model: this.model, queryType: req.queryType, promptSha256, responseSha256 },
      });

      return {
        provider: 'ollama',
        model: this.model,
        controlId,
        objectiveId: typeof parsed.objectiveId === 'string' && parsed.objectiveId ? parsed.objectiveId.slice(0, 64) : objectiveIdForControl(controlId),
        summary: String(parsed.summary ?? 'Aucun résumé retourné.').slice(0, 1200),
        remediationGuidance: String(parsed.remediationGuidance ?? 'Revoir la baseline du contrôle manuellement.').slice(0, 1200),
        promptSha256,
        responseSha256,
        caveats: [ADVISORY],
      };
    } catch (err) {
      return this.localRulesFallback(req, promptSha256, (err as Error).message, actor);
    }
  }

  private async localRulesFallback(
    req: AiComplianceRequest,
    promptSha256: string,
    reason: string,
    actor: string,
  ): Promise<AiComplianceResponse> {
    const controlId =
      req.controlId && CONTROL_RE.test(req.controlId)
        ? req.controlId
        : req.queryType === 'triage_alarm'
          ? 'SI.L2-3.14.6'
          : 'SC.L2-3.13.11';
    const summary =
      req.queryType === 'triage_alarm'
        ? 'Règle déterministe : vérifier le chiffrement de frontière (FIPS 140-2/140-3) et relire la télémétrie Suricata/Wazuh avant toute clôture.'
        : `Recherche déterministe dans la baseline pour ${controlId}.`;
    const responseSha256 = sha256Hex(summary);

    await this.appendAuditLog({
      actor,
      action: 'ai.inference.fallback',
      payload: { provider: 'local-rules', reason, queryType: req.queryType, promptSha256, responseSha256 },
    });

    return {
      provider: 'local-rules',
      model: 'deterministic-rules-v1',
      controlId,
      objectiveId: objectiveIdForControl(controlId),
      summary,
      remediationGuidance: 'Vérifier la sortie d’audit MeraglimFSO et le statut Wazuh SCA avant de clôturer le POA&M.',
      promptSha256,
      responseSha256,
      caveats: [`provider: local-rules (Ollama injoignable ou sortie rejetée : ${reason})`, ADVISORY],
    };
  }
}

/** Point d'entrée par défaut (journalisation réelle dans la chaîne HMAC). */
export async function analyzeCompliance(req: AiComplianceRequest, actor: string): Promise<AiComplianceResponse> {
  const adapter = new OllamaComplianceAdapter((entry) => append(entry));
  return adapter.analyze(req, actor);
}
