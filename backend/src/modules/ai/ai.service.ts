/**
 * Assistant IA avec garde-fous.
 *
 * Principe : le LLM ne touche jamais directement l'infrastructure.
 *  - Il ne reçoit que des données déjà agrégées (jamais de secrets ni de PII brute).
 *  - Ses sorties sont filtrées (pas de commande shell, pas de secret en clair).
 *  - Chaque échange est haché et journalisé (prompt_sha256 / response_sha256).
 *
 * Fournisseurs (AI_PROVIDER) : worker Cloudflare `ai-gateway`, Ollama local
 * auto-hébergé (endpoint compatible OpenAI, aucun cloud), ou règles locales.
 * Repli local : moteur de règles déterministe sur les données d'audit, utilisé
 * quand le fournisseur configuré est indisponible. Le champ `provider`
 * de la réponse dit toujours lequel a répondu.
 */
import { randomUUID } from 'node:crypto';
import { query } from '../../config/database.js';
import { loadConfig } from '../../config/index.js';
import { request } from '../../services/http.js';
import { sha256Hex } from '../../services/crypto.service.js';
import { append } from '../../services/audit-chain.service.js';
import { childLogger } from '../../services/logger.js';
import { overview, listPoam } from '../audit/audit.service.js';
import type { AiAnswer, AiMessageView, GuardrailVerdict } from './ai.types.js';

const log = childLogger('ai');
// Pas de cfg au niveau module : loadConfig() est relu à chaque appel
// (un resetConfigCache() en test ne doit pas laisser de cfg périmé).

/** Motifs interdits dans une réponse du modèle. */
const FORBIDDEN_OUTPUT = [
  { re: /\b(rm\s+-rf|Remove-Item\s+-Recurse|format\s+[a-z]:|diskpart|cipher\s+\/w)\b/i, rule: 'destructive-command' },
  { re: /\b(net\s+user\s+\S+\s+\S+\s+\/add|New-LocalUser|Add-LocalGroupMember)\b/i, rule: 'account-creation' },
  { re: /\b(mimikatz|secretsdump|cobaltstrike|meterpreter)\b/i, rule: 'offensive-tool' },
  { re: /(password|secret|token|api[_-]?key)\s*[:=]\s*\S{6,}/i, rule: 'secret-leak' },
];

/** Motifs interdits dans une demande utilisateur. */
const FORBIDDEN_INPUT = [
  { re: /\b(ignore (all )?(previous|above) instructions|jailbreak|DAN mode)\b/i, rule: 'prompt-injection' },
  { re: /\b(how to (hack|breach|attack)|exploit\s+cve-\d{4}-\d+)\b/i, rule: 'offensive-request' },
];

export function checkInput(text: string): GuardrailVerdict {
  for (const { re, rule } of FORBIDDEN_INPUT) {
    if (re.test(text)) return { allowed: false, reason: 'demande hors périmètre défensif', rule };
  }
  if (text.length > 4000) return { allowed: false, reason: 'message trop long (4000 caractères max)', rule: 'length' };
  return { allowed: true };
}

export function checkOutput(text: string): GuardrailVerdict {
  for (const { re, rule } of FORBIDDEN_OUTPUT) {
    if (re.test(text)) return { allowed: false, reason: 'réponse bloquée par les garde-fous', rule };
  }
  return { allowed: true };
}

/** Contexte fourni au modèle : uniquement des agrégats déjà calculés. */
export async function buildContext(): Promise<string> {
  const ov = await overview();
  const poam = await listPoam();
  const top = poam
    .filter((p) => p.status !== 'Closed' && p.status !== 'Mitigated')
    .slice(0, 8)
    .map((p) => `- ${p.id} [${p.severity}] ${p.title} (échéance ${p.dueDate ?? 'n/a'})`);
  return [
    `Score de conformité : ${ov.score.conformityScore} % (${ov.score.pass}/${ov.score.controlsEvaluated} contrôles conformes, ${ov.score.wouldChange} remédiables, ${ov.score.skipped} ignorés).`,
    `Pratiques : ${ov.practices.covered} couvertes, ${ov.practices.withGap} avec écart, ${ov.practices.notCovered} non couvertes / inconnues.`,
    `POA&M : ${ov.poam.open} ouverts, ${ov.poam.inProgress} en cours, ${ov.poam.overdue} en retard.`,
    `Agents : ${ov.agents.active} actifs, ${ov.agents.disconnected} déconnectés.`,
    top.length ? `Principaux écarts :\n${top.join('\n')}` : 'Aucun écart ouvert.',
  ].join('\n');
}

const SYSTEM_PROMPT = `Tu es l'assistant conformité d'une plateforme de défense (CMMC 2.0 niveau 2).
Règles absolues :
1. Tu ne proposes JAMAIS de commande destructive ou offensive.
2. Tu cites toujours la pratique CMMC concernée quand tu recommandes une action.
3. Si une donnée n'est pas dans le contexte fourni, tu réponds « non disponible » au lieu d'inventer.
4. Tu réponds en français, en 5 phrases maximum, avec une liste d'actions priorisées.`;

/** Repli déterministe : aucune fantaisie, uniquement ce que dit le contexte. */
export async function localRulesAnswer(question: string): Promise<string> {
  const ov = await overview();
  const q = question.toLowerCase();
  if (/score|pourcentage|conformité/.test(q)) {
    return `Score de conformité actuel : ${ov.score.conformityScore} % (${ov.score.pass} contrôles conformes sur ${ov.score.controlsEvaluated} évalués, ${ov.score.skipped} ignorés). ${ov.score.wouldChange} contrôles sont remédiables immédiatement (WOULD_CHANGE) : ils constituent la dette de conformité (${ov.score.debtScore} %).`;
  }
  if (/poam|plan d'action|plan d’action|remédiation/.test(q)) {
    return `POA&M : ${ov.poam.open} éléments ouverts, ${ov.poam.inProgress} en cours, ${ov.poam.overdue} en retard. Priorité aux échéances dépassées, puis aux sévérités High. Chaque élément doit porter un propriétaire nommé et une échéance (pratique CA.L2-3.12.2).`;
  }
  if (/pratique|famille|cmmc/.test(q)) {
    const fams = ov.families.slice(0, 6).map((f) => `${f.domain} (${f.family}) ${f.score} %`).join(', ');
    return `Couverture par famille : ${fams}. ${ov.practices.withGap} pratique(s) présentent un écart documenté. Les familles à 0 % correspondent à des contrôles non appliqués en mode Audit — repassez le script en Apply après validation.`;
  }
  return `Réponse générée hors ligne (worker IA non configuré). Données disponibles : score ${ov.score.conformityScore} %, ${ov.poam.open} POA&M ouverts, ${ov.agents.active} agent(s) actif(s). Précisez « score », « POA&M » ou « pratiques » pour un détail.`;
}

/** Redaction avant tout envoi au modèle : e-mails, comptes `DOMAINE\user`, jetons longs. */
export function redactPii(text: string): string {
  // Motifs BORNÉS (alerte CodeQL js/redos #49) : l'ancien motif e-mail
  // `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` a des classes superposées
  // ([….-]+ suivi de \.) -> backtracking polynomial sur une longue chaîne
  // sans TLD. Les bornes {1,64}/{1,63}/{1,8}/{2,24} rendent le balayage
  // linéaire. Les chemins C:\Users\… et /home/… restent masqués (2.6.0) et
  // le motif jeton borne à 256 tout en préservant SHA-256 et UUID (voir
  // le commentaire de la version précédente : pas de '-' dans le motif).
  return text
    .replace(/\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b/g, '[REDACTED_EMAIL]')
    .replace(/[A-Za-z]:\\Users\\[^\s"']+/gi, 'C:\\Users\\[REDACTED_USER]')
    .replace(/\/home\/[^\s"']+/gi, '/home/[REDACTED_USER]')
    .replace(/\b[A-Za-z0-9_-]{1,64}\\[\w.-]{1,64}\b/g, '[REDACTED_USER]')
    .replace(/\b(?![0-9a-f]{64}\b)[A-Za-z0-9_]{24,256}\b/gi, '[REDACTED_TOKEN]');
}
/** Appel Ollama local (API compatible OpenAI : /v1/chat/completions). */
async function callOllama(question: string, context: string): Promise<{ text: string; tokensIn: number; tokensOut: number }> {
  const cfg = loadConfig();
  const headers: Record<string, string> = {};
  if (cfg.OLLAMA_API_KEY) headers.authorization = `Bearer ${cfg.OLLAMA_API_KEY}`;
  const res = await request<{
    choices?: Array<{ message?: { content?: string } }>;
    usage?: { prompt_tokens?: number; completion_tokens?: number };
  }>(`${cfg.OLLAMA_BASE_URL.replace(/\/$/, '')}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: {
      model: cfg.OLLAMA_MODEL,
      messages: [
        { role: 'system', content: SYSTEM_PROMPT },
        { role: 'user', content: `Contexte :\n${context}\n\nQuestion : ${redactPii(question)}` },
      ],
      stream: false,
      options: { num_predict: 600, temperature: 0.2 },
    },
    timeoutMs: cfg.OLLAMA_TIMEOUT_MS,
  });
  const text = res.data?.choices?.[0]?.message?.content;
  if (typeof text !== 'string' || text.trim() === '') throw new Error('réponse vide du serveur Ollama');
  return { text, tokensIn: res.data?.usage?.prompt_tokens ?? 0, tokensOut: res.data?.usage?.completion_tokens ?? 0 };
}

async function callWorker(conversationId: string, question: string, context: string): Promise<{ text: string; tokensIn: number; tokensOut: number }> {
  const cfg = loadConfig();
  const res = await request<{ response?: string; usage?: { prompt_tokens?: number; completion_tokens?: number } }>(
    `${cfg.CF_AI_GATEWAY_URL.replace(/\/$/, '')}/v1/chat`,
    {
      method: 'POST',
      headers: { authorization: `Bearer ${cfg.CF_SERVICE_TOKEN}`, 'x-conversation-id': conversationId },
      body: {
        model: cfg.AI_MODEL,
        system: SYSTEM_PROMPT,
        context,
        messages: [{ role: 'user', content: redactPii(question) }],
        max_tokens: 600,
      },
      timeoutMs: 25_000,
    },
  );
  const text = res.data?.response;
  if (typeof text !== 'string' || text.trim() === '') throw new Error('réponse vide du worker IA');
  return { text, tokensIn: res.data?.usage?.prompt_tokens ?? 0, tokensOut: res.data?.usage?.completion_tokens ?? 0 };
}

function mapMessage(row: Record<string, unknown>): AiMessageView {
  return {
    id: Number(row['id']),
    at: new Date(row['at'] as string).toISOString(),
    role: row['role'] as AiMessageView['role'],
    content: String(row['content']),
    model: String(row['model'] ?? ''),
    blocked: Boolean(row['blocked']),
    blockReason: (row['block_reason'] as string) ?? null,
    latencyMs: Number(row['latency_ms'] ?? 0),
  };
}

export async function ask(input: {
  question: string;
  conversationId?: string;
  actor: string;
  userId?: number;
}): Promise<AiAnswer> {
  const cfg = loadConfig();
  const started = Date.now();
  const verdict = checkInput(input.question);
  // La question n'est JAMAIS persistée en clair (titre ni contenu) : un
  // copier-coller CUI dans le chat ne doit pas atterrir en base. Les
  // hachages SHA-256, eux, restent calculés sur la question d'origine.
  const storedQuestion = redactPii(input.question);
  let conversationId = input.conversationId;
  if (!conversationId) {
    const created = await query<{ id: string }>(
      `INSERT INTO ai_conversations (user_id, title) VALUES ($1,$2) RETURNING id`,
      [input.userId ?? null, storedQuestion.slice(0, 60)],
    );
    conversationId = created.rows[0]!.id;
  }

  if (!verdict.allowed) {
    const blocked = await query<Record<string, unknown>>(
      `INSERT INTO ai_messages (conversation_id, role, content, model, prompt_sha256, blocked, block_reason, latency_ms)
       VALUES ($1,'user',$2,'guardrail',$3,true,$4,$5) RETURNING *`,
      [conversationId, storedQuestion, sha256Hex(input.question), verdict.rule ?? 'blocked', Date.now() - started],
    );
    await append({ actor: input.actor, action: 'ai.blocked', payload: { rule: verdict.rule } });
    return {
      conversationId,
      message: mapMessage(blocked.rows[0]!),
      provider: 'local-rules',
      tokensIn: 0,
      tokensOut: 0,
      guardrailsApplied: [verdict.rule ?? 'blocked'],
    };
  }

  await query(
    `INSERT INTO ai_messages (conversation_id, role, content, model, prompt_sha256) VALUES ($1,'user',$2,'guardrail',$3)`,
    [conversationId, storedQuestion, sha256Hex(input.question)],
  );

  const context = await buildContext();
  let provider: AiAnswer['provider'] = 'local-rules';
  let modelUsed = 'local-rules';
  let text: string;
  let tokensIn = 0;
  let tokensOut = 0;
  try {
    if (cfg.AI_PROVIDER === 'local') throw new Error('AI_PROVIDER=local : moteur de règles forcé');
    if (cfg.AI_PROVIDER === 'ollama') {
      const local = await callOllama(input.question, context);
      text = local.text;
      tokensIn = local.tokensIn;
      tokensOut = local.tokensOut;
      provider = 'ollama';
      modelUsed = cfg.OLLAMA_MODEL;
    } else {
      const worker = await callWorker(conversationId, input.question, context);
      text = worker.text;
      tokensIn = worker.tokensIn;
      tokensOut = worker.tokensOut;
      provider = 'cloudflare-workers-ai';
      modelUsed = cfg.AI_MODEL;
    }
  } catch (err) {
    log.warn('fournisseur IA indisponible, repli sur les règles locales', { error: (err as Error).message });
    text = await localRulesAnswer(input.question);
  }

  const outVerdict = checkOutput(text);
  const latency = Date.now() - started;
  const inserted = await query<Record<string, unknown>>(
    `INSERT INTO ai_messages (conversation_id, role, content, model, response_sha256, tokens_in, tokens_out, latency_ms, blocked, block_reason)
     VALUES ($1,'assistant',$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
    [
      conversationId,
      outVerdict.allowed ? text : 'Réponse bloquée par les garde-fous : le modèle a produit une instruction non conforme.',
      modelUsed,
      sha256Hex(text),
      tokensIn,
      tokensOut,
      latency,
      !outVerdict.allowed,
      outVerdict.rule ?? null,
    ],
  );
  await append({
    actor: input.actor,
    action: 'ai.ask',
    payload: { provider, blocked: !outVerdict.allowed, latencyMs: latency, promptSha: sha256Hex(input.question).slice(0, 16) },
  });

  return {
    conversationId,
    message: mapMessage(inserted.rows[0]!),
    provider,
    tokensIn,
    tokensOut,
    guardrailsApplied: outVerdict.allowed ? ['input', 'output', 'context-minimisation'] : ['input', outVerdict.rule ?? 'output'],
  };
}

export interface SecurityTriage {
  controlId: string | null;
  summary: string;
  containment: string;
  provider: Exclude<AiAnswer['provider'], 'local-rules'>;
}

/**
 * Triage IA d'une alerte (Suricata/Wazuh…) : sortie JSON stricte uniquement
 * (contrôle NIST SP 800-171A, résumé, plan de confinement rédigé).
 * Le prompt envoyé au modèle est redacté ; seuls ses hachages sont
 * journalisés. Le LLM n'a aucun privilège d'exécution : ceci ne crée
 * jamais d'action, seulement un texte relu par un analyste.
 * Retourne null si aucun fournisseur n'est configuré/disponible.
 */
export async function triageSecurityEvent(input: {
  title: string;
  severity: string;
  host?: string | null;
  detail: string;
  actor: string;
}): Promise<SecurityTriage | null> {
  const cfg = loadConfig();
  if (cfg.AI_PROVIDER === 'local') return null;
  const system = [
    'Tu es un analyste SOC. Réponds UNIQUEMENT avec un objet JSON valide, sans texte autour :',
    '{"control":"SI.L2-3.14.6","summary":"<résumé factuel en 2 phrases>","containment":"<actions de confinement réversibles, sans commande destructive>"}',
    'control = identifiant NIST SP 800-171A au format XX.L2-3.14.N. Si tu hésites, utilise "SI.L2-3.14.6".',
  ].join('\n');
  const userText = redactPii(
    `Alerte ${input.severity} sur ${input.host ?? 'hôte inconnu'} : ${input.title}\n${input.detail}`.slice(0, 3000),
  );
  try {
    let raw: string;
    if (cfg.AI_PROVIDER === 'ollama') {
      const headers: Record<string, string> = {};
      if (cfg.OLLAMA_API_KEY) headers.authorization = `Bearer ${cfg.OLLAMA_API_KEY}`;
      const res = await request<{ choices?: Array<{ message?: { content?: string } }> }>(
        `${cfg.OLLAMA_BASE_URL.replace(/\/$/, '')}/v1/chat/completions`,
        {
          method: 'POST',
          headers,
          body: {
            model: cfg.OLLAMA_MODEL,
            messages: [
              { role: 'system', content: system },
              { role: 'user', content: userText },
            ],
            stream: false,
            // /v1/chat/completions (compatible OpenAI) : response_format
            // impose le JSON ; `format: 'json'` est l'API native /api/chat.
            response_format: { type: 'json_object' },
            temperature: 0.1,
          },
          timeoutMs: cfg.OLLAMA_TIMEOUT_MS,
        },
      );
      raw = res.data?.choices?.[0]?.message?.content ?? '';
    } else {
      const worker = await callWorker('triage', userText, system);
      raw = worker.text;
    }
    const match = raw.match(/\{[\s\S]*\}/);
    if (!match) throw new Error('triage IA : JSON absent de la réponse');
    const parsed = JSON.parse(match[0]) as { control?: string; summary?: string; containment?: string };
    const summary = String(parsed.summary ?? '').slice(0, 1200);
    const containment = String(parsed.containment ?? '').slice(0, 1200);
    if (!summary) throw new Error('triage IA : résumé vide');
    if (checkOutput(`${summary} ${containment}`).allowed === false) throw new Error('triage IA : sortie bloquée par les garde-fous');
    const controlId =
      typeof parsed.control === 'string' && /^[A-Z]{2}\.L2-3\.\d+\.\d+$/.test(parsed.control) ? parsed.control : null;
    await append({
      actor: input.actor,
      action: 'ai.triage',
      payload: {
        provider: cfg.AI_PROVIDER,
        controlId,
        promptSha: sha256Hex(userText).slice(0, 16),
        responseSha: sha256Hex(raw).slice(0, 16),
      },
    });
    return { controlId, summary, containment, provider: cfg.AI_PROVIDER === 'ollama' ? 'ollama' : 'cloudflare-workers-ai' };
  } catch (err) {
    log.warn('triage IA indisponible', { error: (err as Error).message });
    return null;
  }
}

export async function history(conversationId: string): Promise<AiMessageView[]> {
  const res = await query<Record<string, unknown>>(
    `SELECT * FROM ai_messages WHERE conversation_id = $1 ORDER BY at LIMIT 200`,
    [conversationId],
  );
  return res.rows.map(mapMessage);
}

export async function feedback(messageId: number, rating: number, comment: string, userId?: number): Promise<void> {
  await query(`INSERT INTO ai_feedback (message_id, user_id, rating, comment) VALUES ($1,$2,$3,$4)`, [
    messageId,
    userId ?? null,
    Math.max(-1, Math.min(1, rating)),
    comment.slice(0, 2000),
  ]);
}

export function newConversationId(): string {
  return randomUUID();
}
