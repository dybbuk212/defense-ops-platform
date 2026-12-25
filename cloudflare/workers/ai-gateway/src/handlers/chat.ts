/** POST /v1/chat — appelle Workers AI et renvoie la réponse + l'usage. */
import { json } from '../lib/auth';
import { checkInput, checkOutput, SYSTEM_PROMPT } from '../lib/guardrails';

export interface ChatRequest {
  model?: string;
  system?: string;
  context?: string;
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  max_tokens?: number;
}

export interface Env {
  AI: Ai;
  AI_MODEL: string;
  MAX_TOKENS: string;
}

export async function handleChat(request: Request, env: Env): Promise<Response> {
  let body: ChatRequest;
  try {
    body = (await request.json()) as ChatRequest;
  } catch {
    return json({ error: 'corps JSON invalide', code: 'BAD_JSON' }, 400);
  }
  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    return json({ error: 'messages manquants', code: 'BAD_REQUEST' }, 422);
  }
  const lastUser = [...body.messages].reverse().find((m) => m.role === 'user');
  if (!lastUser) return json({ error: 'aucun message utilisateur', code: 'BAD_REQUEST' }, 422);

  const verdict = checkInput(lastUser.content);
  if (!verdict.allowed) {
    return json({ error: 'demande bloquée par les garde-fous', code: 'GUARDRAIL_INPUT', rule: verdict.rule }, 422);
  }

  const messages = [
    { role: 'system' as const, content: `${body.system ?? SYSTEM_PROMPT}\n\nContexte de conformité :\n${body.context ?? '(aucun)'}` },
    ...body.messages,
  ];
  const maxTokens = Math.min(Number(body.max_tokens ?? env.MAX_TOKENS) || 600, 1200);

  try {
    // Le typage de `Ai.run` est une union de modèles : on cible le contrat
    // texte (Llama) et on valide la forme de la réponse à l'exécution.
    const run = env.AI.run.bind(env.AI) as unknown as (
      model: string,
      inputs: unknown,
    ) => Promise<{ response?: string; usage?: { prompt_tokens?: number; completion_tokens?: number } }>;
    const result = await run(body.model ?? env.AI_MODEL, { messages, max_tokens: maxTokens });

    const text = typeof result.response === 'string' ? result.response : '';
    if (text.trim() === '') return json({ error: 'réponse vide du modèle', code: 'EMPTY_RESPONSE' }, 502);

    const out = checkOutput(text);
    if (!out.allowed) {
      return json({ error: 'réponse bloquée par les garde-fous', code: 'GUARDRAIL_OUTPUT', rule: out.rule }, 422);
    }
    return json({
      response: text,
      model: body.model ?? env.AI_MODEL,
      usage: {
        prompt_tokens: result.usage?.prompt_tokens ?? 0,
        completion_tokens: result.usage?.completion_tokens ?? 0,
      },
    });
  } catch (err) {
    // Le message d'erreur de Workers AI peut contenir des détails internes :
    // on renvoie un code stable et on journalise côté Cloudflare.
    console.error('AI run failed', (err as Error).message);
    return json({ error: 'modèle indisponible', code: 'AI_UNAVAILABLE' }, 503);
  }
}
