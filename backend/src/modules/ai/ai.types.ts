/** Types du module IA (assistant SOC + garde-fous). */
export type AiRole = 'system' | 'user' | 'assistant';

export interface AiMessageView {
  id: number;
  at: string;
  role: AiRole;
  content: string;
  model: string;
  blocked: boolean;
  blockReason: string | null;
  latencyMs: number;
}

export interface GuardrailVerdict {
  allowed: boolean;
  reason?: string;
  rule?: string;
}

export interface AiAnswer {
  conversationId: string;
  message: AiMessageView;
  /** Source de la réponse : worker Cloudflare ou moteur de règles local. */
  provider: 'cloudflare-workers-ai' | 'local-rules';
  tokensIn: number;
  tokensOut: number;
  guardrailsApplied: string[];
}
