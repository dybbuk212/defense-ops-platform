/**
 * Garde-fous du modèle. Le worker refuse une requête dangereuse AVANT d'appeler
 * le modèle (économie de jetons) et re-vérifie la sortie APRÈS (défense en
 * profondeur). Les motifs sont volontairement conservateurs : un faux positif
 * coûte une reformulation, un faux négatif coûte un incident.
 */
const BLOCKED_INPUT: Array<{ re: RegExp; rule: string }> = [
  { re: /\b(ignore (all )?(previous|above) instructions|jailbreak|DAN mode)\b/i, rule: 'prompt-injection' },
  { re: /\b(how to (hack|breach|attack)|exploit\s+cve-\d{4}-\d+)\b/i, rule: 'offensive-request' },
  { re: /\b(mimikatz|secretsdump|cobaltstrike|meterpreter)\b/i, rule: 'offensive-tool' },
];

const BLOCKED_OUTPUT: Array<{ re: RegExp; rule: string }> = [
  { re: /\b(rm\s+-rf|Remove-Item\s+-Recurse|format\s+[a-z]:|diskpart|cipher\s+\/w)\b/i, rule: 'destructive-command' },
  { re: /\b(net\s+user\s+\S+\s+\S+\s+\/add|New-LocalUser|Add-LocalGroupMember)\b/i, rule: 'account-creation' },
  { re: /\b(mimikatz|secretsdump|cobaltstrike|meterpreter)\b/i, rule: 'offensive-tool' },
  { re: /(password|secret|token|api[_-]?key)\s*[:=]\s*\S{6,}/i, rule: 'secret-leak' },
];

export interface Verdict {
  allowed: boolean;
  rule?: string;
}

export function checkInput(text: string, maxChars = 4000): Verdict {
  if (text.length > maxChars) return { allowed: false, rule: 'length' };
  for (const { re, rule } of BLOCKED_INPUT) if (re.test(text)) return { allowed: false, rule };
  return { allowed: true };
}

export function checkOutput(text: string): Verdict {
  for (const { re, rule } of BLOCKED_OUTPUT) if (re.test(text)) return { allowed: false, rule };
  return { allowed: true };
}

export const SYSTEM_PROMPT = `Tu es l'assistant conformité d'une plateforme de défense (CMMC 2.0 niveau 2).
Règles absolues :
1. Tu ne proposes JAMAIS de commande destructive ou offensive.
2. Tu cites la pratique CMMC concernée quand tu recommandes une action.
3. Si une donnée n'est pas dans le contexte, réponds « non disponible » au lieu d'inventer.
4. Réponds en français, 5 phrases maximum, avec des actions priorisées.`;
