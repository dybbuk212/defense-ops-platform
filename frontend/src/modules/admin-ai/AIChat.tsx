import { useState } from 'react';
import { apiPost } from '../../lib/api';
import { Card } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { ErrorBox } from '../../components/ui/Loading';
import type { AiAnswer } from '../../lib/types';

interface Msg {
  role: 'user' | 'assistant';
  content: string;
  meta?: string;
}

export function AIChat() {
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState('');
  const [conversationId, setConversationId] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function send(): Promise<void> {
    const question = input.trim();
    if (question.length < 3) return;
    setInput('');
    setMessages((m) => [...m, { role: 'user', content: question }]);
    setBusy(true);
    setError(null);
    try {
      const res = await apiPost<AiAnswer>('/ai/ask', { question, ...(conversationId ? { conversationId } : {}) });
      setConversationId(res.conversationId);
      setMessages((m) => [
        ...m,
        {
          role: 'assistant',
          content: res.message.content,
          meta: `${res.provider} · garde-fous : ${res.guardrailsApplied.join(', ')}${res.message.blocked ? ' · BLOQUÉ' : ''}`,
        },
      ]);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Conversation">
      <div className="mb-3 max-h-96 space-y-3 overflow-auto">
        {messages.length === 0 && (
          <p className="text-sm text-steel-400">
            Exemples : « Quel est notre score de conformité ? » · « Quels POA&M sont en retard ? » · « Quelles familles
            sont à 0 % ? »
          </p>
        )}
        {messages.map((m, i) => (
          <div key={i} className={m.role === 'user' ? 'text-right' : ''}>
            <div className={`inline-block max-w-[92%] rounded-[3px] px-3 py-2 text-sm ${m.role === 'user' ? 'bg-night-700 text-steel-200' : 'bg-night-900 text-steel-300'}`}>
              {m.content}
            </div>
            {m.meta && (
              <p className="mt-1 text-[11px] text-steel-400">
                <Badge className="border-night-600">{m.meta}</Badge>
              </p>
            )}
          </div>
        ))}
        {busy && <p className="text-xs text-steel-400">Le modèle réfléchit…</p>}
      </div>
      {error !== null && <ErrorBox error={error} />}
      <div className="flex gap-2">
        <input
          className="input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              void send();
            }
          }}
          placeholder="Poser une question sur la posture de conformité…"
          aria-label="Question"
        />
        <Button variant="primary" onClick={() => void send()} disabled={busy || input.trim().length < 3}>
          Envoyer
        </Button>
      </div>
    </Card>
  );
}
