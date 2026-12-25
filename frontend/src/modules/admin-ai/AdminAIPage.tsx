/** Assistant IA : garde-fous visibles, source de la réponse affichée. */
import { AIChat } from './AIChat';
import { GuardrailPanel } from './GuardrailPanel';

export function AdminAIPage() {
  return (
    <>
      <div>
        <h1 className="text-xl font-semibold text-steel-200">Assistant IA</h1>
        <p className="text-sm text-steel-400">
          Le modèle ne déclenche jamais d'action : il lit des agrégats et propose. Les réponses sont filtrées en entrée
          et en sortie, et chaque échange est haché dans la chaîne d'audit.
        </p>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <AIChat />
        </div>
        <GuardrailPanel />
      </div>
    </>
  );
}
