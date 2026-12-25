export function Loading({ label = 'Chargement des données…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-8 text-sm text-steel-400" role="status" aria-live="polite">
      <span className="h-3 w-3 animate-pulse rounded-full bg-ok-500" />
      {label}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  const code = (error as { code?: string } | null)?.code;
  return (
    <div className="rounded-lg border border-alert-500/40 bg-alert-500/10 p-4 text-sm text-alert-400">
      <p className="font-semibold">Échec : {code ?? 'ERREUR'}</p>
      <p className="mt-1 text-alert-400/90">{message}</p>
    </div>
  );
}
