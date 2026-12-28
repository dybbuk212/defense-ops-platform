export function Loading({ label = 'Chargement des données…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-8 text-sm text-steel-400" role="status" aria-live="polite">
      <span className="live-dot h-2.5 w-2.5 rounded-full bg-[#2ea8ff]" />
      {label}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  const code = (error as { code?: string } | null)?.code;
  return (
    <div className="rounded-[3px] border border-alert-500/40 bg-alert-500/10 p-3 text-[12px] text-alert-400">
      <p className="font-semibold">Échec : {code ?? 'ERREUR'}</p>
      <p className="mt-1 text-alert-400/90">{message}</p>
    </div>
  );
}
