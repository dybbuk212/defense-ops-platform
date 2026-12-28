/** Connexion : mot de passe puis second facteur. Aucun jeton n'est stocké en clair. */
import { useState, type FormEvent } from 'react';
import { useAuth } from '../../hooks/useAuth';
import logoUrl from '../../assets/logo.png';
import { Button } from '../../components/ui/Button';

export function LoginPage() {
  const { login, error } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [needsMfa, setNeedsMfa] = useState(false);
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  async function submit(e: FormEvent): Promise<void> {
    e.preventDefault();
    setBusy(true);
    setLocalError(null);
    try {
      const res = await login(email, password, needsMfa ? totp : undefined);
      if (res.needsMfa) setNeedsMfa(true);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'connexion refusée');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0d0f12] p-4">
      <form onSubmit={(e) => void submit(e)} className="w-full max-w-sm space-y-4 rounded-[4px] border border-[#262c35] bg-[#15181d] p-6 shadow-2xl">
        <div className="flex items-center gap-2">
          <div className="rounded-md bg-white p-1"><img src={logoUrl} alt="DefenseCompliance" className="h-10 w-auto" /></div>
          <div>
            <h1 className="font-semibold text-steel-200">DefenseCompliance</h1>
            <p className="text-xs uppercase tracking-wider text-steel-400">CMMC 2.0 — niveau 2</p>
          </div>
        </div>

        <div>
          <label className="label" htmlFor="email">
            Courriel
          </label>
          <input id="email" className="input" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
        </div>
        <div>
          <label className="label" htmlFor="password">
            Mot de passe
          </label>
          <input id="password" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>
        {needsMfa && (
          <div>
            <label className="label" htmlFor="totp">
              Code à 6 chiffres (TOTP)
            </label>
            <input id="totp" className="input font-mono tracking-[0.3em]" inputMode="numeric" pattern="\d{6}" maxLength={6} value={totp} onChange={(e) => setTotp(e.target.value)} autoFocus required />
            <p className="mt-1 text-xs text-steel-400">
              Un second facteur est obligatoire : les actions de déploiement et d'isolation sont refusées sans MFA.
            </p>
          </div>
        )}
        {(localError || error) && <p className="rounded border border-alert-500/40 bg-alert-500/10 p-2 text-xs text-alert-400">{localError ?? error}</p>}
        <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy}>
          {busy ? 'Vérification…' : needsMfa ? 'Valider le code' : 'Se connecter'}
        </Button>
        <p className="text-[11px] leading-relaxed text-steel-400">
          Les tentatives échouées sont journalisées dans la chaîne d'audit avec l'adresse IP source.
        </p>
      </form>
    </div>
  );
}
