import { useQuery } from '@tanstack/react-query';
import { LogOut, ShieldCheck, ShieldX } from 'lucide-react';
import { apiGet } from '../../lib/api';
import { useAuth } from '../../hooks/useAuth';
import { Badge } from '../ui/Badge';
import type { Health } from '../../lib/types';

export function Header() {
  const { user, logout, demo } = useAuth();
  const health = useQuery({
    queryKey: ['health'],
    queryFn: () => apiGet<Health>('/health'),
    enabled: !demo,
    refetchInterval: 60_000,
    retry: false,
  });

  return (
    <header className="flex items-center justify-between gap-4 border-b border-night-600 bg-night-800/60 px-6 py-3 backdrop-blur">
      <div className="flex items-center gap-3">
        {demo ? (
          <Badge className="border-warn-500/40 bg-warn-500/10 text-warn-400">mode démonstration — lecture seule</Badge>
        ) : health.data ? (
          <Badge
            className={
              health.data.status === 'ok'
                ? 'border-ok-500/40 bg-ok-500/10 text-ok-400'
                : 'border-alert-500/40 bg-alert-500/10 text-alert-400'
            }
          >
            {health.data.status === 'ok' ? <ShieldCheck size={12} className="mr-1" /> : <ShieldX size={12} className="mr-1" />}
            API {health.data.status} · v{health.data.version}
          </Badge>
        ) : (
          <Badge className="border-alert-500/40 bg-alert-500/10 text-alert-400">API injoignable</Badge>
        )}
        {health.data && (
          <>
            <Badge>chaîne d'audit : {health.data.auditChain.valid ? 'intègre' : 'ROMPUE'}</Badge>
            <Badge className={health.data.dryRun ? 'border-warn-500/40 text-warn-400' : 'border-ok-500/40 text-ok-400'}>
              {health.data.dryRun ? 'déploiement dry-run' : 'déploiement armé'}
            </Badge>
          </>
        )}
      </div>
      <div className="flex items-center gap-3 text-sm">
        <span className="text-steel-400">
          {user?.displayName} · <span className="uppercase">{user?.role}</span>
          {user?.mfaEnabled ? ' · MFA' : ''}
        </span>
        <button onClick={() => void logout()} className="btn-ghost" aria-label="Se déconnecter">
          <LogOut size={14} /> Quitter
        </button>
      </div>
    </header>
  );
}
