/** Contexte d'authentification : jeton en mémoire/sessionStorage, MFA gérée par l'API. */
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { apiGet, apiPost, DEMO, setToken } from '../lib/api';
import type { User } from '../lib/types';

interface AuthState {
  user: User | null;
  loading: boolean;
  demo: boolean;
  login: (email: string, password: string, totp?: string) => Promise<{ needsMfa: boolean; user?: User }>;
  logout: () => Promise<void>;
  error: string | null;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (DEMO) {
      setUser({ id: 0, email: 'demo@local', displayName: 'Mode démonstration', role: 'viewer', mfaEnabled: true });
      setLoading(false);
      return;
    }
    apiGet<{ user: User }>('/auth/me')
      .then((r) => setUser(r.user))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  const login = useCallback(async (email: string, password: string, totp?: string) => {
    setError(null);
    try {
      const body: Record<string, string> = { email, password };
      if (totp) body['totp'] = totp;
      const res = await apiPost<{ accessToken: string; user: User }>('/auth/login', body);
      setToken(res.accessToken);
      setUser(res.user);
      return { needsMfa: false, user: res.user };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'connexion impossible';
      const code = (err as { code?: string }).code;
      if (code === 'MFA_REQUIRED') return { needsMfa: true };
      setError(msg);
      throw err;
    }
  }, []);

  const logout = useCallback(async () => {
    await apiPost('/auth/logout').catch(() => undefined);
    setToken(null);
    setUser(null);
  }, []);

  const value = useMemo<AuthState>(
    () => ({ user, loading, demo: DEMO, login, logout, error }),
    [user, loading, login, logout, error],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth doit être utilisé dans <AuthProvider>');
  return ctx;
}
