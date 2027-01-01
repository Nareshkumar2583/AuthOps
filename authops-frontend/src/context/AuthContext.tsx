import { createContext, useContext, useEffect, useState } from 'react';
import {
  exchangeAuthorizationCode,
  getOidcConfig,
  logoutOidc,
  parseJwtClaims,
  setAccessToken,
  startPkceLogin,
} from '../services/auth';

interface AuthContextValue {
  authEnabled: boolean;
  authenticated: boolean;
  username: string;
  roles: string[];
  canManageAlerts: boolean;
  isAdmin: boolean;
  login: () => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue>({
  authEnabled: false,
  authenticated: true,
  username: 'local-dev',
  roles: ['SECURITY_ANALYST'],
  canManageAlerts: true,
  isAdmin: false,
  login: async () => {},
  logout: () => {},
});

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const config = getOidcConfig();
  const [authenticated, setAuthenticated] = useState(!config.enabled);
  const [username, setUsername] = useState(config.enabled ? 'anonymous' : 'local-dev');
  const [roles, setRoles] = useState<string[]>(config.enabled ? [] : ['SECURITY_ANALYST']);

  useEffect(() => {
    if (!config.enabled) return;
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    if (code) {
      window.history.replaceState({}, document.title, window.location.pathname);
      void exchangeAuthorizationCode(code).then((token) => {
        if (token) {
          setAccessToken(token);
          const claims = parseJwtClaims(token);
          setUsername(claims.username);
          setRoles(claims.roles);
          setAuthenticated(true);
        }
      });
    }
  }, [config.enabled]);

  const canManageAlerts = !config.enabled || roles.includes('ADMIN') || roles.includes('SECURITY_ANALYST');
  const isAdmin = !config.enabled || roles.includes('ADMIN');

  return (
    <AuthContext.Provider
      value={{
        authEnabled: config.enabled,
        authenticated,
        username,
        roles,
        canManageAlerts,
        isAdmin,
        login: startPkceLogin,
        logout: () => {
          logoutOidc();
          setAuthenticated(false);
          setRoles([]);
        },
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
