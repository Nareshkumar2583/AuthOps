import { apiClient } from './api';

export interface OidcConfig {
  enabled: boolean;
  keycloakUrl: string;
  realm: string;
  clientId: string;
}

export function getOidcConfig(): OidcConfig {
  return {
    enabled: import.meta.env.VITE_AUTH_ENABLED === 'true',
    keycloakUrl: import.meta.env.VITE_KEYCLOAK_URL ?? 'http://localhost:8080',
    realm: import.meta.env.VITE_KEYCLOAK_REALM ?? 'authops',
    clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? 'authops-frontend',
  };
}

let inMemoryAccessToken: string | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
  if (token) {
    apiClient.defaults.headers.common.Authorization = `Bearer ${token}`;
  } else {
    delete apiClient.defaults.headers.common.Authorization;
  }
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function parseJwtClaims(token: string): { username: string; roles: string[] } {
  try {
    const parts = token.split('.');
    if (parts.length < 2) return { username: 'unknown', roles: [] };
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = JSON.parse(atob(base64)) as {
      preferred_username?: string;
      sub?: string;
      realm_access?: { roles?: string[] };
    };
    return {
      username: json.preferred_username ?? json.sub ?? 'user',
      roles: (json.realm_access?.roles ?? []).map((r) => r.toUpperCase()),
    };
  } catch {
    return { username: 'unknown', roles: [] };
  }
}

function base64UrlEncode(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function startPkceLogin(): Promise<void> {
  const config = getOidcConfig();
  const verifierBytes = new Uint8Array(32);
  crypto.getRandomValues(verifierBytes);
  const verifier = base64UrlEncode(verifierBytes.buffer);
  const challengeBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = base64UrlEncode(challengeBuffer);

  sessionStorage.setItem('authops_pkce_verifier', verifier);
  const redirectUri = `${window.location.origin}/`;

  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid profile email',
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });

  window.location.assign(`${config.keycloakUrl}/realms/${config.realm}/protocol/openid-connect/auth?${params.toString()}`);
}

export async function exchangeAuthorizationCode(code: string): Promise<string | null> {
  const verifier = sessionStorage.getItem('authops_pkce_verifier');
  if (!verifier) return null;
  sessionStorage.removeItem('authops_pkce_verifier');

  const config = getOidcConfig();
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: config.clientId,
    code,
    redirect_uri: `${window.location.origin}/`,
    code_verifier: verifier,
  });

  const response = await fetch(
    `${config.keycloakUrl}/realms/${config.realm}/protocol/openid-connect/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    },
  );
  if (!response.ok) return null;
  const data = (await response.json()) as { access_token?: string };
  return data.access_token ?? null;
}

export function logoutOidc(): void {
  const config = getOidcConfig();
  setAccessToken(null);
  if (config.enabled) {
    const params = new URLSearchParams({
      client_id: config.clientId,
      post_logout_redirect_uri: `${window.location.origin}/`,
    });
    window.location.assign(`${config.keycloakUrl}/realms/${config.realm}/protocol/openid-connect/logout?${params.toString()}`);
  }
}
