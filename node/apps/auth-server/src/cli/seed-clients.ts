// Clientes BFF de las UIs propias (admin-console y "Mi cuenta"), compartidos por el seed demo
// (`prisma/seed.ts`) y la CLI `guardian-seed`. Patrón: definiciones puras (sin base) para probarlas
// sin conexión.
import type { RawEnv } from "../core/config";
import { type ClientMfaPolicy, parseClientMfa, validateClientMfa } from "../modules/mfa/mfa-policy";

export interface BffClientSeed {
  readonly clientId: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly scopes: readonly string[];
  readonly audiences: readonly string[];
}

/** Clientes BFF que el seed administra (los únicos a los que `clientMfa` puede apuntar). */
const SEEDED_CLIENT_IDS: readonly string[] = ["guardian-console", "guardian-account"];

/**
 * `clientMfa` del seed.json: `{ "guardian-console": { "mode": "required", "allowedFactors": [...] } }`.
 * Misma forma que `Client.mfa` (opcional/obligatorio, factores); los problemas son nombres de campo,
 * nunca valores. Sin la clave, el seed no toca la política MFA de los clientes.
 */
export function parseClientMfaSeed(
  raw: unknown,
  problems: string[],
): Readonly<Record<string, ClientMfaPolicy>> {
  if (raw === undefined) return {};
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    problems.push("seed.json clientMfa: se espera un objeto");
    return {};
  }
  const out: Record<string, ClientMfaPolicy> = {};
  for (const [clientId, doc] of Object.entries(raw)) {
    if (!SEEDED_CLIENT_IDS.includes(clientId)) {
      problems.push("seed.json clientMfa: client_id desconocido");
      continue;
    }
    if (validateClientMfa(doc).length > 0) {
      problems.push(`seed.json clientMfa.${clientId}: política inválida`);
      continue;
    }
    const parsed = parseClientMfa(doc);
    if (parsed !== undefined) out[clientId] = parsed;
  }
  return out;
}

const origin = (raw: string | undefined, fallback: string): string =>
  (raw ?? "").trim() === "" ? fallback : (raw ?? "").trim().replace(/\/+$/, "");

/**
 * Clientes de sesión BFF (cookies HttpOnly, sin tokens en JS) para las UIs propias: la consola de
 * administración y "Mi cuenta" de login-ui. Son públicos con PKCE; el `redirect_uri` es el callback
 * del BFF del auth-server (`/v1/bff/callback`) en el origen de cada UI. Las audiencias salen del
 * mismo entorno que el servidor (`ISSUER_URL`, `ADMIN_API_AUDIENCE`, `SELF_API_AUDIENCE`).
 */
export function bffClientSeeds(env: RawEnv): readonly BffClientSeed[] {
  const issuer = origin(env.ISSUER_URL, "http://localhost:3000");
  const consoleOrigin = origin(env.ADMIN_CONSOLE_URL, "http://localhost:5175");
  const loginOrigin = origin(env.LOGIN_UI_URL, "http://localhost:5174");
  const admin = (env.ADMIN_API_AUDIENCE ?? "").trim() || `${issuer}/v1/admin`;
  const self = (env.SELF_API_AUDIENCE ?? "").trim() || `${issuer}/v1/me`;
  return [
    {
      clientId: "guardian-console",
      name: "Guardian admin-console",
      redirectUris: [`${consoleOrigin}/v1/bff/callback`],
      postLogoutRedirectUris: [`${consoleOrigin}/`],
      allowedOrigins: [consoleOrigin],
      scopes: ["console"],
      audiences: [admin, self],
    },
    {
      clientId: "guardian-account",
      name: "Guardian Mi cuenta",
      redirectUris: [`${loginOrigin}/v1/bff/callback`],
      postLogoutRedirectUris: [`${loginOrigin}/`],
      allowedOrigins: [loginOrigin],
      scopes: ["account"],
      audiences: [self],
    },
  ];
}
