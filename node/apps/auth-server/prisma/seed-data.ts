// Datos del seed demo. Patrón: definiciones declarativas y puras (sin acceso a la DB) para poder
// probarlas sin base. El seed no genera secretos de cliente: el secreto del cliente M2M se emite
// por API (se muestra una sola vez) y nunca pasa por logs ni por el repositorio.
import type { RawEnv } from "../src/core/config";

/** Solo para desarrollo local: el seed la rechaza en producción y avisa al usarla. */
export const DEV_DEFAULT_ADMIN_PASSWORD = "ChangeMe-dev-only-0001";
export const DEFAULT_ADMIN_EMAIL = "admin@example.com";
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;

export interface SeedSettings {
  readonly adminEmail: string;
  readonly adminPassword: string;
  readonly warnings: readonly string[];
}

/** Resuelve las variables SEED_* con validación (política NIST 800-63B: 12 a 128 caracteres). */
export function resolveSeedSettings(env: RawEnv): SeedSettings {
  const warnings: string[] = [];
  const email = (env.SEED_ADMIN_EMAIL ?? "").trim() || DEFAULT_ADMIN_EMAIL;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("SEED_ADMIN_EMAIL inválido");
  const provided = env.SEED_ADMIN_PASSWORD;
  const production = env.NODE_ENV === "production";
  let password: string;
  if (provided === undefined || provided === "") {
    if (production) throw new Error("SEED_ADMIN_PASSWORD es obligatoria en producción");
    password = DEV_DEFAULT_ADMIN_PASSWORD;
    warnings.push(
      "SEED_ADMIN_PASSWORD ausente: se usa la contraseña por defecto de DESARROLLO; no usar fuera de local",
    );
  } else {
    password = provided;
  }
  if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
    throw new Error("SEED_ADMIN_PASSWORD debe tener entre 12 y 128 caracteres");
  }
  if (production && password === DEV_DEFAULT_ADMIN_PASSWORD) {
    throw new Error("SEED_ADMIN_PASSWORD no puede ser la contraseña por defecto en producción");
  }
  return { adminEmail: email, adminPassword: password, warnings };
}

export const TENANT_SEED = { slug: "demo", name: "Demo" } as const;

export { ADMIN_PERMISSIONS, PLATFORM_PERMISSIONS } from "../src/modules/authz/permission-catalog";

export const ADMIN_ROLE = {
  name: "admin",
  description: "Administración total del tenant",
} as const;

export type AuthModeName = "basic" | "api_key" | "client_credentials" | "signed";

export interface ClientProfileSeed {
  readonly name: string;
  readonly description: string;
  readonly allowedAuthModes: readonly AuthModeName[];
  readonly allowedTokenAuthMethods: readonly string[];
  readonly defaultScopes: readonly string[];
  readonly requireIp: boolean;
  readonly rateLimitPerMinute: number | null;
  readonly burst: number | null;
  readonly requireExpiry: boolean;
  readonly maxExpiryDays: number | null;
}

/** Los 3 perfiles de ejemplo del WORKPLAN §3; la herencia (endurecer, nunca relajar) vive en `profile.policy.ts`. */
export const CLIENT_PROFILE_SEEDS: readonly ClientProfileSeed[] = [
  {
    name: "bff",
    description: "Backend-for-frontend: portal propio, IP opcional",
    allowedAuthModes: ["basic", "client_credentials"],
    allowedTokenAuthMethods: ["client_secret_basic", "client_secret_post"],
    defaultScopes: ["portal:*"],
    requireIp: false,
    rateLimitPerMinute: null,
    burst: null,
    requireExpiry: false,
    maxExpiryDays: null,
  },
  {
    name: "backoffice",
    description:
      "Backoffice interno: IP obligatoria, solo firmado o client_credentials con private_key_jwt",
    allowedAuthModes: ["signed", "client_credentials"],
    allowedTokenAuthMethods: ["private_key_jwt"],
    defaultScopes: ["backoffice:*"],
    requireIp: true,
    rateLimitPerMinute: 60,
    burst: 10,
    requireExpiry: false,
    maxExpiryDays: null,
  },
  {
    name: "integrator",
    description:
      "Integrador externo: api_key o firmado, vencimiento obligatorio de 365 días como máximo",
    allowedAuthModes: ["api_key", "signed"],
    allowedTokenAuthMethods: [],
    defaultScopes: [],
    requireIp: false,
    rateLimitPerMinute: 120,
    burst: 20,
    requireExpiry: true,
    maxExpiryDays: 365,
  },
];

export const SPA_CLIENT_SEED = {
  clientId: "demo-spa",
  name: "Demo SPA",
  type: "public" as const,
  redirectUris: ["http://localhost:5173/callback"],
  postLogoutRedirectUris: ["http://localhost:5173/"],
  allowedOrigins: ["http://localhost:5173"],
  grantTypes: ["authorization_code", "refresh_token"],
  scopes: ["openid", "profile", "email"],
  audiences: ["https://api.example.com"],
  tokenEndpointAuthMethod: "none",
} as const;

/**
 * App nativa de ejemplo (RFC 8252): público + PKCE, esquema propio en dominio inverso y loopback IP con
 * puerto variable. Pide consentimiento (el esquema propio puede ser reclamado por otra app, §8.6).
 */
export const NATIVE_CLIENT_SEED = {
  clientId: "demo-native",
  name: "Demo app nativa",
  type: "public" as const,
  applicationType: "native" as const,
  redirectUris: ["com.example.app:/oauth2redirect", "http://127.0.0.1/callback"],
  postLogoutRedirectUris: ["com.example.app:/logout"],
  allowedOrigins: [] as string[],
  grantTypes: ["authorization_code", "refresh_token"],
  scopes: ["openid", "profile", "email"],
  audiences: ["https://api.example.com"],
  tokenEndpointAuthMethod: "none",
  requireConsent: true,
} as const;

export const M2M_CLIENT_SEED = {
  clientId: "demo-m2m",
  name: "Demo M2M",
  type: "confidential" as const,
  redirectUris: [] as string[],
  postLogoutRedirectUris: [] as string[],
  allowedOrigins: [] as string[],
  grantTypes: ["client_credentials"],
  scopes: ["reports:read"],
  audiences: ["https://api.example.com"],
  tokenEndpointAuthMethod: "client_secret_basic",
} as const;

export const SOURCE_SEED = { name: "demo-api", audience: "https://api.example.com" } as const;
export const CONSUMER_SEED = { name: "demo-consumer", description: "Consumer de ejemplo" } as const;
export const API_CLIENT_SEED = {
  clientId: "demo-integrator",
  name: "Demo integrator",
  profile: "integrator",
  allowedAuthModes: ["api_key", "signed"] as const,
  scopes: ["reports:read"],
  rateLimitPerMinute: 60,
  burst: 10,
  expiryDays: 365,
} as const;

// Los clientes BFF de las UIs propias los comparte el seed demo con la CLI `guardian-seed` (que vive en
// `src/cli` y se compila a la imagen); el módulo compartido es `src/cli/seed-clients.ts`.
export { bffClientSeeds, type BffClientSeed } from "../src/cli/seed-clients";
