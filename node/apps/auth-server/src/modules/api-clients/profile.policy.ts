// Herencia de `ClientProfile`: un cliente hereda la política del perfil y puede ENDURECERLA, nunca
// relajarla. Patrón: funciones puras (sin DB) usadas al crear y editar un cliente y, en runtime,
// para que endurecer un perfil afecte a los clientes ya creados.
//   modos          ⊆ modos del perfil
//   scopes         cubiertos por los scopes por defecto del perfil (si el perfil los fija)
//   IP             el perfil que exige IP exige una allowlist no vacía
//   rate / burst   ≤ los del perfil
//   vencimiento    obligatorio si el perfil lo exige y ≤ ahora + maxExpiryDays
//   token endpoint el método del cliente OAuth ∈ los permitidos por el perfil
import type { ClientProfile } from "@prisma/client";
import type { ClientAuthMode } from "../../common/auth/client-principal";
import { ipProblems, scopeProblems, scopesWithin } from "./scopes";

export const DAY_MS = 86_400_000;
export const DEFAULT_RATE_PER_MINUTE = 60;
export const DEFAULT_BURST = 10;
export const MAX_RATE_PER_MINUTE = 100_000;

export interface ApiClientSettings {
  readonly allowedAuthModes: readonly ClientAuthMode[];
  readonly scopes: readonly string[];
  readonly allowedIps: readonly string[];
  readonly rateLimitPerMinute: number;
  readonly burst: number;
  readonly expiresAt: Date | null;
  /** Método de autenticación del token endpoint cuando `client_credentials` está habilitado. */
  readonly tokenAuthMethod: string | undefined;
}

export interface SettingsInput {
  readonly allowedAuthModes?: readonly ClientAuthMode[] | undefined;
  readonly scopes?: readonly string[] | undefined;
  readonly allowedIps?: readonly string[] | undefined;
  readonly rateLimitPerMinute?: number | undefined;
  readonly burst?: number | undefined;
  readonly expiresAt?: Date | null | undefined;
  readonly tokenAuthMethod?: string | undefined;
}

/** Completa lo no indicado con los valores del perfil (herencia) o con los defaults globales. */
export function resolveSettings(
  profile: ClientProfile | null,
  input: SettingsInput,
  now: Date,
): ApiClientSettings {
  const profileModes = (profile?.allowedAuthModes ?? []) as ClientAuthMode[];
  const inheritedExpiry =
    profile?.requireExpiry === true && profile.maxExpiryDays !== null
      ? new Date(now.getTime() + profile.maxExpiryDays * DAY_MS)
      : null;
  return {
    allowedAuthModes: input.allowedAuthModes ?? profileModes,
    scopes: input.scopes ?? profile?.defaultScopes ?? [],
    allowedIps: input.allowedIps ?? [],
    rateLimitPerMinute:
      input.rateLimitPerMinute ?? profile?.rateLimitPerMinute ?? DEFAULT_RATE_PER_MINUTE,
    burst: input.burst ?? profile?.burst ?? DEFAULT_BURST,
    expiresAt: input.expiresAt === undefined ? inheritedExpiry : input.expiresAt,
    tokenAuthMethod: input.tokenAuthMethod,
  };
}

/** Códigos de rechazo (vacío = válido). Cubre la validación propia y el techo del perfil. */
export function settingsViolations(
  profile: ClientProfile | null,
  s: ApiClientSettings,
  now: Date,
): string[] {
  const v: string[] = [];
  if (s.allowedAuthModes.length === 0) v.push("NO_AUTH_MODES");
  v.push(...scopeProblems(s.scopes), ...ipProblems(s.allowedIps));
  if (
    !Number.isInteger(s.rateLimitPerMinute) ||
    s.rateLimitPerMinute < 1 ||
    s.rateLimitPerMinute > MAX_RATE_PER_MINUTE ||
    !Number.isInteger(s.burst) ||
    s.burst < 0 ||
    s.burst > MAX_RATE_PER_MINUTE
  ) {
    v.push("RATE_INVALID");
  }
  if (s.expiresAt !== null && s.expiresAt.getTime() <= now.getTime()) v.push("EXPIRY_IN_PAST");
  if (profile === null) return v;

  if (!profile.enabled) v.push("PROFILE_DISABLED");
  const modes = profile.allowedAuthModes as readonly string[];
  if (modes.length > 0 && !s.allowedAuthModes.every((m) => modes.includes(m))) {
    v.push("MODE_NOT_IN_PROFILE");
  }
  if (profile.defaultScopes.length > 0 && !scopesWithin(s.scopes, profile.defaultScopes)) {
    v.push("SCOPE_EXCEEDS_PROFILE");
  }
  if (profile.requireIp && s.allowedIps.length === 0) v.push("IP_REQUIRED");
  if (profile.rateLimitPerMinute !== null && s.rateLimitPerMinute > profile.rateLimitPerMinute) {
    v.push("RATE_EXCEEDS_PROFILE");
  }
  if (profile.burst !== null && s.burst > profile.burst) v.push("BURST_EXCEEDS_PROFILE");
  if (profile.requireExpiry && s.expiresAt === null) v.push("EXPIRY_REQUIRED");
  if (
    profile.maxExpiryDays !== null &&
    s.expiresAt !== null &&
    s.expiresAt.getTime() > now.getTime() + profile.maxExpiryDays * DAY_MS
  ) {
    v.push("EXPIRY_EXCEEDS_PROFILE");
  }
  if (
    s.allowedAuthModes.includes("client_credentials") &&
    s.tokenAuthMethod !== undefined &&
    profile.allowedTokenAuthMethods.length > 0 &&
    !profile.allowedTokenAuthMethods.includes(s.tokenAuthMethod)
  ) {
    v.push("TOKEN_AUTH_METHOD_NOT_IN_PROFILE");
  }
  return v;
}

/** Modos efectivos en runtime: los del cliente acotados por el techo actual del perfil. */
export function effectiveModes(
  clientModes: readonly string[],
  profile: ClientProfile | null,
): readonly string[] {
  const ceiling = profile?.allowedAuthModes as readonly string[] | undefined;
  return ceiling === undefined || ceiling.length === 0
    ? clientModes
    : clientModes.filter((m) => ceiling.includes(m));
}
