// Variantes de proveedor de la federación OIDC (oleada 19c). Patrón: tabla de presets + funciones
// puras. La federación genérica (`FederationService`) sigue siendo el único flujo; un proveedor solo
// aporta (a) el preset que completa issuer, endpoints y scopes, (b) las diferencias de protocolo
// (Apple: `client_secret` JWT ES256, `response_mode=form_post`, `email_verified` como texto,
// `audiences` extra) y (c) un control extra de claims (Google: `hd` de Workspace).
//  - `provider` vive en la `config` NO secreta de la fuente; la clave `.p8` de Apple es el secreto
//    de la fuente (cifrado GEE-1) y nunca sale por la API;
//  - el nombre de Apple (`user` del form_post) NO está verificado: solo completa un nombre vacío.
import { cfgString, cfgStrings, type ConfigObject } from "../identity/source-config";

export const FEDERATION_PROVIDERS = ["google", "apple"] as const;
export type FederationProvider = (typeof FEDERATION_PROVIDERS)[number];

export const GOOGLE_ISSUER = "https://accounts.google.com";
export const APPLE_ISSUER = "https://appleid.apple.com";

export const isFederationProvider = (v: unknown): v is FederationProvider =>
  typeof v === "string" && (FEDERATION_PROVIDERS as readonly string[]).includes(v);

/** Proveedor declarado por la fuente (`config.provider`); `undefined` = OIDC genérico. */
export function providerOf(cfg: ConfigObject): FederationProvider | undefined {
  const v = cfg.provider;
  return isFederationProvider(v) ? v : undefined;
}

export interface PresetField {
  /** Clave de la `config` (o `secret` para el campo secreto, de solo escritura). */
  readonly key: string;
  readonly required: boolean;
  readonly kind: "text" | "list" | "secret" | "boolean";
}

export interface FederationPreset {
  readonly id: FederationProvider;
  readonly name: string;
  /** Config fija del proveedor: pisa lo que mande el cliente de la API. */
  readonly config: Readonly<Record<string, string | readonly string[]>>;
  readonly fields: readonly PresetField[];
  /** Hosts que el operador debe agregar a `OUTBOUND_ALLOWED_HOSTS` (token endpoint y JWKS). */
  readonly outboundHosts: readonly string[];
}

export const FEDERATION_PRESETS: Readonly<Record<FederationProvider, FederationPreset>> = {
  google: {
    id: "google",
    name: "Google",
    config: {
      provider: "google",
      issuer: GOOGLE_ISSUER,
      authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenEndpoint: "https://oauth2.googleapis.com/token",
      jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
      scope: "openid email profile",
    },
    fields: [
      { key: "clientId", required: true, kind: "text" },
      { key: "secret", required: true, kind: "secret" },
      { key: "allowedHostedDomains", required: false, kind: "list" },
      { key: "nativeClientIds", required: false, kind: "list" },
      { key: "linkByVerifiedEmail", required: false, kind: "boolean" },
    ],
    outboundHosts: ["accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"],
  },
  apple: {
    id: "apple",
    name: "Apple",
    config: {
      provider: "apple",
      issuer: APPLE_ISSUER,
      authorizationEndpoint: "https://appleid.apple.com/auth/authorize",
      tokenEndpoint: "https://appleid.apple.com/auth/token",
      jwksUri: "https://appleid.apple.com/auth/keys",
      scope: "name email",
    },
    fields: [
      { key: "teamId", required: true, kind: "text" },
      { key: "keyId", required: true, kind: "text" },
      { key: "clientId", required: true, kind: "text" },
      { key: "secret", required: true, kind: "secret" },
      { key: "audiences", required: false, kind: "list" },
      { key: "nativeClientIds", required: false, kind: "list" },
      { key: "linkByVerifiedEmail", required: false, kind: "boolean" },
    ],
    outboundHosts: ["appleid.apple.com"],
  },
};

/** Config final de una fuente creada con preset: lo del cliente + lo fijo del proveedor (gana éste). */
export function applyPreset(
  preset: FederationProvider,
  input: ConfigObject,
): Record<string, unknown> {
  return { ...input, ...FEDERATION_PRESETS[preset].config };
}

/** `email_verified` llega como booleano (Google) o como texto "true" (Apple). */
export const claimIsTrue = (v: unknown): boolean => v === true || v === "true";

/** `hd` de Google: con dominios permitidos, el claim debe existir y coincidir (sin distinguir mayúsculas). */
export function hostedDomainAllowed(
  cfg: ConfigObject,
  payload: Readonly<Record<string, unknown>>,
): boolean {
  const allowed = cfgStrings(cfg, "allowedHostedDomains").map((d) => d.toLowerCase());
  if (allowed.length === 0) return true;
  const hd = payload.hd;
  return typeof hd === "string" && allowed.includes(hd.toLowerCase());
}

/** Client IDs nativos (iOS/Android) declarados por la fuente para el login nativo con `id_token`. */
export const nativeClientIdsOf = (cfg: ConfigObject): string[] =>
  cfgStrings(cfg, "nativeClientIds");

/** Audiencias aceptadas del id_token: el `clientId` y, opcionalmente, `audiences` (bundle ids). */
export function acceptedAudiences(cfg: ConfigObject): string[] {
  const clientId = cfgString(cfg, "clientId");
  return [...(clientId === undefined ? [] : [clientId]), ...cfgStrings(cfg, "audiences")];
}

const CONTROL = /[\u0000-\u001f\u007f]/g;

/**
 * Nombre del campo `user` del form_post de Apple (JSON con `name.firstName/lastName`). NO verificado:
 * se sanea (texto, sin control, 100 caracteres) y solo sirve para completar un nombre vacío.
 */
export function appleDisplayName(raw: string | undefined): string | undefined {
  if (raw === undefined || raw.length === 0 || raw.length > 4096) return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    const name = (parsed as { name?: unknown } | null)?.name;
    if (typeof name !== "object" || name === null) return undefined;
    const { firstName, lastName } = name as Record<string, unknown>;
    const parts = [firstName, lastName].filter((p): p is string => typeof p === "string");
    const text = parts.join(" ").replace(CONTROL, "").trim().slice(0, 100);
    return text === "" ? undefined : text;
  } catch {
    return undefined;
  }
}

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const AUDIENCE = /^[A-Za-z0-9._:-]{1,255}$/;
const MAX_LIST = 20;

/**
 * Problemas de las opciones de federación y de las variantes Google/Apple (razones cerradas: nombres
 * de campo, nunca valores). Lo usan la API de administración y el seed, con las mismas reglas.
 */
export function providerConfigProblems(config: ConfigObject, hasSecret: boolean): string[] {
  const problems: string[] = [];
  const listOf = (key: string, ok: (v: string) => boolean): void => {
    const v = config[key];
    if (v === undefined) return;
    if (
      !Array.isArray(v) ||
      v.length > MAX_LIST ||
      !v.every((x): x is string => typeof x === "string" && ok(x))
    ) {
      problems.push(`config.${key}`);
    }
  };
  listOf("allowedHostedDomains", (d) => HOSTNAME.test(d));
  listOf("audiences", (a) => AUDIENCE.test(a));
  // Client IDs de las apps móviles propias (iOS/Android) ante el IdP: son la `aud` aceptada del
  // `id_token` del login nativo. Sin lista, la fuente no sirve para el login nativo.
  listOf("nativeClientIds", (a) => AUDIENCE.test(a));
  const link = config.linkByVerifiedEmail;
  if (link !== undefined && typeof link !== "boolean") problems.push("config.linkByVerifiedEmail");
  if (config.provider === undefined) return problems;
  const provider = providerOf(config);
  if (provider === undefined) {
    problems.push("config.provider");
    return problems;
  }
  if (config.issuer !== (provider === "google" ? GOOGLE_ISSUER : APPLE_ISSUER)) {
    problems.push("config.issuer");
  }
  if (!hasSecret) problems.push("secret"); // client secret de Google o clave .p8 de Apple
  if (provider === "apple") {
    for (const key of ["teamId", "keyId"]) {
      if (cfgString(config, key) === undefined) problems.push(`config.${key}`);
    }
    if (config.allowedHostedDomains !== undefined) problems.push("config.allowedHostedDomains"); // `hd` es de Google Workspace
  } else if (config.audiences !== undefined) {
    problems.push("config.audiences"); // las audiencias extra son de Apple (bundle ids)
  }
  return problems;
}
