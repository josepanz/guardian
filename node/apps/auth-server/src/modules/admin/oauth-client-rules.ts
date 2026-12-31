// Reglas de validación de un cliente OAuth registrado por API. Patrón: validador puro con razones
// cerradas — devuelve códigos estables (nunca el valor recibido), el servicio los traduce a 422.
//  - redirect URIs: coincidencia EXACTA con las registradas (el servidor no hace patrones), así que
//    acá se rechaza todo comodín; https en producción (http solo a loopback fuera de producción);
//    sin fragmento ni credenciales embebidas; absolutas;
//  - cliente `native` (RFC 8252): solo público con PKCE; redirects con esquema propio de dominio inverso,
//    loopback IP (puerto variable) o https; el esquema propio sin consentimiento exige `trustedFirstParty`
//    (ver `common/oauth/redirect-uri.ts`); los clientes `web` conservan EXACTAMENTE las reglas de antes;
//  - grants: allowlist cerrada (`implicit` y `password` están prohibidos y no existen acá);
//  - un cliente público no se autentica, así que no puede usar grants que lo exigen;
//  - el método de autenticación del token endpoint es el que registra el cliente y no cambia luego
//    (`gak1_api_key` solo lo crea el API Client unificado).
import {
  type ApplicationType,
  isPrivateSchemeUri,
  isValidNativeRedirectUri,
} from "../../common/oauth/redirect-uri";

export type { ApplicationType } from "../../common/oauth/redirect-uri";

export const GRANT_AUTHORIZATION_CODE = "authorization_code";
export const GRANT_REFRESH = "refresh_token";
export const GRANT_CLIENT_CREDENTIALS = "client_credentials";
export const GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const GRANT_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";
export const GRANT_APP_ATTESTATION = "urn:guardian:grant-type:app-attestation";

/** Grants que el servidor sabe atender. Ampliar acá exige el grant implementado en `grants/`. */
export const ALLOWED_GRANT_TYPES: readonly string[] = [
  GRANT_AUTHORIZATION_CODE,
  GRANT_REFRESH,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_TOKEN_EXCHANGE,
  GRANT_JWT_BEARER,
  GRANT_DEVICE_CODE,
  GRANT_APP_ATTESTATION,
];

/** Grants que requieren autenticar al cliente (no los puede usar uno público). */
const CONFIDENTIAL_ONLY: readonly string[] = [
  GRANT_CLIENT_CREDENTIALS,
  GRANT_TOKEN_EXCHANGE,
  GRANT_JWT_BEARER,
];

export const PUBLIC_AUTH_METHODS = ["none"] as const;
export const CONFIDENTIAL_AUTH_METHODS = [
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
] as const;
export const SECRET_AUTH_METHODS: readonly string[] = ["client_secret_basic", "client_secret_post"];

export const MAX_URIS = 20;
export const MAX_SCOPES = 50;
const MAX_URI_LENGTH = 2048;
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,100}$/; // RFC 6749 §3.3
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface ClientDraft {
  readonly type: "public" | "confidential";
  /** `web` (por defecto) o `native` (RFC 8252). Inmutable tras el alta. */
  readonly applicationType?: ApplicationType;
  readonly tokenEndpointAuthMethod: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly grantTypes: readonly string[];
  readonly scopes: readonly string[];
  readonly audiences: readonly string[];
  readonly accessTokenTtlSeconds: number;
  readonly refreshAbsoluteTtlSeconds: number;
  readonly refreshIdleTtlSeconds: number;
  readonly cookieSession: boolean;
  /** Pide consentimiento explícito; los nativos con esquema propio lo necesitan salvo `trustedFirstParty`. */
  readonly requireConsent?: boolean;
  /** Solo nativos: cliente propio de confianza (puede omitir el consentimiento). */
  readonly trustedFirstParty?: boolean;
  /** Perfil de firma de tokens propio del cliente; `null`/ausente = el del tenant. */
  readonly tokenProfile?: "classic" | "hybrid" | "pq" | null;
}

export interface ClientRuleContext {
  readonly isProduction: boolean;
  readonly accessTokenMaxTtlSeconds: number;
  /** Algoritmo de la clave clásica de firma (`hybrid` exige ES256). */
  readonly signingAlg?: string;
}

function parseAbsolute(raw: string): URL | undefined {
  if (raw.length === 0 || raw.length > MAX_URI_LENGTH || /[\s*\\]/.test(raw)) return undefined;
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

/** `https`, o `http` solo hacia loopback y fuera de producción. */
function schemeAllowed(url: URL, isProduction: boolean): boolean {
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && !isProduction && LOOPBACK.has(url.hostname);
}

/**
 * Redirect URI válida para registrar: absoluta, exacta (sin comodines), sin fragmento ni userinfo.
 * Para un cliente `native` rigen las reglas de RFC 8252 (esquema propio, loopback IP, https).
 */
export function isValidRedirectUri(
  raw: string,
  isProduction: boolean,
  applicationType: ApplicationType = "web",
): boolean {
  if (applicationType === "native") return isValidNativeRedirectUri(raw);
  const url = parseAbsolute(raw);
  return (
    url !== undefined &&
    schemeAllowed(url, isProduction) &&
    url.hash === "" &&
    url.username === "" &&
    url.password === "" &&
    !raw.includes("#")
  );
}

/** Origen exacto (`esquema://host[:puerto]`): sin path, query ni comodines. */
export function isValidOrigin(raw: string, isProduction: boolean): boolean {
  const url = parseAbsolute(raw);
  return (
    url !== undefined &&
    schemeAllowed(url, isProduction) &&
    url.origin === raw &&
    url.username === "" &&
    url.password === ""
  );
}

/** Audiencia: URI absoluta o identificador sin espacios ni comodines. */
export function isValidAudience(raw: string): boolean {
  return raw.length > 0 && raw.length <= MAX_URI_LENGTH && !/[\s*]/.test(raw);
}

const dup = (list: readonly string[]): boolean => new Set(list).size !== list.length;

/** Razones por las que el borrador no es válido (vacío = válido). Nombres de campo, nunca valores. */
export function clientProblems(d: ClientDraft, ctx: ClientRuleContext): string[] {
  const out: string[] = [];
  const app = d.applicationType ?? "web";
  const grants = d.grantTypes;
  if (app === "native") {
    // Un cliente nativo no guarda secretos (el binario se descompila): público, sin BFF, PKCE S256.
    if (d.type !== "public") out.push("applicationType.native.public");
    if (d.cookieSession) out.push("applicationType.native.cookieSession");
    if (
      d.requireConsent === false &&
      d.trustedFirstParty !== true &&
      [...d.redirectUris, ...d.postLogoutRedirectUris].some(isPrivateSchemeUri)
    ) {
      out.push("requireConsent.nativePrivateScheme");
    }
  } else if (d.trustedFirstParty === true) {
    out.push("trustedFirstParty.native");
  }
  if (grants.length === 0 || grants.some((g) => !ALLOWED_GRANT_TYPES.includes(g)) || dup(grants)) {
    out.push("grantTypes");
  }
  const methods: readonly string[] =
    d.type === "public" ? PUBLIC_AUTH_METHODS : CONFIDENTIAL_AUTH_METHODS;
  if (!methods.includes(d.tokenEndpointAuthMethod)) out.push("tokenEndpointAuthMethod");
  if (d.type === "public" && grants.some((g) => CONFIDENTIAL_ONLY.includes(g))) {
    out.push("grantTypes.public");
  }
  // La atestación solo existe para apps: el cliente tiene que ser nativo (y por eso público).
  if (grants.includes(GRANT_APP_ATTESTATION) && app !== "native") {
    out.push("grantTypes.appAttestation");
  }
  // `refresh_token` necesita un grant que termine en una sesión de usuario: authorization_code o device_code.
  if (
    grants.includes(GRANT_REFRESH) &&
    !grants.includes(GRANT_AUTHORIZATION_CODE) &&
    !grants.includes(GRANT_DEVICE_CODE)
  ) {
    out.push("grantTypes.refresh");
  }
  const usesRedirect = grants.includes(GRANT_AUTHORIZATION_CODE);
  if (usesRedirect && d.redirectUris.length === 0) out.push("redirectUris.required");
  if (!usesRedirect && d.redirectUris.length > 0) out.push("redirectUris.unused");
  const uris = (name: string, list: readonly string[], ok: (v: string) => boolean): void => {
    if (list.length > MAX_URIS || dup(list) || list.some((v) => !ok(v))) out.push(name);
  };
  uris("redirectUris", d.redirectUris, (v) => isValidRedirectUri(v, ctx.isProduction, app));
  uris("postLogoutRedirectUris", d.postLogoutRedirectUris, (v) =>
    isValidRedirectUri(v, ctx.isProduction, app),
  );
  uris("allowedOrigins", d.allowedOrigins, (v) => isValidOrigin(v, ctx.isProduction));
  uris("audiences", d.audiences, isValidAudience);
  if (d.scopes.length > MAX_SCOPES || dup(d.scopes) || d.scopes.some((s) => !SCOPE_TOKEN.test(s))) {
    out.push("scopes");
  }
  if (d.cookieSession && d.type !== "public") out.push("cookieSession");
  if (d.tokenProfile !== undefined && d.tokenProfile !== null && d.tokenProfile !== "classic") {
    // Un access token PQ no entra en la cookie BFF de 4 KB; `hybrid` firma ES256 con la clásica.
    if (d.cookieSession) out.push("tokenProfile.cookieSession");
    if (d.tokenProfile === "hybrid" && ctx.signingAlg !== undefined && ctx.signingAlg !== "ES256") {
      out.push("tokenProfile.hybrid");
    }
  }
  const maxAccess = Math.min(900, ctx.accessTokenMaxTtlSeconds);
  if (d.accessTokenTtlSeconds < 300 || d.accessTokenTtlSeconds > maxAccess) {
    out.push("accessTokenTtlSeconds");
  }
  if (d.refreshIdleTtlSeconds < 300 || d.refreshIdleTtlSeconds > d.refreshAbsoluteTtlSeconds) {
    out.push("refreshIdleTtlSeconds");
  }
  if (d.refreshAbsoluteTtlSeconds > 31_536_000) out.push("refreshAbsoluteTtlSeconds");
  return out;
}
