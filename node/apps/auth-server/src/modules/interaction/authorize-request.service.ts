// Validación de solicitudes de autorización (`/oauth2/authorize` y PAR). Patrón: validador en dos
// etapas, como exige RFC 6749 §4.1.2.1 y RFC 9700:
//   1. cliente y `redirect_uri` (coincidencia EXACTA con los registrados): si fallan NO se
//      redirige jamás (se responde 400), para no convertir al servidor en un open redirector;
//   2. el resto (response_type, PKCE S256 obligatorio, scope, audiencia): errores que se
//      devuelven al `redirect_uri` ya validado, con `state` e `iss` (RFC 9207).
import { parseAcrValues } from "../mfa/acr";
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { isValidPkceChallenge } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { redirectUriMatches } from "../../common/oauth/redirect-uri";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import type { OAuthParams } from "../oauth/params";
import { resolveAudience, resolveScope } from "../oauth/resolve";

/** Parámetros ya validados; es lo que se guarda en la interacción y en el código. */
export interface AuthorizeParams {
  readonly redirectUri: string;
  readonly scope: string;
  readonly state: string | null;
  readonly nonce: string | null;
  readonly codeChallenge: string;
  readonly audience: string | null;
  readonly dpopJkt: string | null;
  /** `prompt` de OIDC Core §3.1.2.1 (`none`, `login`, `consent`, `select_account`). */
  readonly prompt: readonly string[];
  /** `max_age` en segundos (OIDC Core §3.1.2.1); `null` si no se pidió. */
  readonly maxAge: number | null;
  /** `acr_values` pedidos (RFC 9470), en orden de preferencia; vacío si no se pidió. */
  readonly acrValues: readonly string[];
  /**
   * Primer idioma soportado de `ui_locales` (OIDC Core §3.1.2.1; lista cerrada es/en/pt) para que
   * login-ui arranque en ese idioma. `null`/ausente si no se pidió o ninguno está soportado.
   */
  readonly uiLocale?: UiLocale | null;
  /**
   * Autorización de dispositivo (RFC 8628) a la que sirve esta interacción: al completarla no se emite
   * un código sino que se aprueba esa autorización. `null`/ausente en un `/authorize` normal.
   */
  readonly deviceId?: string | null;
  /**
   * La interacción nació en la API de login nativo (`/v1/native/login`): no hay navegador, ni SSO,
   * ni pantalla de consentimiento. Solo la fija el servidor; nunca viene de la request.
   */
  readonly native?: boolean;
}

/** Idiomas que login-ui sabe mostrar (lista cerrada; debe coincidir con `LANGS` de login-ui). */
export const UI_LOCALES = ["es", "en", "pt"] as const;
export type UiLocale = (typeof UI_LOCALES)[number];

/**
 * Primer idioma soportado de `ui_locales` (lista separada por espacios, preferencia descendente):
 * compara la parte primaria de cada etiqueta BCP 47 (`pt-BR` -> `pt`). `null` si ninguno sirve.
 */
export function parseUiLocale(raw: string | undefined): UiLocale | null {
  if (raw === undefined || raw.length > 256) return null;
  for (const tag of raw.split(/\s+/)) {
    const primary = tag.toLowerCase().split(/[-_]/)[0];
    const found = UI_LOCALES.find((l) => l === primary);
    if (found !== undefined) return found;
  }
  return null;
}

const PROMPTS = new Set(["none", "login", "consent", "select_account"]);

/** `prompt` válido: valores conocidos y `none` nunca combinado con otro. */
export function parsePrompt(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return [];
  const values = [...new Set(raw.split(" ").filter((p) => p !== ""))];
  if (!values.every((p) => PROMPTS.has(p))) return undefined;
  return values.includes("none") && values.length > 1 ? undefined : values;
}

/** `max_age` entero no negativo (sin signos ni decimales); `undefined` si es inválido. */
export function parseMaxAge(raw: string | undefined): number | null | undefined {
  if (raw === undefined) return null;
  return /^[0-9]{1,9}$/.test(raw) ? Number(raw) : undefined;
}

const strOrNull = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** Lee parámetros guardados (JSON de la base) con narrowing; algo corrupto es un error interno. */
export function readAuthorizeParams(json: unknown): AuthorizeParams {
  if (typeof json !== "object" || json === null || Array.isArray(json)) {
    throw new Error("STORED_PARAMS_INVALID");
  }
  const j = json as Readonly<Record<string, unknown>>;
  const redirectUri = strOrNull(j.redirectUri);
  const scope = strOrNull(j.scope);
  const codeChallenge = strOrNull(j.codeChallenge);
  if (redirectUri === null || scope === null || codeChallenge === null) {
    throw new Error("STORED_PARAMS_INVALID");
  }
  return {
    redirectUri,
    scope,
    state: strOrNull(j.state),
    nonce: strOrNull(j.nonce),
    codeChallenge,
    audience: strOrNull(j.audience),
    dpopJkt: strOrNull(j.dpopJkt),
    prompt: Array.isArray(j.prompt)
      ? (j.prompt as unknown[]).filter((p): p is string => typeof p === "string")
      : [],
    maxAge: typeof j.maxAge === "number" ? j.maxAge : null,
    acrValues: Array.isArray(j.acrValues)
      ? (j.acrValues as unknown[]).filter((v): v is string => typeof v === "string")
      : [],
    uiLocale: parseUiLocale(strOrNull(j.uiLocale) ?? undefined),
    deviceId: strOrNull(j.deviceId),
    native: j.native === true,
  };
}

/** Error que SÍ se devuelve por redirección al `redirect_uri` validado. */
export class AuthorizeRedirectError extends Error {
  constructor(
    readonly redirectUri: string,
    readonly state: string | null,
    readonly code: string,
  ) {
    super(code);
    this.name = "AuthorizeRedirectError";
  }
}

const RESPONSE_ERRORS = new Set(["token", "id_token", "token id_token", "none"]);

@Injectable()
export class AuthorizeRequestService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
  ) {}

  /** Cliente activo por `client_id`; ausente o inactivo es 400 sin redirección. */
  async loadClient(clientId: string | undefined): Promise<Client> {
    const client =
      clientId === undefined
        ? null
        : await this.prisma.client.findFirst({ where: { clientId, deletedAt: null } });
    if (client?.status !== "active") {
      throw new OAuthError("invalid_request", { reason: "CLIENT_UNKNOWN" });
    }
    return client;
  }

  /**
   * Coincidencia exacta (salvo el puerto del loopback IP de un cliente nativo, RFC 8252 §7.3); sin
   * `redirect_uri` solo vale si hay exactamente uno registrado.
   */
  resolveRedirectUri(client: Client, requested: string | undefined): string {
    const only = client.redirectUris.length === 1 ? client.redirectUris[0] : undefined;
    const uri = requested ?? only;
    if (
      uri === undefined ||
      !redirectUriMatches(client.applicationType, client.redirectUris, uri)
    ) {
      throw new OAuthError("invalid_request", { reason: "REDIRECT_URI_NOT_REGISTERED" });
    }
    return uri;
  }

  validate(client: Client, params: OAuthParams): AuthorizeParams {
    const redirectUri = this.resolveRedirectUri(client, params.get("redirect_uri"));
    const state = params.get("state") ?? null;
    const fail = (code: string): never => {
      throw new AuthorizeRedirectError(redirectUri, state, code);
    };
    const responseType = params.get("response_type");
    if (responseType !== "code") {
      return fail(
        responseType !== undefined && RESPONSE_ERRORS.has(responseType)
          ? "unsupported_response_type"
          : "invalid_request",
      );
    }
    if (!client.grantTypes.includes("authorization_code")) return fail("unauthorized_client");
    // PKCE S256 obligatorio (RFC 7636 / OAuth 2.1): sin challenge o con `plain` se rechaza.
    const challenge = params.get("code_challenge");
    if (challenge === undefined || params.get("code_challenge_method") !== "S256") {
      return fail("invalid_request");
    }
    if (!isValidPkceChallenge(challenge)) return fail("invalid_request");
    const prompt = parsePrompt(params.get("prompt"));
    const maxAge = parseMaxAge(params.get("max_age"));
    if (prompt === undefined || maxAge === undefined) return fail("invalid_request");
    let scope: string;
    let audience: string[];
    try {
      scope = resolveScope(params.get("scope"), client.scopes);
      audience = resolveAudience(client, params);
    } catch (e) {
      return fail(e instanceof OAuthError ? e.oauthCode : "invalid_request");
    }
    const jkt = params.get("dpop_jkt");
    if (jkt !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(jkt)) return fail("invalid_request");
    return {
      redirectUri,
      scope,
      state,
      nonce: params.get("nonce") ?? null,
      codeChallenge: challenge,
      audience: params.has("resource") || params.has("audience") ? (audience[0] ?? null) : null,
      dpopJkt: jkt ?? null,
      prompt,
      maxAge,
      acrValues: parseAcrValues(params.get("acr_values")),
      uiLocale: parseUiLocale(params.get("ui_locales")),
    };
  }

  /** URL de redirección al cliente con parámetros de respuesta; incluye siempre `iss` (RFC 9207). */
  redirectTo(redirectUri: string, state: string | null, extra: Readonly<Record<string, string>>) {
    const url = new URL(redirectUri);
    for (const [k, v] of Object.entries(extra)) url.searchParams.set(k, v);
    if (state !== null) url.searchParams.set("state", state);
    url.searchParams.set("iss", this.config.issuer);
    return url.toString();
  }
}
