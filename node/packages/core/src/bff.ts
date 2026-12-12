// Helper BFF (backend-for-frontend) neutral al framework: sesión por cookies HttpOnly sobre el
// auth-server. Patrón: facade — `BffSession` recibe una request y devuelve una respuesta neutra
// (`status`, cabeceras, cuerpo) que los adapters de NestJS y Express traducen a su framework, de
// modo que la lógica (cookies `__Host-`/`__Secure-`, CSRF de doble envío, Origin, refresh contra el
// token endpoint) vive una sola vez. Es lo que espera `guardian-react`:
//   GET  /v1/session          identidad de la sesión (valida el access token con `/userinfo`)
//   GET  /v1/session/csrf     token CSRF ligado a la sesión (`sid`)
//   POST /v1/session/refresh  grant `refresh_token` contra el token endpoint; rota las cookies
//   POST /v1/session/logout   revoca el refresh token y borra las cookies
// Fallo cerrado: sin cookie, token inválido, Origin o CSRF inválidos = 401/403; auth-server caído = 503
// sin tocar las cookies. Nunca se loguea ni se devuelve un token.
import { AccessError } from "./access/errors.js";
import { b64uDecode } from "./bytes.js";
import { serializeCookie } from "./cookies.js";
import { checkOrigin, issueCsrfToken, verifyCsrfToken } from "./csrf.js";
import { GuardianError } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type JsonResponse,
  type HeadersInput,
  type HttpOptions,
} from "./access/http.js";

const ACCESS_COOKIE = "__Host-gdn_at";
const REFRESH_COOKIE = "__Secure-gdn_rt";
const DEFAULT_REFRESH_TTL = 30 * 24 * 3600;
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

export interface BffOptions extends HttpOptions {
  /** Base del auth-server (`https://auth.example.com`): `/oauth2/token`, `/oauth2/revoke`, `/userinfo`. */
  readonly authServerUrl: string;
  /** Autenticación del cliente BFF en el token endpoint (p. ej. `Authorization: Basic ...`). */
  readonly clientAuth: HeadersInput;
  /** Orígenes del front permitidos para las escrituras (comparación exacta). */
  readonly allowedOrigins: readonly string[];
  readonly csrf: {
    readonly ring: KeyDeriver;
    /** Versión `active` con la que se emiten los tokens CSRF. */
    readonly version: number;
    /** Versiones aceptadas al verificar (default: solo `version`). */
    readonly versions?: readonly number[];
  };
  /** Path de la cookie de refresh: la ruta del refresh del BFF (default `/v1/session`). */
  readonly refreshCookiePath?: string;
  /** Vida de la cookie de refresh si el token endpoint no informa otra (default 30 días). */
  readonly refreshTtlSeconds?: number;
  /** Claim con los permisos `recurso:acción` del access token (default `permissions`). */
  readonly permissionsClaim?: string;
  readonly sameSite?: "Strict" | "Lax";
}

/** Request neutra: `headers` en minúscula, como los expone Node. */
export interface BffRequest {
  readonly method: string;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
}

export interface BffResponse {
  readonly status: number;
  readonly setCookie: readonly string[];
  readonly body?: Record<string, unknown>;
}

/** Tokens que entrega el token endpoint tras un login o un refresh. */
export interface BffTokens {
  readonly accessToken: string;
  readonly expiresIn: number;
  readonly refreshToken?: string | undefined;
  readonly refreshExpiresIn?: number | undefined;
}

const header = (r: BffRequest, name: string): string | undefined => {
  const v = r.headers[name];
  return typeof v === "string" ? v : undefined;
};

function cookieOf(r: BffRequest, name: string): string | undefined {
  const raw = header(r, "cookie");
  if (raw === undefined) return undefined;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

/** Payload de un JWT YA aceptado por el auth-server (no se verifica la firma acá). */
function payloadOf(token: string): Record<string, unknown> {
  const mid = token.split(".")[1];
  if (mid === undefined) return {};
  try {
    const body: unknown = JSON.parse(b64uDecode(mid).toString("utf8"));
    return isRecord(body) ? body : {};
  } catch {
    return {};
  }
}

export class BffSession {
  readonly #base: string;
  readonly #versions: readonly number[];

  constructor(private readonly o: BffOptions) {
    assertSecureUrl(o.authServerUrl, o.allowInsecureHttp);
    let end = o.authServerUrl.length;
    while (end > 0 && o.authServerUrl.charCodeAt(end - 1) === 0x2f) end--;
    this.#base = o.authServerUrl.slice(0, end);
    this.#versions = o.csrf.versions ?? [o.csrf.version];
  }

  /** `Set-Cookie` de una sesión recién establecida (callback del login o refresh). */
  establish(t: BffTokens): string[] {
    const cookies = [
      serializeCookie({
        kind: "access",
        value: t.accessToken,
        maxAge: t.expiresIn,
        ...(this.o.sameSite === undefined ? {} : { sameSite: this.o.sameSite }),
      }),
    ];
    if (t.refreshToken !== undefined) {
      cookies.push(
        serializeCookie({
          kind: "refresh",
          value: t.refreshToken,
          maxAge: t.refreshExpiresIn ?? this.o.refreshTtlSeconds ?? DEFAULT_REFRESH_TTL,
          path: this.o.refreshCookiePath ?? "/v1/session",
          ...(this.o.sameSite === undefined ? {} : { sameSite: this.o.sameSite }),
        }),
      );
    }
    return cookies;
  }

  /** `Set-Cookie` que borran la sesión. */
  clear(): string[] {
    return [
      serializeCookie({ kind: "access", value: "", maxAge: 0 }),
      serializeCookie({
        kind: "refresh",
        value: "",
        maxAge: 0,
        path: this.o.refreshCookiePath ?? "/v1/session",
      }),
    ];
  }

  #unauthorized(clear = false): BffResponse {
    return {
      status: 401,
      setCookie: clear ? this.clear() : [],
      body: { error: "unauthorized" },
    };
  }

  /** Origin (y `Sec-Fetch-Site`) de una escritura; `undefined` si pasa. */
  #origin(r: BffRequest): BffResponse | undefined {
    try {
      checkOrigin({
        origin: header(r, "origin"),
        allowedOrigins: this.o.allowedOrigins,
        secFetchSite: header(r, "sec-fetch-site"),
      });
      return undefined;
    } catch (e) {
      if (e instanceof GuardianError)
        return { status: 403, setCookie: [], body: { error: "forbidden" } };
      throw e;
    }
  }

  /** `GET /v1/session`: la identidad de la sesión, validada contra `/userinfo`. */
  async session(r: BffRequest): Promise<BffResponse> {
    const token = cookieOf(r, ACCESS_COOKIE);
    if (token === undefined) return this.#unauthorized();
    const res = await this.#call(`${this.#base}/userinfo`, {
      method: "GET",
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
    });
    if (res.status !== 200 || !isRecord(res.body) || typeof res.body.sub !== "string") {
      return this.#unauthorized();
    }
    const perms = payloadOf(token)[this.o.permissionsClaim ?? "permissions"];
    return {
      status: 200,
      setCookie: [],
      body: {
        ...res.body,
        subject: res.body.sub,
        permissions: Array.isArray(perms)
          ? perms.filter((p): p is string => typeof p === "string")
          : [],
      },
    };
  }

  /** `GET /v1/session/csrf`: token ligado al `sid` de la sesión. */
  async csrf(r: BffRequest): Promise<BffResponse> {
    const token = cookieOf(r, ACCESS_COOKIE);
    const session = await this.session(r);
    const sid = token === undefined ? undefined : payloadOf(token).sid;
    if (session.status !== 200 || typeof sid !== "string" || sid === "")
      return this.#unauthorized();
    return {
      status: 200,
      setCookie: [],
      body: { csrfToken: issueCsrfToken(this.o.csrf.ring, this.o.csrf.version, sid) },
    };
  }

  /** `POST /v1/session/refresh`: Origin, grant `refresh_token` y rotación de las cookies. */
  async refresh(r: BffRequest): Promise<BffResponse> {
    const denied = this.#origin(r);
    if (denied !== undefined) return denied;
    const refresh = cookieOf(r, REFRESH_COOKIE);
    if (refresh === undefined) return this.#unauthorized();
    const res = await this.#call(`${this.#base}/oauth2/token`, {
      method: "POST",
      headers: {
        ...(await resolveHeaders(this.o.clientAuth)),
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refresh }).toString(),
    });
    const b = res.body;
    if (
      res.status !== 200 ||
      !isRecord(b) ||
      typeof b.access_token !== "string" ||
      typeof b.expires_in !== "number" ||
      !Number.isSafeInteger(b.expires_in) ||
      b.expires_in <= 0
    ) {
      // El token endpoint rechazó el refresh (vencido, reusado, revocado): la sesión terminó.
      return this.#unauthorized(true);
    }
    const setCookie = this.establish({
      accessToken: b.access_token,
      expiresIn: b.expires_in,
      refreshToken: typeof b.refresh_token === "string" ? b.refresh_token : refresh,
      refreshExpiresIn:
        typeof b.refresh_expires_in === "number" && Number.isSafeInteger(b.refresh_expires_in)
          ? b.refresh_expires_in
          : undefined,
    });
    return { status: 204, setCookie };
  }

  /** `POST /v1/session/logout`: Origin, CSRF (si hay sesión), revocación del refresh y cookies. */
  async logout(r: BffRequest): Promise<BffResponse> {
    const denied = this.#origin(r);
    if (denied !== undefined) return denied;
    const access = cookieOf(r, ACCESS_COOKIE);
    const sid = access === undefined ? undefined : payloadOf(access).sid;
    if (typeof sid === "string" && sid !== "") {
      const csrf = header(r, "x-csrf-token");
      try {
        if (csrf === undefined) throw new GuardianError("INVALID_CSRF");
        verifyCsrfToken(this.o.csrf.ring, this.#versions, csrf, sid);
      } catch (e) {
        if (e instanceof GuardianError)
          return { status: 403, setCookie: [], body: { error: "forbidden" } };
        throw e;
      }
    }
    const refresh = cookieOf(r, REFRESH_COOKIE);
    if (refresh !== undefined) {
      // Revocación best-effort (RFC 7009): igual se borran las cookies del navegador.
      await this.#call(`${this.#base}/oauth2/revoke`, {
        method: "POST",
        headers: {
          ...(await resolveHeaders(this.o.clientAuth)),
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ token: refresh, token_type_hint: "refresh_token" }).toString(),
      }).catch(() => undefined);
    }
    return { status: 204, setCookie: this.clear() };
  }

  /**
   * Despacha por método y ruta relativa (`/`, `/csrf`, `/refresh`, `/logout`). Un auth-server caído
   * es 503 (las cookies no se tocan: la sesión puede seguir vigente).
   */
  async handle(r: BffRequest, route: string): Promise<BffResponse> {
    try {
      return await this.#dispatch(r, route);
    } catch (e) {
      if (e instanceof AccessError) {
        return { status: 503, setCookie: [], body: { error: "unavailable" } };
      }
      throw e;
    }
  }

  #dispatch(r: BffRequest, route: string): Promise<BffResponse> {
    const write = !SAFE.has(r.method.toUpperCase());
    switch (route) {
      case "":
      case "/":
        return write ? Promise.resolve(this.#notFound()) : this.session(r);
      case "/csrf":
        return write ? Promise.resolve(this.#notFound()) : this.csrf(r);
      case "/refresh":
        return write ? this.refresh(r) : Promise.resolve(this.#notFound());
      case "/logout":
        return write ? this.logout(r) : Promise.resolve(this.#notFound());
      default:
        return Promise.resolve(this.#notFound());
    }
  }

  #notFound(): BffResponse {
    return { status: 404, setCookie: [], body: { error: "not_found" } };
  }

  /** Llamada al auth-server; un fallo de red o 5xx es 503 al navegador (cookies intactas). */
  #call(url: string, init: RequestInit): Promise<JsonResponse> {
    return requestJson(url, init, this.o, "AUTH_SERVER_UNAVAILABLE");
  }
}
