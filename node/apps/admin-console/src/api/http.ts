// Cliente HTTP de la consola sobre la sesión BFF. Patrón: facade tipada — recibe el `fetch` de
// `GuardianHttp` (`@josepanz/guardian-react`: cookies HttpOnly, CSRF automático y renovación contra
// el token endpoint), de modo que ningún token pasa por JavaScript. Traduce 401 con
// `insufficient_user_authentication` (RFC 9470) a `StepUpRequiredError`; el cuerpo de un error del
// servidor nunca se muestra, solo su estado.
import { isRecord, str, type Parser } from "./parse";

export type FetchLike = (path: string, init?: RequestInit) => Promise<Response>;

export interface StepUpChallenge {
  readonly acr?: string;
  readonly maxAge?: number;
}

/** El servidor exige una autenticación más fuerte o más reciente para esta operación. */
export class StepUpRequiredError extends Error {
  constructor(readonly challenge: StepUpChallenge) {
    super("STEP_UP_REQUIRED");
    this.name = "StepUpRequiredError";
  }
}

/**
 * Error HTTP genérico: el estado, el `traceId` de soporte y, en un 422, las razones de política (un
 * conjunto cerrado de códigos del servidor, p. ej. `CONTRAST:text-on-bg:palette.light`); nunca el
 * cuerpo ni texto libre.
 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly traceId?: string,
    readonly reasons: readonly string[] = [],
  ) {
    super(`HTTP ${String(status)}`);
    this.name = "ApiError";
  }
}

/** Lee `acr_values` y `max_age` del desafío `WWW-Authenticate` de RFC 9470. */
export function parseStepUp(header: string | null): StepUpChallenge | undefined {
  if (!header?.includes("insufficient_user_authentication")) return undefined;
  const acr = /acr_values="([^"]{1,256})"/.exec(header)?.[1];
  const maxAge = /max_age="(\d{1,6})"/.exec(header)?.[1];
  return {
    ...(acr === undefined ? {} : { acr }),
    ...(maxAge === undefined ? {} : { maxAge: Number(maxAge) }),
  };
}

export interface Reply {
  readonly status: number;
  readonly body: unknown;
}

const TRACE = /^[0-9a-f]{32}$/;
const REASON = /^[A-Za-z0-9_.:*-]{1,80}$/;
const MAX_REASONS = 20;

function reasonsOf(body: unknown): readonly string[] {
  const raw = isRecord(body) ? body.reasons : undefined;
  return Array.isArray(raw)
    ? raw.filter((r): r is string => typeof r === "string" && REASON.test(r)).slice(0, MAX_REASONS)
    : [];
}

export class ConsoleApi {
  constructor(private readonly doFetch: FetchLike) {}

  async request(
    method: string,
    path: string,
    body?: unknown,
    extra: Readonly<Record<string, string>> = {},
    signal?: AbortSignal,
  ): Promise<Reply> {
    let res: Response;
    try {
      res = await this.doFetch(path, {
        method,
        headers: {
          Accept: "application/json",
          ...extra,
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new ApiError(0);
    }
    if (res.status === 401) {
      const challenge = parseStepUp(res.headers.get("www-authenticate"));
      if (challenge !== undefined) throw new StepUpRequiredError(challenge);
    }
    let parsed: unknown = null;
    if (res.status !== 204) {
      try {
        parsed = await res.json();
      } catch {
        parsed = null;
      }
    }
    if (!res.ok) {
      const trace = isRecord(parsed) ? str(parsed.traceId) : undefined;
      throw new ApiError(
        res.status,
        trace !== undefined && TRACE.test(trace) ? trace : undefined,
        reasonsOf(parsed),
      );
    }
    return { status: res.status, body: parsed };
  }

  /** GET y parseo; si la respuesta no cumple el esquema es un error 502 (la UI no adivina). */
  async get<T>(path: string, parse: Parser<T>, signal?: AbortSignal): Promise<T> {
    const { body } = await this.request("GET", path, undefined, {}, signal);
    const value = parse(body);
    if (value === undefined) throw new ApiError(502);
    return value;
  }

  /** GET de un recurso de texto (p. ej. CSV): el cuerpo solo se devuelve si el estado es 2xx. */
  async getText(path: string): Promise<string> {
    let res: Response;
    try {
      res = await this.doFetch(path, { method: "GET", headers: { Accept: "text/csv" } });
    } catch {
      throw new ApiError(0);
    }
    if (!res.ok) throw new ApiError(res.status);
    return res.text();
  }

  post(path: string, body: unknown = {}): Promise<Reply> {
    return this.request("POST", path, body);
  }

  put(path: string, body: unknown = {}): Promise<Reply> {
    return this.request("PUT", path, body);
  }

  patch(
    path: string,
    body: unknown,
    headers: Readonly<Record<string, string>> = {},
  ): Promise<Reply> {
    return this.request("PATCH", path, body, headers);
  }

  async delete(path: string): Promise<void> {
    await this.request("DELETE", path);
  }

  async logout(): Promise<void> {
    await this.request("POST", "/oauth2/logout");
  }
}

/** Query string de un listado: cursor, `includeDeleted` y filtros; vacío si no hay nada. */
export function query(params: Readonly<Record<string, string | boolean | undefined>>): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === "" || value === false) continue;
    q.set(key, value === true ? "true" : value);
  }
  const text = q.toString();
  return text === "" ? "" : `?${text}`;
}

/** Ruta de un recurso del tenant (`id` público). */
export const tenantPath = (tenantId: string, rest: string): string =>
  `/v1/admin/tenants/${encodeURIComponent(tenantId)}${rest}`;

/** URL del login BFF del servidor; con `stepUp` pide `acr_values` y `max_age` (RFC 9470). */
export function bffLoginUrl(clientId: string, returnTo: string, stepUp?: StepUpChallenge): string {
  const q = new URLSearchParams({ client_id: clientId, return_to: returnTo });
  if (stepUp?.acr !== undefined) q.set("acr_values", stepUp.acr);
  if (stepUp?.maxAge !== undefined) q.set("max_age", String(stepUp.maxAge));
  return `/v1/bff/login?${q.toString()}`;
}
