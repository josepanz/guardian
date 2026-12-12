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

/** Error HTTP genérico: solo el estado y el `traceId` de soporte, nunca el cuerpo. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly traceId?: string,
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

export class ConsoleApi {
  constructor(private readonly doFetch: FetchLike) {}

  async request(method: string, path: string, body?: unknown): Promise<Reply> {
    let res: Response;
    try {
      res = await this.doFetch(path, {
        method,
        headers: {
          Accept: "application/json",
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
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
      throw new ApiError(res.status, trace !== undefined && TRACE.test(trace) ? trace : undefined);
    }
    return { status: res.status, body: parsed };
  }

  /** GET y parseo; si la respuesta no cumple el esquema es un error 502 (la UI no adivina). */
  async get<T>(path: string, parse: Parser<T>): Promise<T> {
    const { body } = await this.request("GET", path);
    const value = parse(body);
    if (value === undefined) throw new ApiError(502);
    return value;
  }

  post(path: string, body: unknown = {}): Promise<Reply> {
    return this.request("POST", path, body);
  }

  put(path: string, body: unknown = {}): Promise<Reply> {
    return this.request("PUT", path, body);
  }

  patch(path: string, body: unknown): Promise<Reply> {
    return this.request("PATCH", path, body);
  }

  async delete(path: string): Promise<void> {
    await this.request("DELETE", path);
  }

  async logout(): Promise<void> {
    await this.request("POST", "/oauth2/logout");
  }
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
