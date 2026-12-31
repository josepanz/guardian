// Estrategias de autenticación saliente: none, basic, apiKey, bearer, clientCredentials, grs1 y
// composite. Patrón: strategy. Las credenciales nunca se loguean ni salen en errores.
import { signRequest, type GrsSignKey } from "@josepanz/guardian-core";
import type { AuthStrategy, FetchFn, OutgoingRequest } from "./types.js";

export const none = (): AuthStrategy => ({ name: "none", apply: () => Promise.resolve() });

export function basic(clientId: string, secret: string): AuthStrategy {
  if (clientId === "" || clientId.includes(":") || secret === "") throw new Error("INVALID_BASIC");
  const value = `Basic ${Buffer.from(`${clientId}:${secret}`, "utf8").toString("base64")}`;
  return {
    name: "basic",
    apply: (req) => {
      req.headers.set("authorization", value);
      return Promise.resolve();
    },
  };
}

export function apiKey(key: string, header = "x-api-key"): AuthStrategy {
  if (key === "") throw new Error("INVALID_API_KEY");
  return {
    name: "apiKey",
    apply: (req) => {
      req.headers.set(header, key);
      return Promise.resolve();
    },
  };
}

/** Token fijo o proveedor (p. ej. un token leído de un gestor de secretos). */
export function bearer(token: string | (() => string | Promise<string>)): AuthStrategy {
  return {
    name: "bearer",
    apply: async (req) => {
      const value = typeof token === "function" ? await token() : token;
      if (value === "") throw new Error("EMPTY_TOKEN");
      req.headers.set("authorization", `Bearer ${value}`);
    },
  };
}

export interface ClientCredentialsOptions {
  readonly tokenUrl: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly scope?: string;
  readonly audience?: string;
  /** Cómo viaja la credencial al token endpoint (default `basic`). */
  readonly authMethod?: "basic" | "post";
  /** Se renueva este tiempo ANTES de vencer (default 30 s). */
  readonly refreshSkewSeconds?: number;
  readonly fetch?: FetchFn;
  readonly timeoutMs?: number;
  readonly allowInsecureHttp?: boolean;
  /** Reloj en segundos Unix (pruebas). */
  readonly now?: () => number;
}

interface CachedToken {
  readonly value: string;
  /** Segundos Unix en los que se considera vencido (ya descontado el margen). */
  readonly refreshAt: number;
}

/** OAuth `client_credentials` con caché, refresh antes de vencer y single-flight. */
export function clientCredentials(o: ClientCredentialsOptions): AuthStrategy {
  const url = new URL(o.tokenUrl);
  if (url.protocol !== "https:" && !(o.allowInsecureHttp === true && url.protocol === "http:")) {
    throw new Error("INSECURE_TOKEN_URL");
  }
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const skew = o.refreshSkewSeconds ?? 30;
  const doFetch: FetchFn = o.fetch ?? ((u, i) => fetch(u, i));
  let cached: CachedToken | undefined;
  let inflight: Promise<CachedToken> | undefined;

  async function fetchToken(): Promise<CachedToken> {
    const form = new URLSearchParams({ grant_type: "client_credentials" });
    if (o.scope !== undefined) form.set("scope", o.scope);
    if (o.audience !== undefined) form.set("audience", o.audience);
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    };
    if ((o.authMethod ?? "basic") === "basic") {
      const id = encodeURIComponent(o.clientId);
      const secret = encodeURIComponent(o.clientSecret);
      headers.authorization = `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;
    } else {
      form.set("client_id", o.clientId);
      form.set("client_secret", o.clientSecret);
    }
    let res: Response;
    try {
      res = await doFetch(o.tokenUrl, {
        method: "POST",
        headers,
        body: form.toString(),
        redirect: "error",
        signal: AbortSignal.timeout(o.timeoutMs ?? 5000),
      });
    } catch (cause) {
      throw new Error("TOKEN_ENDPOINT_UNREACHABLE", { cause });
    }
    const body: unknown = res.ok ? await res.json().catch(() => undefined) : undefined;
    if (typeof body !== "object" || body === null) throw new Error("TOKEN_REQUEST_FAILED");
    const {
      access_token: token,
      expires_in: expiresIn,
      token_type: type,
    } = body as Record<string, unknown>;
    if (
      typeof token !== "string" ||
      token === "" ||
      typeof expiresIn !== "number" ||
      !(expiresIn > 0) ||
      (typeof type === "string" && type.toLowerCase() !== "bearer")
    ) {
      throw new Error("TOKEN_RESPONSE_INVALID");
    }
    return { value: token, refreshAt: now() + expiresIn - skew };
  }

  async function current(): Promise<CachedToken> {
    if (cached !== undefined && now() < cached.refreshAt) return cached;
    // single-flight: N llamadas concurrentes comparten UNA petición al token endpoint
    inflight ??= fetchToken()
      .then((t) => {
        cached = t;
        return t;
      })
      .finally(() => {
        inflight = undefined;
      });
    return inflight;
  }

  return {
    name: "clientCredentials",
    apply: async (req) => {
      req.headers.set("authorization", `Bearer ${(await current()).value}`);
    },
    invalidate: () => {
      cached = undefined;
    },
  };
}

export interface Grs1Options {
  readonly kid: string;
  readonly key: GrsSignKey;
  /** Cabeceras firmadas (default `host` y, si hay cuerpo, `content-type`). */
  readonly signedHeaders?: readonly string[];
  readonly now?: () => number;
}

/** GRS-1: firma método, target, cabeceras y hash del cuerpo crudo (cualquier content-type). */
export function grs1(o: Grs1Options): AuthStrategy {
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  return {
    name: "grs1",
    apply: (req) => {
      const signed = o.signedHeaders ?? [
        "host",
        ...(req.headers.has("content-type") ? ["content-type"] : []),
      ];
      req.headers.set("host", req.url.host);
      const result = signRequest({
        kid: o.kid,
        key: o.key,
        ts: now(),
        signedHeaders: signed,
        request: {
          method: req.method,
          target: `${req.url.pathname}${req.url.search}`,
          headers: signed.map((n) => [n, req.headers.get(n) ?? ""] as const),
          body: req.body,
        },
      });
      req.headers.set("authorization", result.authorization);
      return Promise.resolve();
    },
  };
}

const HEADERS_OF: Record<string, string[]> = {
  basic: ["authorization"],
  bearer: ["authorization"],
  clientCredentials: ["authorization"],
  appAttestation: ["authorization"],
  grs1: ["authorization"],
  apiKey: ["x-api-key"],
};

/** Combina estrategias (p. ej. `apiKey` + `grs1`); dos que escriban `authorization` es un error. */
export function composite(...strategies: readonly [AuthStrategy, ...AuthStrategy[]]): AuthStrategy {
  const seen = new Set<string>();
  for (const s of strategies) {
    for (const h of HEADERS_OF[s.name] ?? []) {
      if (h === "authorization" && seen.has(h)) throw new Error("CONFLICTING_AUTH_STRATEGIES");
      seen.add(h);
    }
  }
  return {
    name: `composite(${strategies.map((s) => s.name).join("+")})`,
    apply: async (req: OutgoingRequest) => {
      for (const s of strategies) await s.apply(req);
    },
    invalidate: () => {
      for (const s of strategies) s.invalidate?.();
    },
  };
}
