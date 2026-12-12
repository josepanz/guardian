// Cliente saliente sobre `fetch`. Patrón: decorator de la request (estrategia de auth) más política
// de reintentos. Reintenta SOLO métodos idempotentes (GET, HEAD, OPTIONS, PUT, DELETE) ante error de
// red o 429/502/503/504, con backoff exponencial y jitter, respetando `Retry-After`. Cada intento
// vuelve a autenticar (GRS-1 firma con un nonce nuevo). Un 401 con credencial cacheada se reintenta
// UNA vez tras invalidarla (el servidor no procesó nada, es seguro incluso en POST).
import type { AuthStrategy, FetchFn } from "./types.js";

const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
const RETRY_STATUS = new Set([429, 502, 503, 504]);

export interface RetryOptions {
  /** Reintentos adicionales al primer intento (default 2). */
  readonly retries?: number;
  readonly baseDelayMs?: number;
  readonly maxDelayMs?: number;
  /** Fuente de jitter en [0,1) y espera inyectables (pruebas deterministas). */
  readonly random?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
}

export interface GuardianClientOptions {
  readonly baseUrl: string;
  readonly auth: AuthStrategy;
  readonly fetch?: FetchFn;
  readonly timeoutMs?: number;
  readonly retry?: RetryOptions;
  readonly allowInsecureHttp?: boolean;
}

/** Cualquier cuerpo que acepte `fetch`. */
export type RequestBody = NonNullable<RequestInit["body"]>;

export interface RequestOptions {
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  /** Cualquier cuerpo de `fetch`: string, bytes, `URLSearchParams`, `FormData`, `Blob`, stream. */
  readonly body?: RequestBody | null;
}

/** Serializa cualquier `BodyInit` a bytes exactos y deduce su content-type (multipart incluido). */
export async function materializeBody(
  body: RequestBody | null | undefined,
): Promise<{ bytes: Uint8Array; contentType: string | undefined }> {
  if (body === undefined || body === null)
    return { bytes: new Uint8Array(0), contentType: undefined };
  const probe = new Request("http://localhost/", {
    method: "POST",
    body,
    duplex: "half",
  });
  return {
    bytes: new Uint8Array(await probe.arrayBuffer()),
    contentType: probe.headers.get("content-type") ?? undefined,
  };
}

export class GuardianClient {
  readonly #base: URL;
  readonly #doFetch: FetchFn;

  constructor(private readonly o: GuardianClientOptions) {
    this.#base = new URL(o.baseUrl);
    if (
      this.#base.protocol !== "https:" &&
      !(o.allowInsecureHttp === true && this.#base.protocol === "http:")
    ) {
      throw new Error("INSECURE_BASE_URL");
    }
    this.#doFetch = o.fetch ?? ((u, i) => fetch(u, i));
  }

  async request(path: string, init: RequestOptions = {}): Promise<Response> {
    const url = new URL(path, this.#base);
    // Anti-SSRF: la ruta no puede cambiar el host del destino (p. ej. `//otro.example.com`).
    if (url.origin !== this.#base.origin) throw new Error("CROSS_ORIGIN_PATH");
    const method = (init.method ?? "GET").toUpperCase();
    const { bytes, contentType } = await materializeBody(init.body);
    const retries = IDEMPOTENT.has(method) ? (this.o.retry?.retries ?? 2) : 0;
    const sleep =
      this.o.retry?.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    let reauthenticated = false;

    for (let attempt = 0; ; attempt++) {
      const headers = new Headers(init.headers);
      if (contentType !== undefined && !headers.has("content-type")) {
        headers.set("content-type", contentType);
      }
      await this.o.auth.apply({ method, url, headers, body: bytes });
      let res: Response | undefined;
      let failure: unknown;
      try {
        res = await this.#doFetch(url.toString(), {
          method,
          headers,
          ...(bytes.length > 0 ? { body: bytes } : {}),
          redirect: "error",
          signal: AbortSignal.timeout(this.o.timeoutMs ?? 10_000),
        });
      } catch (e) {
        failure = e;
      }
      if (res?.status === 401 && !reauthenticated && this.o.auth.invalidate !== undefined) {
        reauthenticated = true;
        this.o.auth.invalidate();
        await res.body?.cancel();
        continue;
      }
      const retryable = res === undefined || RETRY_STATUS.has(res.status);
      if (!retryable || attempt >= retries) {
        if (res === undefined) throw new Error("REQUEST_FAILED", { cause: failure });
        return res;
      }
      await res?.body?.cancel();
      await sleep(this.#delay(attempt, res));
    }
  }

  #delay(attempt: number, res: Response | undefined): number {
    const r = this.o.retry;
    const max = r?.maxDelayMs ?? 5000;
    const retryAfter = Number(res?.headers.get("retry-after"));
    if (
      Number.isFinite(retryAfter) &&
      retryAfter >= 0 &&
      res?.headers.has("retry-after") === true
    ) {
      return Math.min(retryAfter * 1000, max);
    }
    const exp = (r?.baseDelayMs ?? 100) * 2 ** attempt;
    return Math.min(max, exp * (0.5 + (r?.random ?? Math.random)() / 2));
  }
}

export const createClient = (o: GuardianClientOptions): GuardianClient => new GuardianClient(o);
