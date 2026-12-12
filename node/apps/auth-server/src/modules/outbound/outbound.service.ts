// Salida HTTP a terceros (IdP, verificadores remotos, HIBP). Patrón: gateway con política única —
// allowlist de hosts (anti-SSRF, regla API7), https obligatorio en producción, SIN redirecciones,
// timeout explícito, tope de tamaño de respuesta y circuit breaker por destino (API10). Sin
// allowlist configurada no sale nada (fallo cerrado). Los errores llevan un código estable;
// nunca el texto del tercero.
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { CircuitBreaker } from "./circuit-breaker";

export type OutboundErrorCode =
  "HOST_NOT_ALLOWED" | "INSECURE_URL" | "CIRCUIT_OPEN" | "TIMEOUT" | "NETWORK" | "TOO_LARGE";

export class OutboundError extends Error {
  constructor(readonly code: OutboundErrorCode) {
    super(code);
    this.name = "OutboundError";
  }
}

export interface OutboundResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly body: Uint8Array;
}

export interface OutboundRequest {
  readonly method?: "GET" | "POST";
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  /** Destinos fuera de la allowlist de `OUTBOUND_ALLOWED_HOSTS` (solo para URLs fijas de config). */
  readonly skipAllowlist?: boolean;
}

@Injectable()
export class OutboundService {
  private readonly breakers = new Map<string, CircuitBreaker>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly clock: ClockService,
  ) {}

  /** `host:puerto` normalizado de una URL (o de `host:puerto` ya armado). */
  static destinationOf(url: URL): string {
    return url.host.toLowerCase();
  }

  /** Lanza si el destino (`host` o `host:puerto`) no está en la allowlist. */
  assertHostAllowed(hostPort: string): void {
    const wanted = hostPort.toLowerCase();
    const bare = wanted.replace(/:\d+$/, "");
    const allowed = this.config.outbound.allowedHosts;
    if (!allowed.includes(wanted) && !allowed.includes(bare)) {
      throw new OutboundError("HOST_NOT_ALLOWED");
    }
  }

  private breakerFor(destination: string): CircuitBreaker {
    let breaker = this.breakers.get(destination);
    if (breaker === undefined) {
      breaker = new CircuitBreaker(
        this.config.outbound.breakerFailures,
        this.config.outbound.breakerCooldownSeconds * 1000,
      );
      this.breakers.set(destination, breaker);
    }
    return breaker;
  }

  /**
   * Ejecuta `call` bajo el circuit breaker del destino (para protocolos que no son HTTP, como
   * LDAP). Un lanzamiento cuenta como fallo; un retorno, como éxito.
   */
  async guarded<T>(destination: string, call: () => Promise<T>): Promise<T> {
    const breaker = this.breakerFor(destination);
    const now = this.clock.nowDate().getTime();
    if (!breaker.tryAcquire(now)) throw new OutboundError("CIRCUIT_OPEN");
    try {
      const result = await call();
      breaker.recordSuccess();
      return result;
    } catch (e) {
      breaker.recordFailure(this.clock.nowDate().getTime());
      throw e;
    }
  }

  async request(rawUrl: string, req: OutboundRequest = {}): Promise<OutboundResponse> {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      throw new OutboundError("INSECURE_URL");
    }
    const secure = url.protocol === "https:";
    if (!secure && (this.config.isProduction || url.protocol !== "http:")) {
      throw new OutboundError("INSECURE_URL");
    }
    if (req.skipAllowlist !== true) this.assertHostAllowed(OutboundService.destinationOf(url));
    return this.guarded(OutboundService.destinationOf(url), () => this.send(url, req));
  }

  private async send(url: URL, req: OutboundRequest): Promise<OutboundResponse> {
    const { timeoutMs, maxResponseBytes } = this.config.outbound;
    let res: Response;
    try {
      res = await fetch(url, {
        method: req.method ?? "GET",
        ...(req.headers === undefined ? {} : { headers: { ...req.headers } }),
        ...(req.body === undefined ? {} : { body: req.body }),
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (e) {
      const timedOut = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
      throw new OutboundError(timedOut ? "TIMEOUT" : "NETWORK");
    }
    if (res.status >= 500) {
      await res.body?.cancel();
      throw new OutboundError("NETWORK");
    }
    let body: Buffer;
    try {
      body = await readCapped(res.body, maxResponseBytes);
    } catch (e) {
      throw e instanceof OutboundError ? e : new OutboundError("NETWORK");
    }
    return { status: res.status, headers: res.headers, body };
  }
}

function isAsyncIterable(v: unknown): v is AsyncIterable<unknown> {
  return typeof v === "object" && v !== null && Symbol.asyncIterator in v;
}

/** Lee el cuerpo por trozos y aborta al pasar el tope (no se confía en `Content-Length`). */
async function readCapped(stream: unknown, maxBytes: number): Promise<Buffer> {
  if (stream === null || stream === undefined) return Buffer.alloc(0);
  if (!isAsyncIterable(stream)) throw new OutboundError("NETWORK");
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    if (!(chunk instanceof Uint8Array)) throw new OutboundError("NETWORK");
    total += chunk.byteLength;
    if (total > maxBytes) throw new OutboundError("TOO_LARGE");
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/** Cuerpo JSON de una respuesta; `undefined` si no es un objeto JSON. */
export function jsonObjectOf(res: OutboundResponse): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(res.body).toString("utf8"));
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}
