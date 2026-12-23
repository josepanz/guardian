// Salida HTTP a terceros (IdP, verificadores remotos, HIBP). Patrón: gateway con política única —
// allowlist de hosts (anti-SSRF, regla API7), https obligatorio en producción, SIN redirecciones,
// timeout explícito, tope de tamaño de respuesta y circuit breaker por destino (API10). Sin
// allowlist configurada no sale nada (fallo cerrado). Los errores llevan un código estable;
// nunca el texto del tercero.
// Anti-SSRF por resolución (21e): además del nombre, la IP a la que se conecta se valida. El
// `lookup` de la conexión resuelve, rechaza si CUALQUIER dirección es no pública (loopback,
// privada, link-local, metadata cloud, ULA, CGNAT, transición...) y devuelve solo direcciones
// aprobadas: el socket se conecta exactamente a lo validado (sin ventana de DNS rebinding). Los
// literales IP se validan antes de conectar. Excepción: `OUTBOUND_ALLOW_PRIVATE_CIDRS`.
import { lookup as dnsLookup, type LookupAddress, type LookupOptions } from "node:dns";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { CircuitBreaker } from "./circuit-breaker";
import {
  bareHostname,
  isAddressAllowed,
  isDestinationShapeAllowed,
  parseCidrs,
  type Cidr,
} from "../../common/ip-policy";

export type OutboundErrorCode =
  | "HOST_NOT_ALLOWED"
  | "DESTINATION_NOT_ALLOWED"
  | "INSECURE_URL"
  | "CIRCUIT_OPEN"
  | "TIMEOUT"
  | "NETWORK"
  | "TOO_LARGE";

export class OutboundError extends Error {
  /**
   * `httpStatus`: el destino SÍ respondió (5xx o redirección) y el circuit breaker lo cuenta como fallo;
   * así quien llama distingue un `500` del receptor de un error de red real (sin respuesta).
   */
  constructor(
    readonly code: OutboundErrorCode,
    readonly httpStatus?: number,
  ) {
    super(code);
    this.name = "OutboundError";
  }
}

const DEFAULT_PORTS: Readonly<Record<string, number>> = {
  "http:": 80,
  "https:": 443,
  "ldap:": 389,
  "ldaps:": 636,
};
/** Tope de circuit breakers en memoria (uno por tenant, propósito y destino). */
const MAX_BREAKERS = 10_000;

/** Puerto efectivo de la URL: el explícito o el de por defecto de su esquema. */
export function effectivePort(url: URL): number {
  if (url.port !== "") return Number(url.port);
  return DEFAULT_PORTS[url.protocol] ?? 0;
}

type Resolver = (hostname: string, family: number) => Promise<LookupAddress[]>;

const systemResolver: Resolver = (hostname, family) =>
  new Promise((resolve, reject) => {
    dnsLookup(hostname, { all: true, order: "verbatim", family }, (err, addrs) => {
      if (err === null) resolve(addrs);
      else reject(err);
    });
  });

type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number,
) => void;

/**
 * `lookup` de conexión con pinning: resuelve, exige que TODAS las direcciones sean permitidas y
 * devuelve solo esas. `onBlocked` avisa del rechazo (para mapear el error sin filtrar la IP).
 */
export function createPinnedLookup(
  allowPrivate: readonly Cidr[],
  onBlocked: () => void,
  resolver: Resolver = systemResolver,
) {
  return (hostname: string, options: LookupOptions, callback: LookupCallback): void => {
    const family =
      options.family === 4 || options.family === "IPv4"
        ? 4
        : options.family === 6 || options.family === "IPv6"
          ? 6
          : 0;
    resolver(hostname, family).then(
      (addrs) => {
        if (addrs.length === 0 || addrs.some((a) => !isAddressAllowed(a.address, allowPrivate))) {
          onBlocked();
          callback(
            Object.assign(new Error("DESTINATION_NOT_ALLOWED"), { code: "EDESTBLOCKED" }),
            "",
          );
          return;
        }
        if (options.all === true) callback(null, addrs);
        else callback(null, addrs[0]?.address ?? "", addrs[0]?.family);
      },
      (e: unknown) => {
        callback(e as NodeJS.ErrnoException, "");
      },
    );
  };
}

export interface OutboundResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly body: Uint8Array;
}

/**
 * Para qué sale la llamada. Junto con el tenant y el destino aísla el circuit breaker: un tenant o una
 * función que falla no deja sin servicio a otro que use el mismo `host:puerto`.
 */
export type OutboundPurpose =
  | "webhook"
  | "idp-token"
  | "idp-jwks"
  | "verifier"
  | "ldap"
  | "attestation"
  | "captcha-gateway"
  | "hibp";

export interface BreakerScope {
  /** Identificador del tenant dueño de la llamada; ausente = llamada de plataforma. */
  readonly tenant?: string | undefined;
  readonly purpose: OutboundPurpose;
}

export interface OutboundRequest extends BreakerScope {
  readonly method?: "GET" | "POST";
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  /**
   * Destinos fuera de la allowlist de `OUTBOUND_ALLOWED_HOSTS` (solo para URLs fijas de config).
   * NO exime del bloqueo de IPs no públicas.
   */
  readonly skipAllowlist?: boolean;
}

@Injectable()
export class OutboundService {
  private readonly breakers = new Map<string, CircuitBreaker>();
  private readonly allowPrivate: readonly Cidr[];

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly clock: ClockService,
  ) {
    this.allowPrivate = parseCidrs(config.outbound.allowPrivateCidrs);
  }

  /**
   * Chequeo de forma (sin DNS) de una URL: `localhost`, `*.internal` y literales IP no públicos
   * lanzan `DESTINATION_NOT_ALLOWED`. La verificación real se repite en la conexión.
   */
  assertDestinationShape(url: URL): void {
    if (!isDestinationShapeAllowed(url, this.allowPrivate)) {
      throw new OutboundError("DESTINATION_NOT_ALLOWED");
    }
  }

  /**
   * Para clientes que no permiten fijar el `lookup` (LDAP): resuelve el host y exige que todas las
   * direcciones sean permitidas. Deja una ventana mínima de rebinding hasta la conexión; la
   * contención complementaria es la NetworkPolicy de egress.
   */
  async assertResolvedAllowed(
    hostname: string,
    resolver: Resolver = systemResolver,
  ): Promise<void> {
    const host = bareHostname(hostname);
    if (isIP(host) !== 0) {
      if (!isAddressAllowed(host, this.allowPrivate))
        throw new OutboundError("DESTINATION_NOT_ALLOWED");
      return;
    }
    let addrs: LookupAddress[];
    try {
      addrs = await resolver(host, 0);
    } catch {
      throw new OutboundError("NETWORK");
    }
    if (addrs.length === 0 || addrs.some((a) => !isAddressAllowed(a.address, this.allowPrivate))) {
      throw new OutboundError("DESTINATION_NOT_ALLOWED");
    }
  }

  /** Igual que `assertDestinationShape`, para validación de configuración (sin lanzar). */
  isDestinationShapeAllowed(url: URL): boolean {
    return isDestinationShapeAllowed(url, this.allowPrivate);
  }

  /** `host:puerto` normalizado de una URL (el puerto es el efectivo, también el de por defecto). */
  static destinationOf(url: URL): string {
    return `${url.hostname.toLowerCase()}:${String(effectivePort(url))}`;
  }

  /**
   * Lanza si el destino de `url` no está en la allowlist. Regla de puertos (O-3): una entrada
   * `host:puerto` permite SOLO ese puerto; una entrada `host` (sin puerto) permite solo los puertos
   * por defecto del esquema (http 80, https 443, ldap 389, ldaps 636). Con las dos formas para el
   * mismo host valen ambas. Un puerto arbitrario de un host permitido ya no se acepta.
   */
  assertUrlAllowed(url: URL): void {
    const host = url.hostname.toLowerCase();
    const port = effectivePort(url);
    const allowed = this.config.outbound.allowedHosts;
    const byPort = allowed.includes(`${host}:${String(port)}`);
    const byDefault = allowed.includes(host) && port === DEFAULT_PORTS[url.protocol];
    if (!byPort && !byDefault) throw new OutboundError("HOST_NOT_ALLOWED");
  }

  private breakerFor(scope: BreakerScope, destination: string): CircuitBreaker {
    const key = `${scope.tenant ?? "platform"}|${scope.purpose}|${destination}`;
    let breaker = this.breakers.get(key);
    if (breaker === undefined) {
      this.evictClosedBreakers();
      breaker = new CircuitBreaker(
        this.config.outbound.breakerFailures,
        this.config.outbound.breakerCooldownSeconds * 1000,
      );
      this.breakers.set(key, breaker);
    }
    return breaker;
  }

  /** Acota el mapa (los destinos los eligen los tenants): al pasar el tope descarta los cerrados. */
  private evictClosedBreakers(): void {
    if (this.breakers.size < MAX_BREAKERS) return;
    for (const [key, b] of this.breakers) {
      if (!b.isOpen) this.breakers.delete(key);
      if (this.breakers.size < MAX_BREAKERS / 2) return;
    }
  }

  /**
   * Ejecuta `call` bajo el circuit breaker de (tenant, propósito, destino) (para protocolos que no
   * son HTTP, como LDAP). Un lanzamiento cuenta como fallo; un retorno, como éxito.
   */
  async guarded<T>(scope: BreakerScope, destination: string, call: () => Promise<T>): Promise<T> {
    const breaker = this.breakerFor(scope, destination);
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

  async request(rawUrl: string, req: OutboundRequest): Promise<OutboundResponse> {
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
    if (req.skipAllowlist !== true) this.assertUrlAllowed(url);
    this.assertDestinationShape(url);
    return this.guarded(req, OutboundService.destinationOf(url), () => this.send(url, req));
  }

  /** Petición HTTP(S) con `lookup` de pinning; el host y el SNI siguen siendo los de la URL. */
  private rawRequest(
    url: URL,
    req: OutboundRequest,
    timeoutMs: number,
    onBlocked: () => void,
  ): Promise<RawResponse> {
    return new Promise((resolve, reject) => {
      const client = url.protocol === "https:" ? https : http;
      const literal = isIP(bareHostname(url.hostname)) !== 0;
      const clientReq = client.request(
        url,
        {
          method: req.method ?? "GET",
          ...(req.headers === undefined ? {} : { headers: { ...req.headers } }),
          ...(literal ? {} : { lookup: createPinnedLookup(this.allowPrivate, onBlocked) }),
          agent: false,
          signal: AbortSignal.timeout(timeoutMs),
        },
        (incoming) => {
          const headers = new Headers();
          for (const [k, v] of Object.entries(incoming.headers)) {
            if (Array.isArray(v)) for (const item of v) headers.append(k, item);
            else if (v !== undefined) headers.set(k, v);
          }
          resolve({ status: incoming.statusCode ?? 0, headers, body: incoming });
        },
      );
      clientReq.on("error", reject);
      clientReq.end(req.body);
    });
  }

  private async send(url: URL, req: OutboundRequest): Promise<OutboundResponse> {
    const { timeoutMs, maxResponseBytes } = this.config.outbound;
    const state = { blocked: false };
    let res: RawResponse;
    try {
      res = await this.rawRequest(url, req, timeoutMs, () => {
        state.blocked = true;
      });
    } catch (e) {
      if (state.blocked) throw new OutboundError("DESTINATION_NOT_ALLOWED");
      const timedOut = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
      throw new OutboundError(timedOut ? "TIMEOUT" : "NETWORK");
    }
    if (res.status >= 300 && res.status < 400) {
      res.body.destroy(); // sin redirecciones (equivale a `redirect: "error"`)
      throw new OutboundError("NETWORK", res.status);
    }
    if (res.status >= 500) {
      res.body.destroy();
      throw new OutboundError("NETWORK", res.status);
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

interface RawResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly body: http.IncomingMessage;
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
